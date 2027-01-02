package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

// localiserArgus trouve la ligne de commande sur cette machine.
//
// D'abord à côté de la console, ce qui est le cas après une installation
// normale, puis dans le PATH, que l'installeur configure. L'ordre compte.
// Chercher d'abord dans le PATH reviendrait à lancer une version d'Argus
// différente de celle installée avec la console. Le répertoire courant n'est
// jamais consulté, il dépend de celui qui lance la console.
//
// Une console déjà élevée, comme celle de la tâche planifiée, donne ses droits à
// ce qu'elle lance. Elle n'accepte donc que la copie installée et vérifiée.
func localiserArgus() (string, error) {
	chemin, err := chercherArgus()
	if err == nil && consoleElevee() {
		chemin, err = verifierInstallation(chemin)
	}
	if err != nil {
		return "", err
	}
	return chemin, nil
}

func chercherArgus() (string, error) {
	nom := "argus"
	if estWindows() {
		nom = "argus.exe"
	}
	if propre, err := os.Executable(); err == nil {
		candidat := filepath.Join(filepath.Dir(propre), nom)
		if fichierExiste(candidat) {
			return candidat, nil
		}
	}
	if chemin, err := exec.LookPath(nom); err == nil {
		return chemin, nil
	}
	return "", fmt.Errorf("le programme %s est introuvable, ni à côté de la console ni dans le PATH", nom)
}

// codeEchec est le code qu'Argus rend quand il n'a pas pu aboutir. La console
// le rend à son tour en mode tâche.
const codeEchec = 6

// Analyse suit une exécution en cours.
//
// Elle existe parce qu'une analyse n'est plus un appel bloquant dont on attend
// le retour: l'utilisateur change d'onglet pendant qu'elle tourne, veut savoir
// où elle en est, et doit pouvoir l'abandonner.
type Analyse struct {
	mu        sync.Mutex
	encours   bool
	etape     string
	debut     time.Time
	annulee   bool
	sortie    string
	processus *exec.Cmd // renseigné seulement sans élévation
	pidEleve  uint32    // renseigné seulement avec élévation

	// arret est tenu pendant une demande d'arrêt élevée. La poignée du processus
	// reste ouverte jusque-là, sans quoi Windows pourrait donner son numéro à un
	// autre programme, qui serait arrêté à sa place.
	arret sync.Mutex
}

func (a *Analyse) etat() (bool, string, int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	s := 0
	if a.encours {
		s = int(time.Since(a.debut).Seconds())
	}
	return a.encours, a.etape, s
}

func (a *Analyse) noter(etape string) {
	a.mu.Lock()
	a.etape = etape
	a.mu.Unlock()
}

// annuler abandonne l'analyse en cours, et l'arrête réellement.
//
// Sans élévation, le processus est tué directement. Avec élévation, il ne peut
// pas l'être ainsi: un programme ordinaire n'a pas le droit d'arrêter un
// programme administrateur. On demande donc à Windows de le faire avec les
// mêmes droits que pour le lancer, ce qui vaut une seconde autorisation.
//
// L'alternative aurait été de cesser d'attendre en laissant l'analyse finir
// dans son coin. Cela aurait eu l'air de marcher, alors que la machine aurait
// continué d'être parcourue: "arrêter" doit arrêter.
//
// Si Windows refuse, l'analyse continue et son rapport sera gardé: la jeter
// ferait perdre un résultat que personne n'a réussi à arrêter.
func (a *Analyse) annuler() error {
	a.mu.Lock()
	a.annulee = true
	p := a.processus
	a.mu.Unlock()

	if p != nil && p.Process != nil {
		_ = p.Process.Kill()
	}
	return a.arreterEleve(arreterProcessusEleve)
}

// arreterEleve demande l'arrêt de l'analyse élevée, si elle a déjà démarré. Sinon
// analyseElevee le demande dès qu'elle en connaît le numéro.
func (a *Analyse) arreterEleve(arreter func(uint32) error) error {
	a.arret.Lock()
	defer a.arret.Unlock()
	a.mu.Lock()
	pid := a.pidEleve
	a.mu.Unlock()
	if pid == 0 {
		return nil
	}
	if err := arreter(pid); err != nil {
		a.mu.Lock()
		a.annulee = false
		a.mu.Unlock()
		return err
	}
	return nil
}

func (a *Analyse) estAnnulee() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.annulee
}

// nomLisible traduit le nom interne d'un contrôle en quelque chose qui se lit.
//
// La ligne de commande annonce "listening-ports" à un opérateur qui sait ce que
// c'est. Dans une fenêtre destinée à quelqu'un qui ne connaît pas la ligne de
// commande, ce nom ne veut rien dire et inquiète plus qu'il n'informe.
func nomLisible(interne string) string {
	noms := map[string]string{
		"system-info":         "informations système",
		"privilege":           "niveau de privilèges",
		"file-integrity":      "intégrité des fichiers critiques",
		"browser-extensions":  "extensions de navigateur",
		"defender":            "antivirus",
		"firewall":            "pare-feu",
		"uac":                 "contrôle de compte d'utilisateur",
		"smb1":                "partage de fichiers ancien",
		"rdp":                 "bureau à distance",
		"bitlocker":           "chiffrement du disque",
		"disk-usage":          "occupation des disques",
		"listening-ports":     "ports ouverts sur le réseau",
		"startup":             "programmes lancés au démarrage",
		"scheduled-tasks":     "tâches planifiées",
		"local-admins":        "comptes administrateurs",
		"root-certificates":   "certificats de confiance",
		"kernel-hardening":    "durcissement du noyau",
		"kernel-taint":        "intégrité du noyau",
		"ld-preload":          "détournement de bibliothèques",
		"accounts":            "comptes locaux",
		"ssh-hardening":       "configuration SSH",
		"suid":                "binaires à privilèges",
		"world-writable":      "fichiers modifiables par tous",
		"mount-flags":         "options de montage",
		"cron-persistence":    "tâches récurrentes",
		"systemd-persistence": "services système",
		"process-anomalies":   "processus en cours",
		"package-verify":      "empreintes de la distribution",
		"sip":                 "protection de l'intégrité système",
		"gatekeeper":          "contrôle des applications",
		"filevault":           "chiffrement du disque",
		"launch-agents":       "éléments de démarrage",
		"kernel-extensions":   "extensions du noyau",
		"system-extensions":   "extensions système",
		"remote-access":       "accès distant",
		"system-integrity":    "intégrité du système",
	}
	if n, ok := noms[interne]; ok {
		return n
	}
	return interne
}

// lancerAnalyse exécute une analyse et renvoie le chemin du rapport produit.
//
// La progression est lue au fil de l'eau. Sans élévation, elle arrive par la
// sortie d'erreur du processus. Avec élévation, celui-ci est un processus séparé
// dont on ne peut rien lire, et il écrit dans un tube que la console a créé.
func lancerAnalyse(binaire string, opt OptionsAnalyse, suivi *Analyse) (string, error) {
	dossier, err := dossierAnalyses()
	if err != nil {
		return "", err
	}
	horodatage := time.Now().Format("2006-01-02T15-04-05")
	sortie := filepath.Join(dossier, horodatage+".json")

	suivi.mu.Lock()
	suivi.sortie = sortie
	suivi.mu.Unlock()

	args := []string{"scan", "--json", sortie, "--no-color"}
	// Les deux fichiers que l'outil lit et écrit sont désignés explicitement:
	// laissés au répertoire courant, ils changeraient selon d'où la console a
	// été lancée.
	if c, err := cheminExceptions(); err == nil {
		args = append(args, "--exceptions", c)
	}
	if c, err := cheminReference(); err == nil {
		args = append(args, "--baseline", c)
	}
	if opt.Rapide && runtime.GOOS != "windows" {
		args = append(args, "--quick")
	}
	if opt.Profil != "" && opt.Profil != "workstation" {
		args = append(args, "--profile", opt.Profil)
	}
	if opt.VerifierPaquets && runtime.GOOS == "linux" {
		args = append(args, "--verify-packages")
	}

	if opt.Eleve && estWindows() {
		err = analyseElevee(binaire, args, suivi)
	} else {
		err = analyseOrdinaire(binaire, args, suivi)
	}

	if suivi.estAnnulee() {
		// Une analyse abandonnée ne doit rien laisser derrière elle, y compris
		// si le processus a eu le temps d'écrire avant de s'arrêter.
		os.Remove(sortie)
		return "", fmt.Errorf("analyse abandonnée")
	}
	if err != nil {
		os.Remove(sortie)
		return "", err
	}
	if !fichierExiste(sortie) {
		return "", fmt.Errorf("l'analyse s'est terminée sans produire de rapport")
	}
	return sortie, nil
}

// analyseOrdinaire lance l'analyse sans élévation et lit sa progression
// directement sur sa sortie d'erreur.
func analyseOrdinaire(binaire string, args []string, suivi *Analyse) error {
	cmd := exec.Command(binaire, args...)
	masquerFenetre(cmd)

	flux, err := cmd.StderrPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}

	suivi.mu.Lock()
	suivi.processus = cmd
	suivi.mu.Unlock()

	lireLignes(flux, suivi.noterLigne)
	var sortie *exec.ExitError
	if err := cmd.Wait(); errors.As(err, &sortie) {
		return jugerCode(sortie.ExitCode())
	} else if err != nil {
		return err
	}
	return nil
}

// jugerCode sépare une panne d'un seuil franchi, d'après le code de sortie
// d'Argus.
//
// Les codes 2 à 5 signalent un seuil: le rapport existe et doit être lu. Tout
// autre code non nul est une panne, y compris ceux de Windows, -1 pour un
// processus arrêté ou un grand nombre pour un plantage.
func jugerCode(code int) error {
	switch code {
	case 0, 2, 3, 4, 5:
		return nil
	case 1:
		return fmt.Errorf("argus a refusé la commande de la console, les deux programmes ne sont peut-être pas de la même version")
	case codeEchec:
		return fmt.Errorf("argus n'a pas pu aller au bout, son résultat n'a peut-être pas pu être écrit")
	}
	return fmt.Errorf("argus s'est arrêté de façon anormale (code %d)", code)
}

// lireLignes passe chaque ligne d'un flux à recevoir, jusqu'à sa fin.
func lireLignes(flux io.Reader, recevoir func(string)) {
	lecteur := bufio.NewScanner(flux)
	for lecteur.Scan() {
		recevoir(lecteur.Text())
	}
}

// noterLigne retient l'étape que porte une ligne de progression, s'il y en a une.
func (a *Analyse) noterLigne(ligne string) {
	if nom := extraireEtape(ligne); nom != "" {
		a.noter(nomLisible(nom))
	}
}

// extraireEtape reconnaît une ligne de progression.
//
// La ligne a la forme "  ... nom-du-controle", le préfixe étant décoratif. On
// ne garde que ce qui suit, et rien d'autre: les messages d'avertissement
// passent par le même canal et ne doivent pas être pris pour des étapes.
func extraireEtape(ligne string) string {
	l := strings.TrimSpace(ligne)
	for _, prefixe := range []string{"\u2026", "..."} {
		if strings.HasPrefix(l, prefixe) {
			nom := strings.TrimSpace(strings.TrimPrefix(l, prefixe))
			if nom != "" && !strings.Contains(nom, " ") {
				return nom
			}
		}
	}
	return ""
}

// executerCommande lance une commande courte d'Argus et renvoie sa sortie.
//
// Ces commandes écrivent un fichier de configuration et se terminent aussitôt:
// elles n'ont besoin ni de privilèges élevés, ni de suivi de progression, ni
// d'annulation. Les traiter comme une analyse serait leur imposer une machinerie
// dont elles n'ont que faire.
func executerCommande(binaire string, args ...string) (string, error) {
	cmd := exec.Command(binaire, args...)
	masquerFenetre(cmd)
	sortie, err := cmd.CombinedOutput()
	texte := strings.TrimSpace(string(sortie))
	if err != nil {
		if texte != "" {
			return "", fmt.Errorf("%s", texte)
		}
		return "", err
	}
	return texte, nil
}
