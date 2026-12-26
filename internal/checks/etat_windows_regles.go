// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package checks

import (
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/terrypsv/Argus/internal/model"
)

// Règles de lecture de l'état de Windows.
//
// Ce fichier ne porte pas de contrainte de compilation: il ne contient que du
// texte à interpréter, et la vérification continue le teste donc sous Linux.
//
// Chaque lecture part de valeurs typées, des nombres et des chemins, jamais du
// texte qu'affiche un outil. netsh, schtasks et manage-bde traduisent leurs
// sorties: chercher "state" ou "Task To Run:" sur un Windows en français ne
// trouvait rien, et ne rien trouver était rendu comme une réussite.
//
// D'où la règle commune: une sortie que l'on ne reconnaît pas est une erreur de
// contrôle, jamais un succès.

// profilsPareFeu nomme les trois profils que Windows possède toujours.
var profilsPareFeu = []struct{ cle, nom string }{
	{"domain", "Domaine"}, {"private", "Privé"}, {"public", "Public"},
}

// jugerPareFeu lit des lignes "profil|état", où l'état vaut 0 ou 1.
func jugerPareFeu(sortie string) []model.Finding {
	etats := map[string]string{}
	for _, l := range strings.Split(sortie, "\n") {
		if nom, etat, ok := strings.Cut(strings.TrimSpace(l), "|"); ok {
			etats[strings.ToLower(nom)] = etat
		}
	}

	var coupes, illisibles []string
	for _, p := range profilsPareFeu {
		switch etats[p.cle] {
		case "1":
		case "0":
			coupes = append(coupes, "Profil "+p.nom)
		default:
			illisibles = append(illisibles, p.nom)
		}
	}

	var res []model.Finding
	if len(coupes) > 0 {
		res = append(res, fail("FW-OFF", "network",
			"Pare-feu Windows désactivé sur un ou plusieurs profils", model.SevHigh,
			"Un pare-feu inactif expose tous les services en écoute.",
			"Réactiver le pare-feu sur chaque profil.", coupes...))
	}
	if len(illisibles) > 0 {
		res = append(res, errFinding("FW-UNKNOWN", "network", "État du pare-feu illisible",
			"Windows n'a pas rendu l'état de ces profils : "+strings.Join(illisibles, ", ")+"."))
	}
	if len(res) == 0 {
		res = append(res, pass("FW-ON", "network", "Pare-feu Windows actif sur tous les profils"))
	}
	return res
}

// jugerBitLocker lit des lignes "lecteur|protection|conversion" et juge le
// volume système. La protection vaut 0 (inactive), 1 (active) ou 2 (inconnue,
// volume verrouillé).
func jugerBitLocker(sortie, lecteur string) []model.Finding {
	for _, l := range strings.Split(sortie, "\n") {
		champs := strings.Split(strings.TrimSpace(l), "|")
		if len(champs) != 3 || !strings.EqualFold(champs[0], lecteur) {
			continue
		}
		switch champs[1] {
		case "1":
			return []model.Finding{pass("BL-ON", "disk", "BitLocker actif sur "+lecteur)}
		case "0":
			if champs[2] == "1" {
				// Chiffré, mais la clé est lisible sur le disque: la protection
				// est suspendue ou n'a jamais été activée.
				return []model.Finding{fail("BL-OFF", "disk",
					"Disque système chiffré mais non protégé", model.SevMedium,
					"Le volume est chiffré, mais sa protection est suspendue ou n'a jamais été activée. La clé est alors accessible à qui possède le disque.",
					"Reprendre la protection BitLocker sur "+lecteur+".")}
			}
			return []model.Finding{fail("BL-OFF", "disk",
				"Disque système non protégé par BitLocker", model.SevMedium,
				"Un disque non chiffré livre toutes les données en cas de perte ou de vol de la machine.",
				"Activer BitLocker sur "+lecteur+".")}
		}
		break
	}
	return []model.Finding{errFinding("BL-UNKNOWN", "disk", "État de BitLocker illisible",
		"Windows n'a pas rendu l'état de protection de "+lecteur+".")}
}

// portsARisque associe un port à la gravité de son exposition.
var portsARisque = map[int]struct {
	gravite model.Severity
	nom     string
}{
	3389: {model.SevMedium, "RDP"},
	445:  {model.SevMedium, "SMB"},
	23:   {model.SevHigh, "telnet"},
	21:   {model.SevMedium, "ftp"},
	5985: {model.SevMedium, "WinRM (HTTP)"},
}

// jugerPorts lit des lignes "adresse|port" pour les sockets TCP en écoute, en
// IPv4 comme en IPv6.
func jugerPorts(sortie string) []model.Finding {
	var inventaire []string
	var res []model.Finding
	signales := map[int]bool{}

	for _, l := range strings.Split(sortie, "\n") {
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		adresse, numero, _ := strings.Cut(l, "|")
		ip, errIP := netip.ParseAddr(adresse)
		port, errPort := strconv.Atoi(numero)
		if errIP != nil || errPort != nil || port < 1 || port > 65535 {
			return []model.Finding{errFinding("NET-UNKNOWN", "network", "Ports en écoute illisibles",
				fmt.Sprintf("Ligne non reconnue : %q.", trunc(l, 80)))}
		}

		portee := "une interface"
		switch {
		case ip.IsUnspecified():
			portee = "toutes interfaces"
		case ip.Unmap().IsLoopback():
			portee = "locale"
		}
		inventaire = append(inventaire, fmt.Sprintf("tcp/%d (%s)", port, portee))

		if r, ok := portsARisque[port]; ok && ip.IsUnspecified() && !signales[port] {
			signales[port] = true
			res = append(res, fail(fmt.Sprintf("NET-PORT-TCP-%d", port), "network",
				fmt.Sprintf("%s (port %d) exposé sur toutes les interfaces", r.nom, port),
				r.gravite, "Joignable depuis n'importe quel réseau.",
				"Restreindre par pare-feu ou désactiver le service."))
		}
	}
	if len(inventaire) == 0 {
		return []model.Finding{errFinding("NET-UNKNOWN", "network", "Ports en écoute illisibles",
			"Windows n'a rendu aucun socket en écoute, ce qui n'arrive pas sur un système en marche.")}
	}

	sort.Strings(inventaire)
	inventaire = uniqueStrings(inventaire)
	return append(res, info("NET-LISTEN", "network",
		fmt.Sprintf("%d socket(s) TCP en écoute", len(inventaire)),
		"Vérifier que chaque port ouvert est attendu.", capEvidence(inventaire)...))
}

// actionTache est une commande lancée par une tâche planifiée.
type actionTache struct{ tache, programme, arguments string }

// lireActions lit des lignes "tâche<TAB>programme<TAB>arguments". Le booléen est
// faux dès qu'une ligne n'a pas cette forme.
func lireActions(sortie string) ([]actionTache, bool) {
	var res []actionTache
	for _, l := range strings.Split(sortie, "\n") {
		l = strings.TrimRight(l, "\r")
		if strings.TrimSpace(l) == "" {
			continue
		}
		champs := strings.Split(l, "\t")
		// runCmd retire les blancs de fin: la dernière ligne perd sa
		// tabulation quand son programme n'a pas d'arguments.
		if len(champs) == 2 {
			champs = append(champs, "")
		}
		if len(champs) != 3 || strings.TrimSpace(champs[1]) == "" {
			return nil, false
		}
		res = append(res, actionTache{champs[0], champs[1], champs[2]})
	}
	return res, true
}

// systemeWindows donne au classement ce qu'il doit savoir de la machine. Le
// passer en paramètre permet de tester les règles sans Windows.
type systemeWindows struct {
	racine   string              // dossier de Windows, en général C:\Windows
	variable func(string) string // valeur d'une variable d'environnement
	existe   func(string) bool
}

var refVariable = regexp.MustCompile(`%([^%\s]+)%`)

func (s systemeWindows) developper(v string) string {
	return refVariable.ReplaceAllStringFunc(v, func(m string) string {
		nom := strings.Trim(m, "%")
		if strings.EqualFold(nom, "windir") || strings.EqualFold(nom, "systemroot") {
			return s.racine
		}
		if r := s.variable(nom); r != "" {
			return r
		}
		return m
	})
}

var (
	// emplacementsModifiables sont écrits sans droits d'administration.
	emplacementsModifiables = []string{`\temp\`, `\appdata\`, `\users\public\`, `\programdata\`}

	// commandesSuspectes n'ont pas d'usage courant dans une tâche planifiée.
	commandesSuspectes = []string{"frombase64", "iex ", "iex(", "invoke-expression",
		"downloadstring", "downloadfile", "mshta", "certutil", "bitsadmin"}

	// interpreteurs exécutent ce qu'on leur donne: leur propre signature ne dit
	// rien du code lancé.
	interpreteurs = map[string]bool{
		"cmd": true, "powershell": true, "pwsh": true, "wscript": true, "cscript": true,
		"python": true, "pythonw": true, "py": true, "node": true, "msiexec": true,
		"msbuild": true, "installutil": true, "regasm": true, "regsvcs": true,
		"forfiles": true, "conhost": true, "bash": true, "wsl": true,
	}

	// relais sont des DLL de Windows dont une fonction exportée lance un autre
	// programme (projet LOLBAS). Leur présence dans System32 ne rassure pas.
	relais = map[string]bool{
		"advpack.dll": true, "ieadvpack.dll": true, "comsvcs.dll": true, "dfshim.dll": true,
		"ieframe.dll": true, "mshtml.dll": true, "pcwutl.dll": true, "setupapi.dll": true,
		"shdocvw.dll": true, "shell32.dll": true, "syssetup.dll": true, "url.dll": true,
		"zipfldr.dll": true, "scrobj.dll": true, "desk.cpl": true,
	}

	// PowerShell accepte tout préfixe de -EncodedCommand, de -e à la forme
	// entière. Le bloc en Base64 qui suit évite de confondre avec -ExecutionPolicy.
	commandeEncodee = regexp.MustCompile(`(?i)(?:^|\s)[-/]e(?:c|n[a-z]*)?\s+["']?[a-z0-9+/=]{16,}`)
)

// classerAction juge une action. motif dit pourquoi elle est suspecte. aVerifier
// désigne le programme dont la signature tranche. Les deux sont vides quand
// l'action n'appelle aucune remarque.
func classerAction(a actionTache, s systemeWindows) (motif, aVerifier string) {
	programme := strings.Trim(strings.TrimSpace(s.developper(a.programme)), `"`)
	arguments := s.developper(a.arguments)
	commande := strings.ToLower(programme + " " + arguments)
	nom := strings.TrimSuffix(nomDeFichier(programme), ".exe")

	if containsAny(commande, commandesSuspectes...) {
		return "commande de téléchargement ou de dissimulation", ""
	}
	if containsAny(commande, "powershell", "pwsh") && commandeEncodee.MatchString(arguments) {
		return "commande PowerShell encodée", ""
	}
	if nom == "rundll32" || nom == "regsvr32" {
		if s.dllDeWindows(arguments) {
			return "", ""
		}
		return nom + " charge autre chose qu'une DLL de Windows", ""
	}
	if containsAny(commande, "rundll32", "regsvr32") {
		return "rundll32 ou regsvr32 lancé par un intermédiaire", ""
	}
	if interpreteurs[nom] {
		if containsAny(commande, emplacementsModifiables...) {
			return "interpréteur lancé sur un emplacement modifiable", ""
		}
		return "", ""
	}
	if containsAny(strings.ToLower(programme), emplacementsModifiables...) {
		return "", programme
	}
	return "", ""
}

// dllDeWindows dit si rundll32 ou regsvr32 charge une DLL posée directement dans
// System32 ou SysWOW64. Windows planifie lui-même une dizaine de ces tâches: les
// signaler toutes noierait celle qui compte. Les sous-dossiers sont refusés,
// certains étant modifiables par tous.
func (s systemeWindows) dllDeWindows(arguments string) bool {
	reste := strings.TrimSpace(arguments)
	for strings.HasPrefix(reste, "/") || strings.HasPrefix(reste, "-") {
		i := strings.IndexAny(reste, " \t")
		if i < 0 {
			return false
		}
		reste = strings.TrimSpace(reste[i:])
	}

	var dll string
	if strings.HasPrefix(reste, `"`) {
		dll, _, _ = strings.Cut(reste[1:], `"`)
	} else if i := strings.IndexAny(reste, ", \t"); i >= 0 {
		dll = reste[:i]
	} else {
		dll = reste
	}
	dll = strings.ToLower(dll)
	fichier := nomDeFichier(dll)
	if fichier == "" || strings.ContainsAny(fichier, ":/") {
		return false
	}
	if !strings.Contains(fichier, ".") {
		fichier += ".dll"
	}
	if relais[fichier] {
		return false
	}

	racine := strings.ToLower(strings.TrimRight(s.racine, `\`))
	dossier := ""
	if i := strings.LastIndex(dll, `\`); i >= 0 {
		dossier = dll[:i]
	}
	switch dossier {
	case "":
		dossier = racine + `\system32`
	case racine + `\system32`, racine + `\syswow64`:
	default:
		return false
	}
	return s.existe(dossier + `\` + fichier)
}

// nomDeFichier rend le dernier élément d'un chemin Windows, en minuscules.
// filepath.Base ne convient pas: sous Linux il ne connaît pas l'antislash.
func nomDeFichier(chemin string) string {
	return strings.ToLower(chemin[strings.LastIndex(chemin, `\`)+1:])
}

// jugerTaches classe les actions des tâches planifiées. verifier rend les
// signataires des programmes donnés, indexés par chemin en minuscules, et faux
// quand la vérification n'a pas pu avoir lieu.
func jugerTaches(sortie string, s systemeWindows, verifier func([]string) (map[string]string, bool)) []model.Finding {
	actions, ok := lireActions(sortie)
	if !ok || len(actions) == 0 {
		return []model.Finding{errFinding("TASK-UNKNOWN", "persistence",
			"Tâches planifiées non énumérables", "Windows a rendu une liste vide ou dans une forme non reconnue.")}
	}

	type attente struct{ ligne, programme string }
	var suspectes, signees []string
	var attentes []attente
	var programmes []string
	for _, a := range actions {
		motif, programme := classerAction(a, s)
		ligne := strings.TrimSpace(a.tache + " : " + a.programme + " " + a.arguments)
		switch {
		case motif != "":
			suspectes = append(suspectes, trunc(ligne, 200)+" ["+motif+"]")
		case programme != "":
			attentes = append(attentes, attente{trunc(ligne, 200), programme})
			programmes = append(programmes, programme)
		}
	}

	var res []model.Finding
	if len(attentes) > 0 {
		signataires, verifie := verifier(uniqueStrings(programmes))
		if !verifie {
			// Une panne de vérification n'est pas une absence de signature.
			res = append(res, errFinding("TASK-UNKNOWN", "persistence",
				"Signature des tâches planifiées non vérifiable",
				fmt.Sprintf("%d programme(s) lancé(s) depuis un emplacement modifiable n'ont pas pu être vérifiés.", len(attentes))))
		} else {
			for _, a := range attentes {
				if editeur, signe := signataires[strings.ToLower(a.programme)]; signe {
					signees = append(signees, a.ligne+" [signé : "+editeur+"]")
				} else {
					suspectes = append(suspectes, a.ligne+" [programme non signé ou introuvable, en emplacement modifiable]")
				}
			}
		}
	}

	if len(suspectes) > 0 {
		sort.Strings(suspectes)
		res = append(res, fail("TASK-SUSP", "persistence",
			"Action(s) de tâche planifiée suspecte(s)", model.SevHigh,
			"Les tâches planifiées sont un moyen de persistance courant et tenace.",
			"Inspecter chacune dans le Planificateur de tâches, retirer ce que vous n'avez pas installé.",
			capEvidence(suspectes)...))
	}
	if len(signees) > 0 {
		sort.Strings(signees)
		res = append(res, info("TASK-SIGNED", "persistence",
			fmt.Sprintf("%d tâche(s) planifiée(s) signée(s) en emplacement modifiable", len(signees)),
			"Programmes d'éditeurs identifiés, installés pour un utilisateur. À examiner si l'un vous est inconnu.",
			capEvidence(signees)...))
	}
	if len(suspectes) == 0 && (len(res) == 0 || res[0].Err == "") {
		reussite := pass("TASK-OK", "persistence", "Aucune tâche planifiée manifestement suspecte")
		reussite.Detail = fmt.Sprintf("%d action(s) examinée(s), parmi les tâches visibles avec les droits de cette analyse.", len(actions))
		res = append(res, reussite)
	}
	return res
}
