//go:build windows

package main

import (
	"fmt"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

// Ce fichier regroupe les endroits où la console doit parler à Windows
// directement.

// --- résolution d'écran ----------------------------------------------------

// DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, passé comme une poignée valant -4.
const contexteParEcranV2 = ^uintptr(3)

// declarerConscienceResolution annonce à Windows que l'application dessine
// elle-même à la bonne échelle.
//
// Sans cette déclaration, Windows agrandit l'image d'une application prévue
// pour 96 points par pouce, ce qui la rend floue sur tout écran à densité
// élevée. L'appel doit précéder la création de la moindre fenêtre: après,
// Windows a déjà décidé de l'échelle et refuse d'en changer.
func declarerConscienceResolution() {
	user32 := syscall.NewLazyDLL("user32.dll")
	user32.NewProc("SetProcessDpiAwarenessContext").Call(contexteParEcranV2)
}

// --- fenêtres de console ---------------------------------------------------

const creerSansFenetre = 0x08000000 // CREATE_NO_WINDOW

// masquerFenetre empêche l'apparition d'une console derrière l'application.
func masquerFenetre(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: creerSansFenetre,
	}
}

// --- élévation -------------------------------------------------------------

const (
	masqueGarderProcessus = 0x00000040 // SEE_MASK_NOCLOSEPROCESS
	masqueSansAsync       = 0x00000100 // SEE_MASK_NOASYNC
	fenetreMasquee        = 0          // SW_HIDE
)

type infoExecution struct {
	taille       uint32
	masque       uint32
	fenetre      syscall.Handle
	verbe        *uint16
	fichier      *uint16
	parametres   *uint16
	repertoire   *uint16
	affichage    int32
	instance     syscall.Handle
	listeID      uintptr
	classe       *uint16
	cleClasse    syscall.Handle
	toucheRapide uint32
	icone        syscall.Handle
	processus    syscall.Handle
}

// analyseElevee lance l'analyse avec les privilèges administrateur et suit sa
// progression par un tube nommé.
//
// argus.exe est lancé directement. Une version précédente écrivait un fichier de
// commandes dans le dossier temporaire puis l'élevait: tout programme de
// l'utilisateur pouvait le réécrire entre les deux et recevoir les droits.
func analyseElevee(binaire string, args []string, suivi *Analyse) error {
	binaire, err := verifierInstallation(binaire)
	if err != nil {
		return err
	}
	canal, err := creerTube()
	if err != nil {
		return err
	}
	fini := make(chan struct{})
	go func() {
		defer close(fini)
		canal.lire(suivi.noterLigne)
	}()
	defer func() {
		canal.liberer()
		// Un autre programme du compte peut s'être relié au tube et le garder.
		// Il n'y gagne rien, et ne doit pas non plus retenir la console.
		select {
		case <-fini:
		case <-time.After(2 * time.Second):
		}
	}()

	poignee, err := executerEleve(binaire, append(args, "--progression", canal.jeton)...)
	if err != nil {
		return err
	}
	defer func() {
		suivi.arret.Lock()
		defer suivi.arret.Unlock()
		suivi.mu.Lock()
		suivi.pidEleve = 0
		suivi.mu.Unlock()
		syscall.CloseHandle(poignee)
	}()

	// L'identifiant du processus est retenu pour pouvoir l'arrêter. Sans lui,
	// "abandonner" ne ferait que cesser d'attendre pendant que la machine
	// continue d'être parcourue.
	suivi.mu.Lock()
	suivi.pidEleve = identifiantProcessus(poignee)
	dejaAbandonnee := suivi.annulee
	suivi.mu.Unlock()
	if dejaAbandonnee {
		// L'arrêt a été demandé pendant que Windows attendait l'autorisation de
		// démarrer. Un refus laisse l'analyse aller au bout.
		_ = suivi.arreterEleve(arreterProcessusEleve)
	}

	// On attend la fin réelle, même après une demande d'arrêt: c'est elle qui dit
	// si la machine est encore parcourue.
	if _, err := syscall.WaitForSingleObject(poignee, syscall.INFINITE); err != nil {
		return err
	}
	return jugerProcessus(poignee)
}

// jugerProcessus lit le code de sortie d'un processus terminé.
func jugerProcessus(h syscall.Handle) error {
	var code uint32
	if err := syscall.GetExitCodeProcess(h, &code); err != nil {
		return fmt.Errorf("code de sortie d'argus illisible: %w", err)
	}
	return jugerCode(int(code))
}

// executerEleve demande les privilèges administrateur pour un seul processus.
//
// L'appel passe par ShellExecuteEx, l'interface que Windows expose pour cela,
// plutôt que par PowerShell. La version précédente lançait un interpréteur qui
// lançait lui-même la commande élevée: elle ouvrait une fenêtre bien visible et
// la demande d'autorisation se perdait parfois derrière l'application.
func executerEleve(programme string, args ...string) (syscall.Handle, error) {
	verbe, err := syscall.UTF16PtrFromString("runas")
	if err != nil {
		return 0, err
	}
	cible, err := syscall.UTF16PtrFromString(programme)
	if err != nil {
		return 0, err
	}
	ligne, err := syscall.UTF16PtrFromString(parametres(args))
	if err != nil {
		return 0, err
	}
	repertoire, err := syscall.UTF16PtrFromString(filepath.Dir(programme))
	if err != nil {
		return 0, err
	}

	info := infoExecution{
		masque:     masqueGarderProcessus | masqueSansAsync,
		verbe:      verbe,
		fichier:    cible,
		parametres: ligne,
		repertoire: repertoire,
		affichage:  fenetreMasquee,
	}
	info.taille = uint32(unsafe.Sizeof(info))

	shell32 := syscall.NewLazyDLL("shell32.dll")
	ret, _, errno := shell32.NewProc("ShellExecuteExW").Call(uintptr(unsafe.Pointer(&info)))
	if ret == 0 {
		// 1223 est ERROR_CANCELLED: l'utilisateur a refusé. Ce n'est pas une
		// panne, c'est une décision, et le message doit le dire.
		if e, ok := errno.(syscall.Errno); ok && e == 1223 {
			return 0, fmt.Errorf("l'autorisation administrateur a été refusée")
		}
		return 0, fmt.Errorf("la demande d'élévation a échoué: %v", errno)
	}
	if info.processus == 0 {
		return 0, fmt.Errorf("le processus élevé n'a pas pu être suivi")
	}
	return info.processus, nil
}

// parametres assemble des arguments pour que le programme les relise tels quels,
// espaces et guillemets compris.
func parametres(args []string) string {
	proteges := make([]string, len(args))
	for i, a := range args {
		proteges[i] = syscall.EscapeArg(a)
	}
	return strings.Join(proteges, " ")
}

// identifiantProcessus renvoie le numéro d'un processus à partir de sa poignée.
func identifiantProcessus(h syscall.Handle) uint32 {
	kernel32 := syscall.NewLazyDLL("kernel32.dll")
	r, _, _ := kernel32.NewProc("GetProcessId").Call(uintptr(h))
	return uint32(r)
}

// arreterProcessusEleve arrête un processus administrateur et sa descendance.
//
// La console tourne en utilisateur ordinaire et ne peut donc pas arrêter
// elle-même un processus élevé. Elle demande à Windows de le faire à sa place,
// avec les mêmes droits que pour l'avoir lancé, d'où une seconde demande
// d'autorisation. C'est le prix d'un abandon qui abandonne vraiment.
//
// L'option de terminaison en arbre arrête aussi l'outil qu'Argus attend.
func arreterProcessusEleve(pid uint32) error {
	if pid == 0 {
		return nil
	}
	systeme, err := dossierSysteme()
	if err != nil {
		return err
	}
	poignee, err := executerEleve(filepath.Join(systeme, "taskkill.exe"), "/PID", strconv.FormatUint(uint64(pid), 10), "/T", "/F")
	if err != nil {
		return fmt.Errorf("l'arrêt de l'analyse n'a pas abouti: %w", err)
	}
	defer syscall.CloseHandle(poignee)
	if r, err := syscall.WaitForSingleObject(poignee, 10000); err != nil || r == syscall.WAIT_TIMEOUT {
		return fmt.Errorf("l'arrêt de l'analyse n'a pas abouti")
	}
	var code uint32
	if err := syscall.GetExitCodeProcess(poignee, &code); err != nil || code != 0 {
		return fmt.Errorf("l'arrêt de l'analyse n'a pas abouti (code %d)", code)
	}
	return nil
}

// ouvrirCible demande au shell d'ouvrir une adresse, une console ou un
// programme.
//
// Une seule voie pour les trois, parce que le shell les traite de la même
// façon: une adresse ms-settings, un fichier .msc et un exécutable passent
// tous par la même commande. Écrire trois cas particuliers reviendrait à
// réimplémenter ce que Windows fait déjà.
func ouvrirCible(cible string) error {
	cmd := exec.Command("cmd.exe", "/c", "start", "", cible)
	masquerFenetre(cmd)
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("impossible d'ouvrir %s: %w", cible, err)
	}
	// On n'attend pas la fin: l'écran ouvert reste affiché tant que
	// l'utilisateur le veut, et la console n'a pas à rester bloquée derrière.
	go cmd.Wait()
	return nil
}

// selectionnerDansExplorateur ouvre le dossier d'un fichier en le
// présélectionnant, plutôt que d'ouvrir le dossier seul: sur un répertoire qui
// contient cent entrées, retrouver la bonne est justement le travail qu'on
// voulait éviter.
func selectionnerDansExplorateur(chemin string) error {
	cmd := exec.Command("explorer.exe", "/select,"+chemin)
	// L'Explorateur renvoie un code non nul même quand il réussit; on ne le
	// consulte donc pas, et l'existence du fichier a déjà été vérifiée.
	_ = cmd.Start()
	go cmd.Wait()
	return nil
}

// lancerProgramme démarre un programme avec un argument, sans attendre sa fin.
//
// Le passage par le shell ne conviendrait pas ici: une adresse interne de
// navigateur comme chrome://extensions n'est pas un protocole que Windows sait
// ouvrir, c'est un argument que seul le navigateur comprend.
func lancerProgramme(chemin string, args ...string) error {
	cmd := exec.Command(chemin, args...)
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("impossible de lancer %s: %w", filepath.Base(chemin), err)
	}
	go cmd.Wait()
	return nil
}

// prendreReferenceElevee enregistre la référence d'intégrité avec les
// privilèges administrateur.
//
// Certains fichiers surveillés ne sont lisibles qu'ainsi. Une référence prise
// sans ces droits en omettrait une partie, et l'omission ne se verrait pas:
// les fichiers absents de la référence ne sont simplement jamais comparés.
func prendreReferenceElevee(binaire, reference string) error {
	binaire, err := verifierInstallation(binaire)
	if err != nil {
		return err
	}
	poignee, err := executerEleve(binaire, "baseline", "--baseline", reference)
	if err != nil {
		return err
	}
	defer syscall.CloseHandle(poignee)

	// Sans lire ce code, la console annonçait une référence prise alors que la
	// commande avait échoué.
	r, err := syscall.WaitForSingleObject(poignee, 120000)
	if err != nil {
		return err
	}
	if r == syscall.WAIT_TIMEOUT {
		return fmt.Errorf("la prise de référence n'est pas terminée après deux minutes")
	}
	return jugerProcessus(poignee)
}
