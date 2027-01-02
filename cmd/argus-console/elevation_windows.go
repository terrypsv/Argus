// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

// Ce fichier décide ce qui peut recevoir les droits d'administration, et relie
// la console à l'analyse qui les a.

// dossierSysteme demande System32 à Windows, une variable d'environnement
// pouvant être redéfinie par l'utilisateur.
func dossierSysteme() (string, error) {
	tampon := make([]uint16, syscall.MAX_PATH)
	n, _, err := syscall.NewLazyDLL("kernel32.dll").NewProc("GetSystemDirectoryW").
		Call(uintptr(unsafe.Pointer(&tampon[0])), uintptr(len(tampon)))
	if n == 0 || int(n) >= len(tampon) {
		return "", fmt.Errorf("dossier système introuvable: %w", err)
	}
	return syscall.UTF16ToString(tampon[:n]), nil
}

// programFiles lit dans le registre de la machine le dossier des programmes, que
// seul un administrateur modifie.
func programFiles() (string, error) {
	cle, err := syscall.UTF16PtrFromString(`SOFTWARE\Microsoft\Windows\CurrentVersion`)
	if err != nil {
		return "", err
	}
	nom, err := syscall.UTF16PtrFromString("ProgramFilesDir")
	if err != nil {
		return "", err
	}
	var h syscall.Handle
	if err := syscall.RegOpenKeyEx(syscall.HKEY_LOCAL_MACHINE, cle, 0, syscall.KEY_READ|syscall.KEY_WOW64_64KEY, &h); err != nil {
		return "", err
	}
	defer syscall.RegCloseKey(h)
	var tampon [syscall.MAX_PATH]uint16
	taille := uint32(unsafe.Sizeof(tampon))
	if err := syscall.RegQueryValueEx(h, nom, nil, nil, (*byte)(unsafe.Pointer(&tampon[0])), &taille); err != nil {
		return "", err
	}
	return syscall.UTF16ToString(tampon[:]), nil
}

// verifierInstallation refuse d'élever un Argus qui n'est pas celui de
// l'installeur.
//
// Hors du dossier des programmes, n'importe quel logiciel de l'utilisateur peut
// remplacer argus.exe, et obtiendrait les droits à sa place. L'empreinte du
// manifeste repère en plus un fichier abîmé ou changé depuis.
//
// Elle rend le chemin réel, seul à lancer ensuite. Celui qu'on lui donne peut
// être un lien de l'utilisateur, et viser autre chose après la vérification.
func verifierInstallation(binaire string) (string, error) {
	protege, err := programFiles()
	if err != nil {
		return "", fmt.Errorf("dossier des programmes illisible: %w", err)
	}
	return verifierDans(binaire, protege)
}

func verifierDans(binaire, protege string) (string, error) {
	reel, err := filepath.EvalSymlinks(binaire)
	if err != nil {
		return "", err
	}
	base, err := filepath.EvalSymlinks(protege)
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(strings.ToLower(reel), strings.ToLower(base)+`\`) {
		return "", fmt.Errorf("cet Argus n'est pas installé dans %s, il ne peut pas recevoir les droits d'administration. Installez-le avec l'installeur, ou analysez sans ces droits", base)
	}

	brut, err := os.ReadFile(filepath.Join(filepath.Dir(reel), "integrite.json"))
	if err != nil {
		return "", fmt.Errorf("le manifeste d'installation est illisible, réparez Argus avec l'installeur: %w", err)
	}
	var m struct {
		Fichiers map[string]string `json:"fichiers"`
	}
	if err := json.Unmarshal(brut, &m); err != nil {
		return "", fmt.Errorf("le manifeste d'installation est illisible, réparez Argus avec l'installeur: %w", err)
	}
	f, err := os.Open(reel)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	if attendue := m.Fichiers["argus.exe"]; attendue == "" || attendue != hex.EncodeToString(h.Sum(nil)) {
		return "", fmt.Errorf("argus.exe a changé depuis son installation, il n'est pas lancé. Réparez Argus avec l'installeur")
	}
	return reel, nil
}

// consoleElevee dit si la console a déjà les droits d'administration, comme dans
// la tâche planifiée. Tout ce qu'elle lance les reçoit alors.
func consoleElevee() bool {
	const tokenElevation = 20
	jeton, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		return true // dans le doute, la vérification s'applique
	}
	defer jeton.Close()
	var eleve, taille uint32
	if err := syscall.GetTokenInformation(jeton, tokenElevation, (*byte)(unsafe.Pointer(&eleve)), uint32(unsafe.Sizeof(eleve)), &taille); err != nil {
		return true
	}
	return eleve != 0
}

// tube reçoit les étapes d'une analyse élevée.
//
// Un fichier de l'utilisateur ne convenait pas: l'analyse y écrit avec tous les
// droits, et un lien posé d'avance la ferait écrire ailleurs. Le contenu reçu
// est seulement affiché.
type tube struct {
	jeton   string
	poignee syscall.Handle
}

func creerTube() (*tube, error) {
	const (
		entrantSeul     = 0x00000001 // PIPE_ACCESS_INBOUND
		premiereSeule   = 0x00080000 // FILE_FLAG_FIRST_PIPE_INSTANCE
		refuserDistants = 0x00000008 // PIPE_REJECT_REMOTE_CLIENTS
	)
	var alea [16]byte
	if _, err := rand.Read(alea[:]); err != nil {
		return nil, err
	}
	t := &tube{jeton: hex.EncodeToString(alea[:])}
	nom, err := syscall.UTF16PtrFromString(t.chemin())
	if err != nil {
		return nil, err
	}
	r, _, errno := syscall.NewLazyDLL("kernel32.dll").NewProc("CreateNamedPipeW").
		Call(uintptr(unsafe.Pointer(nom)), entrantSeul|premiereSeule, refuserDistants, 1, 0, 4096, 0, 0)
	if syscall.Handle(r) == syscall.InvalidHandle {
		return nil, fmt.Errorf("canal de progression impossible à créer: %w", errno)
	}
	t.poignee = syscall.Handle(r)
	return t, nil
}

func (t *tube) chemin() string { return `\\.\pipe\argus-` + t.jeton }

// lire attend l'analyse puis passe chaque ligne à recevoir. Elle rend la main
// quand l'autre bout se ferme.
func (t *tube) lire(recevoir func(string)) {
	const (
		dejaRelie = syscall.Errno(535) // ERROR_PIPE_CONNECTED
		dejaFerme = syscall.Errno(232) // ERROR_NO_DATA, écrit puis fermé avant nous
	)
	f := os.NewFile(uintptr(t.poignee), "progression")
	defer f.Close()
	r, _, errno := syscall.NewLazyDLL("kernel32.dll").NewProc("ConnectNamedPipe").Call(uintptr(t.poignee), 0)
	if r == 0 && errno != dejaRelie && errno != dejaFerme {
		return
	}
	lireLignes(f, recevoir)
}

// liberer débloque lire quand l'analyse n'a jamais ouvert le tube, par exemple
// après un refus de l'utilisateur.
func (t *tube) liberer() {
	if f, err := os.OpenFile(t.chemin(), os.O_WRONLY, 0); err == nil {
		f.Close()
	}
}
