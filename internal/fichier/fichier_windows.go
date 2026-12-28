// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package fichier

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

// Privilegie dit si Argus a les droits d'administration. C'est une variable pour
// que les essais passent par les deux chemins sur n'importe quelle machine.
var Privilegie = func() bool {
	const tokenElevation = 20
	jeton, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		return true
	}
	defer jeton.Close()
	var eleve, taille uint32
	if err := syscall.GetTokenInformation(jeton, tokenElevation, (*byte)(unsafe.Pointer(&eleve)), uint32(unsafe.Sizeof(eleve)), &taille); err != nil {
		return true
	}
	return eleve != 0
}

func estPeripherique(chemin string) bool {
	return strings.EqualFold(filepath.Base(chemin), "NUL")
}

// lienDuSysteme refuse tout lien. Savoir qui a posé une jonction demanderait de
// lire ses droits, et aucun chemin où Argus écrit n'en traverse d'ordinaire.
func lienDuSysteme(fs.FileInfo) bool { return false }

// Sous Windows, un fichier créé par une analyse élevée hérite des droits de son
// dossier, l'utilisateur y a donc déjà accès chez lui.
func rendre(*os.Root, *os.File) error { return nil }

func rendreDossier(*os.Root, string) error { return nil }
