// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

//go:build !windows

package outil

import (
	"fmt"
	"os"
	"runtime"
	"strings"
)

// dossiersSysteme sont ceux que le gestionnaire de paquets ou le système
// remplit. /usr/local en est absent: sous macOS, Homebrew le donne souvent à un
// compte ordinaire. Le dernier est celui de NixOS, qui n'a pas les autres.
var dossiersSysteme = []string{"/usr/sbin", "/usr/bin", "/sbin", "/bin", "/run/current-system/sw/bin"}

func dossiers(string) []string { return dossiersSysteme }

func fichier(nom string) string { return nom }

func verifier(chemin string) (string, error) {
	fi, err := os.Stat(chemin)
	if err != nil {
		return "", err
	}
	switch m := fi.Mode(); {
	case !m.IsRegular() || m.Perm()&0o111 == 0:
		return "", fmt.Errorf("%s n'est pas un programme", chemin)
	case m.Perm()&0o002 != 0:
		return "", fmt.Errorf("%s est modifiable par tous, il n'est pas lancé", chemin)
	}
	return chemin, nil
}

func dossierNeutre() string { return "/" }

func memeVariable(a, b string) bool { return a == b }

// environnement ne garde que le compte. En sont absents LD_PRELOAD,
// DYLD_INSERT_LIBRARIES et toutes les variables qui changent ce qu'un programme
// charge.
//
// La langue est fixée: ufw répond "État : actif" à un compte français, ce qui
// n'était pas reconnu. macOS n'a pas de C.UTF-8, et y rendrait les noms accentués
// en codes sous C seul.
func environnement(recu []string) []string {
	langue := "C.UTF-8"
	if runtime.GOOS == "darwin" {
		langue = "en_US.UTF-8"
	}
	return append(garder(recu, "HOME", "USER", "LOGNAME", "TMPDIR", "TZ"),
		"PATH="+strings.Join(dossiersSysteme, ":"),
		"LANG="+langue,
		"LC_ALL="+langue,
	)
}
