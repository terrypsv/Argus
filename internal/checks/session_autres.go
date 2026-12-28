//go:build !windows

// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package checks

import "errors"

// Terminer n'a rien à fermer hors de Windows, seul à garder une session ouverte
// pendant l'analyse.
func Terminer() {}

func psCmd(string) (string, error) {
	return "", errors.New("PowerShell n'est interrogé que sous Windows")
}
