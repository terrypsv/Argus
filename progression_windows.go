// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package main

import (
	"fmt"
	"io"
	"os"
	"syscall"
)

// ouvrirProgression rejoint le tube nommé que la console a créé.
//
// SECURITY_SQOS_PRESENT sans niveau vaut SECURITY_ANONYMOUS. Sans lui, celui qui
// tient le tube pourrait emprunter l'identité d'une analyse administrateur.
func ouvrirProgression(jeton string) (io.WriteCloser, error) {
	if !formeJeton.MatchString(jeton) {
		return nil, fmt.Errorf("--progression est réservée à la console Argus")
	}
	const securitySQOSPresent = 0x00100000
	nom, err := syscall.UTF16PtrFromString(`\\.\pipe\argus-` + jeton)
	if err != nil {
		return nil, err
	}
	h, err := syscall.CreateFile(nom, syscall.GENERIC_WRITE, 0, nil, syscall.OPEN_EXISTING, securitySQOSPresent, 0)
	if err != nil {
		return nil, fmt.Errorf("la console Argus n'écoute pas: %w", err)
	}
	return os.NewFile(uintptr(h), "progression"), nil
}
