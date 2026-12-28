// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package webui

import (
	"syscall"
	"unsafe"
)

// privilegie dit si le navigateur ouvert d'ici recevrait les droits
// d'administration.
func privilegie() bool {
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
