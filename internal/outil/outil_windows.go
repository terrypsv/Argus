// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package outil

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"unsafe"
)

// system32 demande son dossier à Windows. La variable SystemRoot ne convient
// pas: un utilisateur peut la redéfinir pour son compte, et une tâche planifiée
// élevée en hérite.
var system32 = sync.OnceValue(func() string {
	proc := syscall.NewLazyDLL("kernel32.dll").NewProc("GetSystemDirectoryW")
	tampon := make([]uint16, syscall.MAX_PATH)
	n, _, _ := proc.Call(uintptr(unsafe.Pointer(&tampon[0])), uintptr(len(tampon)))
	if n == 0 || int(n) >= len(tampon) {
		return `C:\Windows\System32`
	}
	return syscall.UTF16ToString(tampon[:n])
})

func powershell() string { return filepath.Join(system32(), "WindowsPowerShell", "v1.0") }

func dossiers(nom string) []string {
	if strings.EqualFold(nom, "powershell") {
		return []string{powershell()}
	}
	return []string{system32()}
}

func fichier(nom string) string {
	if filepath.Ext(nom) == "" {
		return nom + ".exe"
	}
	return nom
}

func verifier(chemin string) (string, error) {
	fi, err := os.Stat(chemin)
	if err != nil {
		return "", err
	}
	if !fi.Mode().IsRegular() {
		return "", fmt.Errorf("%s n'est pas un fichier", chemin)
	}
	return chemin, nil
}

func dossierNeutre() string { return system32() }

func memeVariable(a, b string) bool { return strings.EqualFold(a, b) }

// environnement garde ce qui décrit la machine et le compte. En sont absents
// notamment COR_PROFILER et ses variantes, qui font charger une bibliothèque à
// tout programme .NET, PowerShell compris.
func environnement(recu []string) []string {
	windows := filepath.Dir(system32())
	env := garder(recu,
		"TEMP", "TMP", "USERNAME", "USERDOMAIN", "USERPROFILE", "HOMEDRIVE", "HOMEPATH",
		"APPDATA", "LOCALAPPDATA", "COMPUTERNAME", "PROCESSOR_ARCHITECTURE", "NUMBER_OF_PROCESSORS", "OS")
	return append(env,
		"SystemRoot="+windows,
		"windir="+windows,
		"SystemDrive="+filepath.VolumeName(windows),
		"ComSpec="+filepath.Join(system32(), "cmd.exe"),
		"PATHEXT=.COM;.EXE",
		"PATH="+strings.Join([]string{system32(), windows, filepath.Join(system32(), "Wbem"), powershell()}, ";"),
		// Sans elle, PowerShell charge d'abord les modules du dossier Documents.
		"PSModulePath="+filepath.Join(powershell(), "Modules"),
	)
}
