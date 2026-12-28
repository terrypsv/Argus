// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

//go:build windows

package checks

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Un chemin est une donnée, jamais du script. Le fichier signé de Windows prouve
// que la vérification a bien tourné à côté du chemin hostile.
func TestUnCheminHostileNEstPasExecute(t *testing.T) {
	signe := filepath.Join(os.Getenv("SystemRoot"), "System32", "kernel32.dll")
	for _, q := range []string{"'", "\u2018", "\u2019", "\u201a", "\u201b"} {
		hostile := `C:\a` + q + `); [Console]::Out.WriteLine([string]::Concat([char]73,[char]78,[char]74,[char]124,[char]74)); @(` + q + `b`
		chemins := []string{hostile, signe}

		editeurs, ok := verifySignatures(chemins)
		if !ok {
			t.Skip("PowerShell n'a pas répondu sur cette machine")
		}
		if _, vu := editeurs[strings.ToLower(signe)]; !vu || len(editeurs) != 1 {
			t.Errorf("%U: verifySignatures = %v, attendu %s seul", []rune(q), editeurs, signe)
		}
		if s := signedPaths(chemins); !s[strings.ToLower(signe)] || len(s) != 1 {
			t.Errorf("%U: signedPaths = %v, attendu %s seul", []rune(q), s, signe)
		}
	}
}
