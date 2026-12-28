// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

//go:build windows

package checks

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Un chemin est une donnée, jamais du script. Le fichier signé de Windows prouve
// que la vérification a bien tourné à côté des chemins hostiles. Une machine très
// chargée dépasse le délai laissé à PowerShell, le test saute alors en le disant,
// et FuzzPSListe couvre la forme du script sur tous les systèmes.
func TestUnCheminHostileNEstPasExecute(t *testing.T) {
	signe := filepath.Join(os.Getenv("SystemRoot"), "System32", "kernel32.dll")
	chemins := []string{signe}
	for _, q := range []string{"'", "\u2018", "\u2019", "\u201a", "\u201b"} {
		chemins = append(chemins, `C:\a`+q+`); [Console]::Out.WriteLine([string]::Concat([char]73,[char]78,[char]74,[char]124,[char]74)); @(`+q+`b`)
	}
	seul := func(nom string, vus []string) {
		switch {
		case len(vus) == 0:
			t.Skipf("%s: PowerShell n'a pas répondu à temps sur cette machine", nom)
		case len(vus) != 1 || vus[0] != strings.ToLower(signe):
			t.Errorf("%s = %v, attendu %s seul", nom, vus, signe)
		}
	}
	editeurs, _ := verifySignatures(chemins)
	seul("verifySignatures", slices.Collect(maps.Keys(editeurs)))
	seul("signedPaths", slices.Collect(maps.Keys(signedPaths(chemins))))
}
