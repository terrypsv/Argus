// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

//go:build windows

package setup

import (
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func TestSeulProgramFilesRecoitLesDroits(t *testing.T) {
	base, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		t.Fatal(err)
	}
	ailleurs := t.TempDir()
	// Une variable redéfinie ne doit pas faire passer un dossier pour protégé.
	t.Setenv("ProgramFiles", ailleurs)
	t.Setenv("ProgramW6432", ailleurs)
	for chemin, niveau := range map[string]string{
		filepath.Join(base, "Argus", "argus-console.exe"):       "HIGHEST",
		filepath.Join(ailleurs, "Argus", "argus-console.exe"):   "LIMITED",
		base + `X\Argus\argus-console.exe`:                      "LIMITED",
		filepath.Join(base, "..", "Argus", "argus-console.exe"): "LIMITED",
		base + ` (x86)\Argus\argus-console.exe`:                 "LIMITED",
	} {
		if got := niveauTache(chemin); got != niveau {
			t.Errorf("%s: %s, attendu %s", chemin, got, niveau)
		}
	}
}
