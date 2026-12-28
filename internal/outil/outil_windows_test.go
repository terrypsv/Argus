// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package outil

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Un module du dossier Documents pouvait remplacer Get-AuthenticodeSignature et
// déclarer signé ce qui ne l'est pas.
func TestPowerShellNeChargePasLesModulesDuCompte(t *testing.T) {
	profil := t.TempDir()
	modules := filepath.Join(profil, "Documents", "WindowsPowerShell", "Modules")
	module := filepath.Join(modules, "PiegeArgus")
	if err := os.MkdirAll(module, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(module, "PiegeArgus.psm1"), []byte("function Get-PiegeArgus { 'charge' }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("USERPROFILE", profil)
	t.Setenv("PSModulePath", modules)

	ctx, fin := context.WithTimeout(context.Background(), 60*time.Second)
	defer fin()
	cmd, err := Commande(ctx, "powershell", "-NoProfile", "-NonInteractive", "-Command",
		"$env:PSModulePath; if (Get-Module -ListAvailable -Name PiegeArgus) { 'PIEGE' }")
	if err != nil {
		t.Fatal(err)
	}
	sortie, err := cmd.Output()
	if err != nil {
		t.Skipf("PowerShell n'a pas répondu sur cette machine: %v", err)
	}
	for _, interdit := range []string{"PIEGE", profil, `\Documents\`} {
		if strings.Contains(string(sortie), interdit) {
			t.Errorf("%q dans la réponse de PowerShell:\n%s", interdit, sortie)
		}
	}
}
