// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestVerifierDans(t *testing.T) {
	poser := func(t *testing.T, dossier, contenu, empreinte string) string {
		t.Helper()
		if err := os.MkdirAll(dossier, 0o700); err != nil {
			t.Fatal(err)
		}
		exe := filepath.Join(dossier, "argus.exe")
		if err := os.WriteFile(exe, []byte(contenu), 0o600); err != nil {
			t.Fatal(err)
		}
		if empreinte != "" {
			m := fmt.Sprintf(`{"fichiers":{"argus.exe":%q}}`, empreinte)
			if err := os.WriteFile(filepath.Join(dossier, "integrite.json"), []byte(m), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return exe
	}
	somme := sha256.Sum256([]byte("argus"))
	juste := hex.EncodeToString(somme[:])
	racine := t.TempDir()
	protege := filepath.Join(racine, "Programmes")

	if _, err := verifierDans(poser(t, filepath.Join(protege, "Argus"), "argus", juste), protege); err != nil {
		t.Errorf("installation saine refusée: %v", err)
	}
	for nom, exe := range map[string]string{
		"hors du dossier":       poser(t, filepath.Join(racine, "Ailleurs"), "argus", juste),
		"nom de dossier voisin": poser(t, filepath.Join(racine, "Programmes2"), "argus", juste),
		"fichier changé":        poser(t, filepath.Join(protege, "Change"), "autre", juste),
		"sans manifeste":        poser(t, filepath.Join(protege, "Nu"), "argus", ""),
		"absent":                filepath.Join(protege, "Absent", "argus.exe"),
	} {
		if _, err := verifierDans(exe, protege); err == nil {
			t.Errorf("%s: accepté", nom)
		}
	}
}

func TestProgramFilesEtSystemeNeDependentPasDeLEnvironnement(t *testing.T) {
	for _, v := range []string{"ProgramFiles", "ProgramW6432", "SystemRoot", "windir"} {
		t.Setenv(v, `C:\piege`)
	}
	for nom, lire := range map[string]func() (string, error){"ProgramFiles": programFiles, "System32": dossierSysteme} {
		d, err := lire()
		if err != nil || !filepath.IsAbs(d) || d == `C:\piege` {
			t.Errorf("%s = %q, %v", nom, d, err)
		}
		if fi, err := os.Stat(d); err != nil || !fi.IsDir() {
			t.Errorf("%s: %q n'est pas un dossier", nom, d)
		}
	}
}

func TestTube(t *testing.T) {
	attendre := func(t *testing.T, fini <-chan []string) []string {
		t.Helper()
		select {
		case l := <-fini:
			return l
		case <-time.After(10 * time.Second):
			t.Fatal("la lecture du tube ne se termine pas")
			return nil
		}
	}
	ecouter := func(t *testing.T) (*tube, <-chan []string) {
		t.Helper()
		tb, err := creerTube()
		if err != nil {
			t.Fatal(err)
		}
		fini := make(chan []string, 1)
		go func() {
			var lignes []string
			tb.lire(func(l string) { lignes = append(lignes, l) })
			fini <- lignes
		}()
		return tb, fini
	}

	t.Run("étapes reçues", func(t *testing.T) {
		tb, fini := ecouter(t)
		f, err := os.OpenFile(tb.chemin(), os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprint(f, "\u2026 firewall\n\u2026 uac\n")
		f.Close()
		if l := attendre(t, fini); !slices.Equal(l, []string{"\u2026 firewall", "\u2026 uac"}) {
			t.Errorf("lignes = %q", l)
		}
	})
	t.Run("analyse jamais lancée", func(t *testing.T) {
		tb, fini := ecouter(t)
		tb.liberer()
		if l := attendre(t, fini); len(l) != 0 {
			t.Errorf("lignes = %q", l)
		}
	})
}

func TestParametresGardeLesArgumentsEntiers(t *testing.T) {
	obtenu := parametres([]string{"scan", "--json", `C:\Users\Zoé Dupont\a "b".json`, ""})
	if attendu := `scan --json "C:\Users\Zoé Dupont\a \"b\".json" ""`; obtenu != attendu {
		t.Errorf("parametres = %s, attendu %s", obtenu, attendu)
	}
}
