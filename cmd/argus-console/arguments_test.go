// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// donneesDEssai donne à la console un dossier de données jetable, avec une
// analyse et une décision.
func donneesDEssai(t *testing.T) (dossier, analyse string) {
	t.Helper()
	base := t.TempDir()
	t.Setenv("AppData", base)
	t.Setenv("XDG_CONFIG_HOME", base)
	t.Setenv("HOME", base)
	t.Setenv("ProgramData", "")
	analyses, err := dossierAnalyses()
	if err != nil {
		t.Fatal(err)
	}
	analyse = filepath.Join(analyses, "2026-12-28T10-00-00.json")
	dossier = filepath.Dir(analyses)
	for f, contenu := range map[string]string{
		analyse: `{"tool":"Argus","started_at":"2026-12-28T10:00:00Z","findings":[{"id":"RUN-SUSP","severity":"HIGH"}]}`,
		filepath.Join(dossier, "argus-exceptions.json"): `{"exceptions":[{"id":"DISK-LOW-C","reason":"essai"}]}`,
	} {
		if err := os.WriteFile(f, []byte(contenu), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dossier, analyse
}

// La page ne peut pas faire faire à Go ce que l'interface ne propose pas.
func TestLesArgumentsDeLaPageSontVerifies(t *testing.T) {
	_, analyse := donneesDEssai(t)
	a := NouvelleApp("essai")
	a.binaire = filepath.Join(t.TempDir(), "absent.exe") // jamais atteint par un refus

	quand := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	if rapportDuConstat("RUN-SUSP", quand) != analyse {
		t.Error("un constat présent n'est pas reconnu")
	}
	if rapportDuConstat("RUN-SUSP", quand.Add(time.Second)) != "" {
		t.Error("une décision porte sur une autre analyse que celle affichée")
	}
	refus := map[string]error{
		"assumer un constat inconnu":   a.Accepter("INTEG-TAMPERED", "motif", "", 0, quand, true),
		"assumer une option":           a.Accepter("--exceptions", "motif", "", 0, quand, false),
		"révoquer ce qui n'existe pas": a.Revoquer("RUN-SUSP"),
		"profil inconnu":               a.EnregistrerReglages(Reglages{Profil: "serveur"}),
		"durée négative":               a.EnregistrerReglages(Reglages{Profil: "audit", JoursConserves: -1}),
		"emplacement réseau":           a.OuvrirEmplacement(`\\serveur\partage\x`),
		"emplacement avec option":      a.OuvrirEmplacement(`C:\Windows" /root,"C:\`),
		"emplacement remontant":        a.OuvrirEmplacement(`C:\Windows\..\Windows`),
		"emplacement relatif":          a.OuvrirEmplacement(`x.txt`),
	}
	_, refus["comparer un fichier quelconque"] = a.ComparerAnalyses(analyse, `C:\Windows\win.ini`)
	_, refus["comparer avec une option"] = a.ComparerAnalyses("--json", analyse)
	_, refus["charger un fichier quelconque"] = a.ChargerAnalyse(`C:\Windows\win.ini`)
	for nom, err := range refus {
		if err == nil {
			t.Errorf("%s: accepté", nom)
		}
	}
	if err := a.EnregistrerReglages(Reglages{Profil: "audit"}); err != nil {
		t.Errorf("réglage valide refusé: %v", err)
	}
}

func TestProgramDataNEstPasRepris(t *testing.T) {
	partage := t.TempDir()
	if err := os.MkdirAll(filepath.Join(partage, "Argus"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(partage, "Argus", "argus-baseline.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	dossier, _ := donneesDEssai(t)
	t.Setenv("ProgramData", partage)
	if _, err := dossierDonnees(); err != nil {
		t.Fatal(err)
	}
	if fichierExiste(filepath.Join(dossier, "argus-baseline.json")) {
		t.Error("une référence déposée dans ProgramData a été adoptée")
	}
}

func TestUnReglageFalsifieRevientAuProfilOrdinaire(t *testing.T) {
	dossier, _ := donneesDEssai(t)
	if err := os.WriteFile(filepath.Join(dossier, "reglages.json"), []byte(`{"profil":"\"><script>"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := lireReglages(); r.Profil != "workstation" {
		t.Errorf("profil = %q", r.Profil)
	}
}
