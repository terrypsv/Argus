// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package outil

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// outilTemoin existe sur chaque système et rend son environnement.
func outilTemoin() (nom string, args []string) {
	if runtime.GOOS == "windows" {
		return "cmd", []string{"/c", "set"}
	}
	return "env", nil
}

// Un faux outil placé en tête du PATH ne doit pas être choisi.
func TestLePathNEstPasConsulte(t *testing.T) {
	nom, _ := outilTemoin()
	piege := t.TempDir()
	for _, f := range []string{nom, nom + ".exe"} {
		if err := os.WriteFile(filepath.Join(piege, f), []byte("#!/bin/sh\necho piege\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", piege)
	t.Setenv("SystemRoot", piege)
	t.Setenv("windir", piege)
	t.Chdir(piege)
	chemin, err := Chemin(nom)
	if err != nil {
		t.Fatal(err)
	}
	if !filepath.IsAbs(chemin) || strings.HasPrefix(chemin, piege) {
		t.Errorf("Chemin(%q) = %q", nom, chemin)
	}
	if chemin, err := Chemin("outil-qui-n-existe-pas"); err == nil {
		t.Errorf("outil inconnu trouvé: %s", chemin)
	}
	for _, refuse := range []string{"", "./" + nom, "../" + nom, `..\` + nom} {
		if chemin, err := Chemin(refuse); err == nil {
			t.Errorf("Chemin(%q) = %q, un chemin relatif est refusé", refuse, chemin)
		}
	}
}

// Vérifié sur l'environnement que l'outil reçoit réellement.
func TestLEnvironnementEstReconstruit(t *testing.T) {
	pieges := []string{
		"LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "DYLD_INSERT_LIBRARIES", "BASH_ENV", "PYTHONPATH",
		"COR_ENABLE_PROFILING", "COR_PROFILER", "COR_PROFILER_PATH", "COMPlus_Version", "ARGUS_INCONNUE",
	}
	for _, p := range pieges {
		t.Setenv(p, "piege-argus")
	}
	t.Setenv("PATH", "piege-argus")
	t.Setenv("PSModulePath", "piege-argus")
	t.Setenv("LC_ALL", "fr_FR.UTF-8")

	ctx, fin := context.WithTimeout(context.Background(), 30*time.Second)
	defer fin()
	nom, args := outilTemoin()
	cmd, err := Commande(ctx, nom, args...)
	if err != nil {
		t.Fatal(err)
	}
	sortie, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	if texte := string(sortie); strings.Contains(texte, "piege-argus") || !strings.Contains(strings.ToUpper(texte), "PATH=") {
		t.Errorf("environnement transmis:\n%s", texte)
	}
	if runtime.GOOS != "windows" && strings.Contains(string(sortie), "fr_FR") {
		t.Error("la langue du compte est transmise à l'outil")
	}
}
