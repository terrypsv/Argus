// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package checks

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/terrypsv/Argus/internal/model"
)

// Ce test lit les sources plutôt que d'exécuter les contrôles: chacun ne tourne
// que sur son système, et l'oubli à attraper peut être dans n'importe lequel.
func TestAucunControleNonMeneNEstDitReussi(t *testing.T) {
	appel := regexp.MustCompile(`\b(pass|info)\(\s*"([A-Z0-9-]+)"`)
	fichiers, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	lus := 0
	for _, f := range fichiers {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		source, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range appel.FindAllStringSubmatch(string(source), -1) {
			lus++
			// Status connaît les identifiants publiés à tort comme réussis.
			if (model.Finding{ID: m[2], Passed: true}).Status() == model.StateUnevaluated {
				t.Errorf("%s : %s passe par %s, il doit passer par nonEvalue ou errFinding", f, m[2], m[1])
			}
		}
	}
	if lus < 30 {
		t.Fatalf("%d appels lus seulement, le motif de recherche ne correspond plus au code", lus)
	}
}

func TestUnParcoursTronqueSeDeclare(t *testing.T) {
	racine := t.TempDir()
	for _, n := range []string{"a", "b", "c"} {
		if err := os.WriteFile(filepath.Join(racine, n), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	rien := func(string, fs.DirEntry) {}
	if tronque, refus := walkLimited([]string{racine}, 100, rien); tronque || refus != 0 {
		t.Errorf("parcours complet : tronqué %v, %d refus", tronque, refus)
	}
	tronque, refus := walkLimited([]string{racine}, 2, rien)
	if !tronque {
		t.Fatal("un parcours arrêté à sa limite doit le dire")
	}
	if res := parcoursPartiel("SUID-PARTIAL", "titre", tronque, refus); len(res) != 1 || res[0].Status() != model.StateUnevaluated {
		t.Errorf("constat = %+v", res)
	}
	if res := parcoursPartiel("SUID-PARTIAL", "titre", false, 0); res != nil {
		t.Errorf("un parcours complet n'a rien à déclarer : %+v", res)
	}
}

// Un dossier ne se lit pas comme un fichier: c'est un moyen de provoquer une
// lecture impossible sur les trois systèmes, root compris.
func TestUnFichierIllisibleNEstPasDitIntact(t *testing.T) {
	dossier, reference := atelier(t)
	cible := ecrire(t, filepath.Join(dossier, "sudoers"), "root ALL=(ALL) ALL\n")
	poser(t, reference, cible)
	if err := os.Remove(cible); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(cible, 0o700); err != nil {
		t.Fatal(err)
	}

	res := controler(reference)
	if len(res) != 1 || res[0].ID != "INTEG-UNREAD" || res[0].Status() != model.StateUnevaluated {
		t.Fatalf("constats = %+v, attendu INTEG-UNREAD seul", res)
	}
}
