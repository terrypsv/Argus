// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/terrypsv/Argus/internal/engine"
	"github.com/terrypsv/Argus/internal/model"
)

// lancer exécute une commande d'Argus dans le processus du test, sorties
// écartées, et rend son code.
func lancer(t *testing.T, args ...string) int {
	t.Helper()
	rebut, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	avant, sortie, erreur := os.Args, os.Stdout, os.Stderr
	os.Args, os.Stdout, os.Stderr = append([]string{"argus"}, args...), rebut, rebut
	defer func() {
		os.Args, os.Stdout, os.Stderr = avant, sortie, erreur
		rebut.Close()
	}()
	return run()
}

func TestCodesDeSortie(t *testing.T) {
	// Une machine fictive: un écart de durcissement, un indice d'altération, un
	// contrôle aveugle. Les seuils se jugent sur elle, pas sur la vraie.
	precedent := controles
	controles = func() []engine.Check {
		return []engine.Check{{Name: "essai", Category: "system", Fn: func(*engine.Context) []model.Finding {
			return []model.Finding{
				{ID: "FW-NONE", Category: "network", Severity: model.SevHigh, State: model.StateFailed},
				{ID: "INTEG-TAMPERED", Category: "integrity", Severity: model.SevHigh, State: model.StateFailed},
				{ID: "FW-UNKNOWN", Category: "network", State: model.StateUnevaluated},
			}
		}}}
	}
	t.Cleanup(func() { controles = precedent })
	t.Chdir(t.TempDir())

	ecrire := func(nom string, constats ...model.Finding) {
		brut, err := json.Marshal(model.Report{Findings: constats})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(nom, brut, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ecrire("avant.json")
	ecrire("apres.json", model.Finding{ID: "RUN-SUSP", Severity: model.SevHigh, State: model.StateFailed})
	for nom, brut := range map[string]string{
		"illisible.json": `{"version":2,"exceptions":[{"id":"FW-NONE","reason":"essai","expires":"demain","evidence":[]}]}`,
		"futur.json":     `{"version":99,"exceptions":[]}`,
	} {
		if err := os.WriteFile(nom, []byte(brut), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Un dossier ne s'ouvre pas en écriture, root compris.
	if err := os.Mkdir("dossier", 0o700); err != nil {
		t.Fatal(err)
	}
	absent := filepath.Join("absent", "rapport")

	cas := []struct {
		nom     string
		attendu int
		args    []string
	}{
		{"analyse simple", codeOK, []string{"scan", "--quiet"}},
		{"analyse et rapports", codeOK, []string{"scan", "--quiet", "--out", "rapports"}},
		{"aide", codeOK, []string{"--help"}},
		{"aide d'une commande", codeOK, []string{"scan", "--help"}},
		{"version", codeOK, []string{"--version"}},

		{"commande inconnue", codeUsage, []string{"sacn"}},
		{"option inconnue", codeUsage, []string{"scan", "--fail-undre", "80"}},
		{"option inconnue sans commande", codeUsage, []string{"--inconnue"}},
		{"valeur mal formée", codeUsage, []string{"scan", "--fail-under", "beaucoup"}},
		{"profil inconnu", codeUsage, []string{"scan", "--profile", "serveur"}},
		{"profil inconnu pour serve", codeUsage, []string{"serve", "--profile", "serveur"}},
		{"argument avant un seuil", codeUsage, []string{"scan", "rapports", "--fail-under", "100"}},
		{"accept sans identifiant", codeUsage, []string{"accept", "--reason", "essai"}},
		{"accept sans motif", codeUsage, []string{"accept", "FW-NONE"}},
		{"accept, options après un surplus", codeUsage, []string{"accept", "FW-NONE", "--reason", "essai", "FW-ON"}},
		{"unaccept sans identifiant", codeUsage, []string{"unaccept"}},
		{"unaccept d'un identifiant absent", codeUsage, []string{"unaccept", "FW-NONE"}},
		{"diff à un seul rapport", codeUsage, []string{"diff", "avant.json"}},
		{"diff à trois rapports", codeUsage, []string{"diff", "avant.json", "apres.json", "avant.json"}},
		{"diff, option perdue", codeUsage, []string{"diff", "--json", "d.json", "avant.json", "apres.json", "--fail-on-change"}},

		{"progression vers un fichier", codeUsage, []string{"scan", "--quiet", "--progression", "avant.json"}},
		{"progression sans console, affichage seul", codeOK, []string{"scan", "--quiet", "--progression", "0123456789abcdef0123456789abcdef"}},

		{"note sous le seuil", codeNote, []string{"scan", "--quiet", "--fail-under", "101"}},
		{"intégrité sous le seuil", codeIntegrite, []string{"scan", "--quiet", "--fail-under-integrity", "100"}},
		{"trop de non évalués", codeNonEvalues, []string{"scan", "--quiet", "--max-unevaluated", "0"}},
		{"changement à examiner", codeChangement, []string{"diff", "avant.json", "apres.json", "--fail-on-change"}},
		{"changement sans l'option", codeOK, []string{"diff", "avant.json", "apres.json"}},

		{"JSON non écrit", codeEchec, []string{"scan", "--quiet", "--json", "dossier"}},
		{"Markdown non écrit", codeEchec, []string{"scan", "--quiet", "--md", absent}},
		{"JSON non écrit, Markdown écrit", codeEchec, []string{"scan", "--quiet", "--json", absent, "--md", "ecrit.md"}},
		{"dossier de sortie impossible", codeEchec, []string{"scan", "--quiet", "--out", "avant.json"}},
		{"référence non écrite", codeEchec, []string{"baseline", "--baseline", absent}},
		{"exception non écrite", codeEchec, []string{"accept", "FW-NONE", "--reason", "essai", "--exceptions", absent}},
		{"accept sans rapport lisible", codeEchec, []string{"accept", "FW-NONE", "--reason", "essai", "--report", "manque.json"}},
		{"accept d'un identifiant que rien ne signale", codeUsage, []string{"accept", "FW-NONNE", "--reason", "essai"}},
		{"accept d'une altération sans confirmation", codeUsage, []string{"accept", "INTEG-TAMPERED", "--reason", "essai"}},
		{"accept d'une altération sans échéance", codeUsage, []string{"accept", "INTEG-TAMPERED", "--reason", "essai", "--integrity"}},
		{"accept d'une altération trop longtemps", codeUsage, []string{"accept", "INTEG-TAMPERED", "--reason", "essai", "--integrity", "--days", "91"}},
		{"accept d'une altération sans ses preuves", codeUsage, []string{"accept", "INTEG-TAMPERED", "--reason", "essai", "--integrity", "--days", "9", "--whole-id"}},
		{"accept d'une altération confirmée", codeOK, []string{"accept", "INTEG-TAMPERED", "--reason", "essai", "--integrity", "--days", "9", "--exceptions", "e.json"}},
		{"accept d'un identifiant inconnu confirmé", codeOK, []string{"accept", "FW-NONNE", "--reason", "essai", "--unknown-id", "--exceptions", "e.json"}},
		{"échéance illisible", codeEchec, []string{"exceptions", "--exceptions", "illisible.json"}},
		{"exceptions d'un format futur", codeEchec, []string{"exceptions", "--exceptions", "futur.json"}},
		{"rapport illisible", codeEchec, []string{"diff", "manque.json", "apres.json"}},
		{"comparaison non écrite", codeEchec, []string{"diff", "avant.json", "apres.json", "--json", "dossier"}},
		{"rapport absent pour serve", codeEchec, []string{"serve", "--report", "manque.json"}},

		{"une alerte prime sur un rapport non écrit", codeIntegrite,
			[]string{"scan", "--quiet", "--json", "dossier", "--fail-under-integrity", "100"}},
	}
	for _, c := range cas {
		t.Run(c.nom, func(t *testing.T) {
			if code := lancer(t, c.args...); code != c.attendu {
				t.Errorf("argus %v sort en %d, attendu %d", c.args, code, c.attendu)
			}
		})
	}
}
