// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package engine

import (
	"strings"
	"testing"

	"github.com/terrypsv/Argus/internal/model"
)

// Le défaut d'origine: une analyse qui n'a rien pu lire affichait des réussites.
func TestUneAnalyseAveugleNeParaitPasReussie(t *testing.T) {
	aveugle := func(id string) CheckFunc {
		return func(*Context) []model.Finding {
			return []model.Finding{{ID: id, State: model.StateUnevaluated}}
		}
	}
	rep := New([]Check{
		{Name: "contexte", Category: "system", Fn: func(*Context) []model.Finding {
			return []model.Finding{{ID: "PRIV-USER", Passed: true, State: model.StateInfo}}
		}},
		{Name: "pare-feu", Category: "network", Fn: func(*Context) []model.Finding {
			// Deux écarts, mais un seul contrôle dans la couverture.
			return []model.Finding{
				{ID: "FW-OFF", Severity: model.SevHigh},
				{ID: "NET-X", Severity: model.SevLow},
			}
		}},
		{Name: "disque", Category: "disk", Fn: aveugle("BL-UNKNOWN")},
		{Name: "intégrité", Category: "integrity", Fn: aveugle("INTEG-NOBASE")},
		{Name: "panique", Category: "process", Fn: func(*Context) []model.Finding { panic("essai") }},
	}, Config{}).Run()

	if rep.Counts["passed"] != 0 || rep.Counts["unevaluated"] != 3 || rep.Counts["errors"] != 1 {
		t.Errorf("compteurs = %v", rep.Counts)
	}
	if rep.Integrity.Controls != 1 || rep.Integrity.Evaluated != 0 {
		t.Errorf("couverture intégrité = %d/%d, attendu 0/1", rep.Integrity.Evaluated, rep.Integrity.Controls)
	}
	if rep.Hardening.Controls != 3 || rep.Hardening.Evaluated != 1 {
		t.Errorf("couverture durcissement = %d/%d, attendu 1/3", rep.Hardening.Evaluated, rep.Hardening.Controls)
	}
	if !strings.Contains(rep.Verdict, "dans ce qui a pu être vérifié") {
		t.Errorf("le verdict doit borner ce qu'il affirme : %q", rep.Verdict)
	}
}
