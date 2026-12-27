// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package report

import (
	"testing"

	"github.com/terrypsv/Argus/internal/model"
)

// Analyser un jour en administrateur et le lendemain sans droits ne corrige
// rien: l'écart que l'on ne voit plus n'est pas résolu.
func TestUnControleDevenuAveugleNEstPasUneResolution(t *testing.T) {
	ecart := model.Finding{ID: "BL-OFF", Severity: model.SevMedium}
	aveugle := model.Finding{ID: "BL-UNKNOWN", State: model.StateUnevaluated}

	d := Compare(mkReport(ecart), mkReport(aveugle))
	if findChange(t, d, KindResolved, "BL-OFF") != nil {
		t.Error("un écart non vérifié est annoncé comme résolu")
	}
	if c := findChange(t, d, KindBlind, "BL-UNKNOWN"); c == nil || !c.Alarming {
		t.Errorf("le contrôle perdu doit être annoncé : %+v", d.Changes)
	}

	// Déjà aveugle avant: rien de nouveau, sauf l'écart qu'on ne voit plus.
	if d := Compare(mkReport(aveugle), mkReport(aveugle)); len(d.Changes) != 0 {
		t.Errorf("changements = %+v, attendu aucun", d.Changes)
	}
	d = Compare(mkReport(ecart, aveugle), mkReport(aveugle))
	if findChange(t, d, KindBlind, "BL-OFF") == nil {
		t.Errorf("l'écart disparu sans vérification doit être nommé : %+v", d.Changes)
	}

	// Vérifié et corrigé: c'est bien une résolution.
	d = Compare(mkReport(ecart), mkReport(model.Finding{ID: "BL-ON", Passed: true}))
	if findChange(t, d, KindResolved, "BL-OFF") == nil {
		t.Error("un écart corrigé doit être annoncé comme résolu")
	}
}

func TestUnInventairePerduNeFermePasLesPorts(t *testing.T) {
	d := Compare(
		mkReport(model.Finding{ID: "NET-LISTEN", Passed: true, Evidence: []string{"tcp/22 (toutes interfaces)"}}),
		mkReport(model.Finding{ID: "NET-LISTEN", Err: "table illisible"}))
	if c := findChange(t, d, KindDisappeared, "NET-LISTEN"); c != nil {
		t.Errorf("une lecture en échec ne ferme pas de port : %+v", c)
	}
}
