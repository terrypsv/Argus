// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package model

import "testing"

func TestStatus(t *testing.T) {
	cas := []struct {
		nom     string
		f       Finding
		attendu State
	}{
		{"état déclaré", Finding{ID: "X", Passed: true, State: StateInfo}, StateInfo},
		{"écart", Finding{ID: "BL-OFF", Severity: SevMedium}, StateFailed},
		{"réussite", Finding{ID: "FW-ON", Passed: true}, StatePassed},
		{"panne", Finding{ID: "NET-LISTEN", Err: "refus"}, StateUnevaluated},
		// Rapports des versions 1.3.0 et antérieures, sans champ d'état.
		{"ancien inconnu", Finding{ID: "FW-UNKNOWN", Passed: true}, StateUnevaluated},
		{"ancien sauté", Finding{ID: "SUID-SKIP", Passed: true}, StateUnevaluated},
		{"ancien shadow", Finding{ID: "ACC-SHADOW", Passed: true}, StateUnevaluated},
		// Une valeur inventée ne doit pas faire disparaître un écart.
		{"état inconnu", Finding{ID: "BL-OFF", Severity: SevMedium, State: "ok"}, StateFailed},
	}
	for _, c := range cas {
		if got := c.f.Status(); got != c.attendu {
			t.Errorf("%s : %s, attendu %s", c.nom, got, c.attendu)
		}
	}
}
