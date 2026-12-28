// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package main

import "testing"

// Un seuil franchi laisse un rapport à lire, une panne non.
func TestJugerCode(t *testing.T) {
	for _, code := range []int{0, 2, 3, 4, 5} {
		if err := jugerCode(code); err != nil {
			t.Errorf("code %d pris pour une panne: %v", code, err)
		}
	}
	for _, code := range []int{1, codeEchec, 9, -1, 0xC0000005} {
		if jugerCode(code) == nil {
			t.Errorf("code %d passé pour une réussite", code)
		}
	}
}
