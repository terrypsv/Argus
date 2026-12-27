// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package checks

import (
	"slices"
	"testing"

	"github.com/terrypsv/Argus/internal/engine"
)

// Le parcours s'arrête à une limite: ce qui vient après un gros dossier peut ne
// jamais être lu. Les emplacements ouverts à tous ne doivent pas être ceux-là.
func TestLesEmplacementsModifiablesPassentAvantLesGros(t *testing.T) {
	racines := scanRoots(&engine.Context{})
	for _, sensible := range []string{"/tmp", "/dev/shm", "/var"} {
		i := slices.Index(racines, sensible)
		if i < 0 {
			t.Errorf("%s n'est pas parcouru", sensible)
			continue
		}
		for _, gros := range []string{"/usr", "/home"} {
			if i > slices.Index(racines, gros) {
				t.Errorf("%s est parcouru après %s", sensible, gros)
			}
		}
	}
}
