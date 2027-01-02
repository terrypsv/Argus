// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package main

import (
	"fmt"
	"os"
	"testing"
)

// Une taille absente des ressources est fabriquée par Windows à partir d'une
// autre, et le flou revient sans qu'aucune erreur ne le dise.
func TestChaqueIconeDemandeeExiste(t *testing.T) {
	for _, ppp := range []uintptr{96, 120, 144, 168, 192, 240} {
		for _, cote := range []uintptr{coteTitre, coteTaches} {
			nom := fmt.Sprintf("winres/icon%d.png", cotePourResolution(cote, ppp))
			if _, err := os.Stat(nom); err != nil {
				t.Errorf("à %d %%: %v", ppp*100/96, err)
			}
		}
	}
}
