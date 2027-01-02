// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// Une taille absente des ressources est fabriquée par Windows à partir d'une
// autre, et le flou revient sans qu'aucune erreur ne le dise. L'installeur
// demande les mêmes tailles, dans ses propres ressources.
func TestChaqueIconeDemandeeExiste(t *testing.T) {
	for _, dossier := range []string{"winres", filepath.Join("..", "..", "installer", "windows-app", "winres")} {
		brut, err := os.ReadFile(filepath.Join(dossier, "winres.json"))
		if err != nil {
			t.Fatal(err)
		}
		var res struct {
			Icones map[string]map[string][]string `json:"RT_GROUP_ICON"`
		}
		if err := json.Unmarshal(brut, &res); err != nil {
			t.Fatal(err)
		}
		declarees := res.Icones[fmt.Sprintf("#%d", ressourceIcone)]["0000"]
		for _, pourCent := range []uintptr{100, 125, 150, 175, 200, 225, 250, 300, 350} {
			for _, cote := range []uintptr{coteTitre, coteTaches} {
				nom := fmt.Sprintf("icon%d.png", cotePourResolution(cote, pourCent*96/100))
				if !slices.Contains(declarees, nom) {
					t.Errorf("%s: %s n'est pas déclarée, demandée à %d %%", dossier, nom, pourCent)
				}
				if _, err := os.Stat(filepath.Join(dossier, nom)); err != nil {
					t.Errorf("à %d %%: %v", pourCent, err)
				}
			}
		}
	}
}
