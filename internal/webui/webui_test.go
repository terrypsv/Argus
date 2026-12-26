// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package webui

import (
	"strings"
	"testing"
)

// La page reconnaît la portée d'un port au texte que les contrôles écrivent.
// Traduire l'un sans l'autre a rangé tous les ports exposés sous "Boucle locale
// seulement": ce test lie les deux.
func TestLaPageReconnaitLesPorteesExposees(t *testing.T) {
	page, err := assets.ReadFile("index.html")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(page), "/toutes interfaces|une interface|all interfaces/i.test(entry.scope)") {
		t.Error("la page ne reconnaît plus toutes les portées écrites par les contrôles")
	}
}
