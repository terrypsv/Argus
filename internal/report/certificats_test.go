// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package report

import (
	"strings"
	"testing"

	"github.com/terrypsv/Argus/internal/model"
)

// Un rapport de la 1.4 n'a ni compte ni SHA-256. Le comparer à un rapport récent
// ne doit signaler que les racines réellement ajoutées.
func TestCompareCertificatsAncienFormat(t *testing.T) {
	const ancienne = "AC inventée  (expire le 2036-01-01)  aaaaaaaaaaaaaaaa"
	recente := ancienne + "  sha256 " + strings.Repeat("a", 64)
	ajoutee := "Autre AC  (expire le 2036-01-01)  [compte essai]  bbbbbbbbbbbbbbbb  sha256 " + strings.Repeat("b", 64)
	constat := func(lignes ...string) model.Finding {
		return model.Finding{ID: "CERT-ROOT-INV", Evidence: lignes}
	}

	added, removed := compareInventory(constat(ancienne), constat(recente, ajoutee))
	if len(removed) != 0 || len(added) != 1 || added[0] != ajoutee {
		t.Errorf("ancien vers récent: ajouts %v, retraits %v", added, removed)
	}

	// Entre deux rapports récents, l'empreinte complète fait foi.
	autre := ancienne + "  sha256 " + strings.Repeat("c", 64)
	added, removed = compareInventory(constat(recente), constat(autre))
	if len(added) != 1 || len(removed) != 1 {
		t.Errorf("une empreinte différente est un autre certificat: ajouts %v, retraits %v", added, removed)
	}
}
