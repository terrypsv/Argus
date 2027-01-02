// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package checks

import "testing"

// Le domaine du système contient toujours les racines d'Apple: le lire vide ou
// en erreur voudrait dire que l'export a changé de forme.
func TestExporterReglages(t *testing.T) {
	systeme, err := exporterReglages("-s")
	if err != nil || len(systeme) == 0 {
		t.Fatalf("domaine du système: %d réglage(s), %v", len(systeme), err)
	}
	if _, err := exporterReglages("-d"); err != nil {
		t.Errorf("domaine de la machine: %v", err)
	}
	if len(lireTrousseau(appleRootKeychain)) == 0 {
		t.Error("les racines d'Apple n'ont pas été lues")
	}
}
