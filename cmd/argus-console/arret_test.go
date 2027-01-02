// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package main

import (
	"errors"
	"testing"
)

func TestUnArretRefuseGardeLAnalyse(t *testing.T) {
	a := &Analyse{encours: true, annulee: true, pidEleve: 42}
	refus := errors.New("refusé")
	if err := a.arreterEleve(func(uint32) error { return refus }); !errors.Is(err, refus) {
		t.Fatalf("err = %v", err)
	}
	if a.estAnnulee() {
		t.Error("l'analyse continue, son rapport serait jeté")
	}
}

func TestUnArretAccepteAbandonne(t *testing.T) {
	a := &Analyse{encours: true, annulee: true, pidEleve: 42}
	var vise uint32
	if err := a.arreterEleve(func(pid uint32) error { vise = pid; return nil }); err != nil {
		t.Fatal(err)
	}
	if vise != 42 || !a.estAnnulee() {
		t.Errorf("pid = %d, annulée = %v", vise, a.estAnnulee())
	}
}

// Avant le démarrage, rien n'est à arrêter, mais l'abandon doit être retenu.
func TestUnArretAvantLeDemarrageEstRetenu(t *testing.T) {
	a := &Analyse{encours: true, annulee: true}
	if err := a.arreterEleve(func(uint32) error { t.Error("arrêt envoyé sans processus"); return nil }); err != nil {
		t.Fatal(err)
	}
	if !a.estAnnulee() {
		t.Error("l'abandon est oublié")
	}
}
