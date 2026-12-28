// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

//go:build !windows

package outil

import (
	"os"
	"path/filepath"
	"testing"
)

func TestUnProgrammeModifiableParTousEstRefuse(t *testing.T) {
	f := filepath.Join(t.TempDir(), "outil")
	if err := os.WriteFile(f, []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := Chemin(f); err != nil {
		t.Fatalf("programme sain refusé: %v", err)
	}
	if err := os.Chmod(f, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := Chemin(f); err == nil {
		t.Error("programme modifiable par tous accepté")
	}
}
