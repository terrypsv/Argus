// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

//go:build !windows

package main

import (
	"fmt"
	"io"
)

func ouvrirProgression(string) (io.WriteCloser, error) {
	return nil, fmt.Errorf("--progression n'existe que sous Windows")
}
