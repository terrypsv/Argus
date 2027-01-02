// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

//go:build !windows

package main

import "context"

// poserIcones ne sert que sous Windows, où la fenêtre reçoit une seule taille.
func poserIcones(context.Context) {}
