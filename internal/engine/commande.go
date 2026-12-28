// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

//go:build windows || darwin

package engine

import (
	"context"
	"strings"
	"time"

	"github.com/terrypsv/Argus/internal/outil"
)

// interroger rend la réponse d'un outil du système, vide s'il échoue ou tarde.
// Elle sert à décrire la machine, jamais à juger.
func interroger(nom string, args ...string) string {
	ctx, fin := context.WithTimeout(context.Background(), 15*time.Second)
	defer fin()
	cmd, err := outil.Commande(ctx, nom, args...)
	if err != nil {
		return ""
	}
	sortie, err := cmd.Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(sortie))
}
