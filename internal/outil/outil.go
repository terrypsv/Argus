// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

// Package outil lance les programmes du système, et eux seuls.
//
// Argus croit ce que répondent codesign, dpkg ou PowerShell, souvent avec les
// droits d'administration. Les chercher dans le PATH et leur passer
// l'environnement reçu laissait un programme sans droits choisir à leur place:
// un faux outil placé plus tôt, une bibliothèque préchargée, un module
// PowerShell homonyme. Ici, le programme vient d'un dossier que seul un
// administrateur modifie, et l'environnement est reconstruit.
package outil

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Commande prépare un outil du système. nom est un simple nom, cherché dans les
// dossiers du système, ou un chemin absolu écrit dans le code d'Argus.
func Commande(ctx context.Context, nom string, args ...string) (*exec.Cmd, error) {
	chemin, err := Chemin(nom)
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, chemin, args...)
	cmd.Env = environnement(os.Environ())
	cmd.Dir = dossierNeutre()
	// Un petit-enfant qui garde la sortie ouverte ferait attendre sans fin après
	// l'arrêt de l'outil.
	cmd.WaitDelay = 2 * time.Second
	return cmd, nil
}

// Chemin rend le chemin absolu d'un outil du système, ou une erreur s'il n'y est
// pas. Le PATH n'est jamais consulté.
func Chemin(nom string) (string, error) {
	if filepath.IsAbs(nom) {
		return verifier(nom)
	}
	if nom == "" || strings.ContainsAny(nom, `/\`) {
		return "", fmt.Errorf("nom d'outil refusé: %q", nom)
	}
	for _, d := range dossiers(nom) {
		if chemin, err := verifier(filepath.Join(d, fichier(nom))); err == nil {
			return chemin, nil
		}
	}
	return "", fmt.Errorf("%s est introuvable dans les dossiers du système", nom)
}

// garder rend les variables permises, telles que reçues. Tout le reste est
// écarté: énumérer ce qui est dangereux laisserait passer la variable oubliée.
func garder(recu []string, permises ...string) []string {
	var env []string
	for _, v := range recu {
		nom, _, ok := strings.Cut(v, "=")
		if !ok {
			continue
		}
		for _, p := range permises {
			if memeVariable(nom, p) {
				env = append(env, v)
				break
			}
		}
	}
	return env
}
