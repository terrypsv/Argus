// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

//go:build !windows

package checks

import (
	"os"
	"path/filepath"
	"time"
)

const configSSHD = "/etc/ssh/sshd_config"

// lireConfigSSH rend les valeurs effectives de sshd. sshd -T fait foi, mais
// demande les droits d'administration et ignore les blocs Match: l'analyseur
// fournit ceux-ci, et le remplace quand il ne répond pas.
func lireConfigSSH() (reglagesSSH, error) {
	r, err := analyserSSHD(configSSHD, fichiersSSH{
		lire: func(p string) (string, error) {
			b, err := os.ReadFile(p)
			return string(b), err
		},
		chercher: func(motif string) []string {
			noms, _ := filepath.Glob(motif)
			return noms
		},
	})
	if out, errT := runCmd(8*time.Second, "sshd", "-T"); errT == nil {
		if t, ok := lireSSHDT(out); ok {
			t.assouplis = r.assouplis
			if err == nil {
				t.illisibles = r.illisibles
			}
			return t, nil
		}
	}
	return r, err
}
