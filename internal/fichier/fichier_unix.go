// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

//go:build !windows

package fichier

import (
	"io/fs"
	"os"
	"strconv"
	"strings"
	"syscall"
)

// Privilegie dit si Argus tourne en root. C'est une variable pour que les essais
// passent par les deux chemins sur n'importe quelle machine.
var Privilegie = func() bool { return os.Geteuid() == 0 }

func estPeripherique(chemin string) bool {
	return strings.HasPrefix(chemin, "/dev/") && !strings.HasPrefix(chemin, "/dev/shm/")
}

// lienDuSysteme accepte les liens que root a posés, comme /tmp sous macOS ou
// /var/run sous Linux.
func lienDuSysteme(fi fs.FileInfo) bool {
	uid, ok := proprietaire(fi)
	return ok && uid == 0
}

func proprietaire(fi fs.FileInfo) (int, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return int(st.Uid), true
}

// compteSudo rend le compte à qui rendre ce qui est écrit dans ce dossier, celui
// qui a lancé sudo, et seulement chez lui.
func compteSudo(dossier *os.Root) (uid, gid int, ok bool) {
	uid, err := strconv.Atoi(os.Getenv("SUDO_UID"))
	if err != nil || uid <= 0 || os.Geteuid() != 0 {
		return 0, 0, false
	}
	gid, err = strconv.Atoi(os.Getenv("SUDO_GID"))
	if err != nil || gid < 0 {
		return 0, 0, false
	}
	fi, err := dossier.Stat(".")
	if err != nil {
		return 0, 0, false
	}
	p, connu := proprietaire(fi)
	return uid, gid, connu && p == uid
}

func rendre(dossier *os.Root, f *os.File) error {
	if uid, gid, ok := compteSudo(dossier); ok {
		return f.Chown(uid, gid)
	}
	return nil
}

func rendreDossier(parent *os.Root, nom string) error {
	if uid, gid, ok := compteSudo(parent); ok {
		return parent.Lchown(nom, uid, gid)
	}
	return nil
}
