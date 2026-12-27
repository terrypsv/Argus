// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package checks

import (
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// Lecture des sorties de netstat et de df. Ce fichier ne porte pas de contrainte
// de compilation: la vérification continue teste ainsi sous Linux ce qui ne
// s'exécute que sous macOS.

// socketTCP est un socket TCP en écoute.
type socketTCP struct {
	port   int
	portee string // les libellés que les rapports savent classer
}

// lireNetstatMac lit "netstat -anW -p tcp" sous macOS, où l'adresse et le port
// sont séparés par un point. Le booléen est faux quand la table n'est pas
// reconnue: ne rien y trouver ne prouverait alors rien.
func lireNetstatMac(sortie string) ([]socketTCP, bool) {
	var res []socketTCP
	reconnue := false
	for _, l := range strings.Split(sortie, "\n") {
		f := strings.Fields(l)
		if len(f) > 0 && f[0] == "Proto" {
			reconnue = true
			continue
		}
		if len(f) < 6 || !strings.HasPrefix(f[0], "tcp") || f[5] != "LISTEN" {
			continue
		}
		i := strings.LastIndex(f[3], ".")
		if i < 0 {
			return nil, false
		}
		port, err := strconv.Atoi(f[3][i+1:])
		if err != nil || port < 1 || port > 65535 {
			return nil, false
		}
		res = append(res, socketTCP{port, porteeMac(f[3][:i])})
	}
	return res, reconnue
}

func porteeMac(adresse string) string {
	if adresse == "*" {
		return "toutes interfaces"
	}
	if adresse == "localhost" {
		return "locale"
	}
	ip, err := netip.ParseAddr(adresse)
	switch {
	case err != nil:
		// Une adresse illisible est supposée joignable: se tromper dans l'autre
		// sens cacherait un port ouvert.
		return "une interface"
	case ip.IsUnspecified():
		return "toutes interfaces"
	case ip.Unmap().IsLoopback() || ip.Zone() == "lo0":
		return "locale"
	}
	return "une interface"
}

// ligneDF découpe une ligne de "df -kP" à partir de ses colonnes de nombres. Le
// nom du volume et le point de montage peuvent tous deux contenir des espaces,
// un découpage par champs prenait alors les octets utilisés pour un pourcentage.
var ligneDF = regexp.MustCompile(`^(.+?)\s+\d+\s+\d+\s+-?\d+\s+(\d+)%\s+(\S.*)$`)

func lireLigneDF(l string) (source, montage string, occupe int, ok bool) {
	m := ligneDF.FindStringSubmatch(strings.TrimSpace(l))
	if m == nil {
		return "", "", 0, false
	}
	occupe, err := strconv.Atoi(m[2])
	if err != nil {
		return "", "", 0, false
	}
	return m[1], m[3], occupe, true
}

// volumeSynthetique reconnaît les systèmes de fichiers qui ne mesurent aucun
// disque de cette machine. devfs et les tables d'autofs annoncent toujours
// 100 %, et un dossier partagé de VM rend le disque de l'hôte.
func volumeSynthetique(source string) bool {
	s := strings.ToLower(source)
	switch s {
	case "tmpfs", "devtmpfs", "devfs", "udev", "overlay", "squashfs", "autofs", "none":
		return true
	}
	// L'espace après map compte: "map auto_home" vient de macOS, /dev/mapper
	// porte les vrais volumes chiffrés ou LVM de Linux.
	for _, p := range []string{"map ", "vmhgfs", "gvfsd", ".host:"} {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}
