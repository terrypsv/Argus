// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package checks

import (
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// Lecture des sorties de netstat, de launchctl et de df. Ce fichier ne porte pas de contrainte
// de compilation: la vérification continue teste ainsi sous Linux ce qui ne
// s'exécute que sous macOS.

// lireNetstatMac lit "netstat -anW -p tcp" sous macOS, où l'adresse et le port
// sont séparés par un point. Le booléen est faux quand la table n'est pas
// reconnue: ne rien y trouver ne prouverait alors rien.
func lireNetstatMac(sortie string) ([]socketEcoute, bool) {
	var res []socketEcoute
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
		res = append(res, socketEcoute{"tcp", port, porteeMac(f[3][:i])})
	}
	return res, reconnue
}

func porteeMac(adresse string) string {
	switch adresse {
	case "*":
		return porteeToutes
	case "localhost":
		return porteeLocale
	}
	ip, err := netip.ParseAddr(adresse)
	if err != nil {
		// Comme pour porteeHexa, le doute ne doit pas cacher un port ouvert.
		return porteeUne
	}
	if ip.Zone() == "lo0" {
		return porteeLocale
	}
	return porteeDe(ip)
}

// launchdEnabled reads a service's state out of "launchctl print-disabled".
//
// The output is a disabled-list, and its spelling changed: older macOS printed
// "=> false" for a service that is not disabled, current macOS prints
// "=> enabled". Reading only one of the two silently reports every service as
// off, which is how Screen Sharing went unnoticed while it was listening on
// port 5900.
func launchdEnabled(out, label string) (enabled bool, known bool) {
	for _, l := range strings.Split(out, "\n") {
		if !strings.Contains(l, label) {
			continue
		}
		low := strings.ToLower(l)
		switch {
		case strings.Contains(low, "=> enabled"), strings.Contains(low, "=> false"):
			return true, true
		case strings.Contains(low, "=> disabled"), strings.Contains(low, "=> true"):
			return false, true
		}
	}
	return false, false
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
