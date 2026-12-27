package checks

import (
	"fmt"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/terrypsv/Argus/internal/engine"
	"github.com/terrypsv/Argus/internal/model"
)

type volume struct {
	name     string
	pctUsed  int
	readOnly bool
}

// readVolumes lit les volumes du systeme. C'est une variable pour que les
// regles au-dessus soient verifiables sans disque: les seuils, l'exclusion
// des volumes en lecture seule et le cas sans donnee sont des decisions, et
// une decision non testee est une valeur que l'on peut changer sans que rien
// ne proteste.
var readVolumes = func() []volume {
	if runtime.GOOS == "windows" {
		return windowsVolumes()
	}
	return unixVolumes()
}

func diskUsageCheck(ctx *engine.Context) []model.Finding {
	vols := readVolumes()
	if len(vols) == 0 {
		return []model.Finding{nonEvalue("DISK-NONE", "disk", "Aucune donnée d'occupation disque", "Le système n'a rendu aucun volume.")}
	}

	var out []model.Finding
	var inventory []string
	for _, v := range vols {
		if v.readOnly {
			// Kept in the inventory for visibility, but never alerted on: a
			// read-only volume at 100% is normal by construction, and macOS
			// seals "/" that way on every install.
			inventory = append(inventory, fmt.Sprintf("%s - %d%% occupé (lecture seule)", v.name, v.pctUsed))
			continue
		}
		inventory = append(inventory, fmt.Sprintf("%s - %d%% occupé", v.name, v.pctUsed))
		switch {
		case v.pctUsed >= 98:
			out = append(out, fail("DISK-FULL-"+sanitize(v.name), "disk",
				fmt.Sprintf("Volume %s saturé (%d%%)", v.name, v.pctUsed),
				model.SevMedium,
				"Un disque plein interrompt la journalisation et les mises à jour, ce dont un attaquant se sert pour aveugler la défense.",
				"Libérer de l'espace ou étendre le volume."))
		case v.pctUsed >= 90:
			out = append(out, fail("DISK-LOW-"+sanitize(v.name), "disk",
				fmt.Sprintf("Volume %s presque plein (%d%%)", v.name, v.pctUsed),
				model.SevLow, "", "Libérer de l'espace pour que la journalisation et les mises à jour continuent."))
		}
	}
	sort.Strings(inventory)
	out = append(out, info("DISK-INV", "disk",
		fmt.Sprintf("%d volume(s) inspecté(s)", len(vols)), "", inventory...))
	return out
}

// readOnlyMounts lists mount points that cannot be written to. A read-only
// filesystem sitting at 100% is normal by definition, not a warning: an
// installer image or a sealed system volume is *supposed* to be full.
func readOnlyMounts() map[string]bool {
	ro := map[string]bool{}
	out, err := runCmd(10*time.Second, "mount")
	if err != nil {
		return ro
	}
	for _, l := range strings.Split(out, "\n") {
		i := strings.Index(l, " on ")
		if i < 0 {
			continue
		}
		rest := l[i+4:]
		// macOS: "/dev/disk1s1 on / (apfs, local, read-only)"
		// Linux: "/dev/sda1 on / type ext4 (ro,relatime)"
		mount := rest
		if j := strings.Index(rest, " ("); j >= 0 {
			mount = rest[:j]
		}
		if j := strings.Index(mount, " type "); j >= 0 {
			mount = mount[:j]
		}
		opts := ""
		if a := strings.LastIndex(l, "("); a >= 0 {
			if b := strings.LastIndex(l, ")"); b > a {
				opts = l[a+1 : b]
			}
		}
		if isReadOnlyOpts(opts) {
			ro[strings.TrimSpace(mount)] = true
		}
	}
	return ro
}

func isReadOnlyOpts(opts string) bool {
	if strings.Contains(opts, "read-only") {
		return true // macOS spelling
	}
	for _, o := range strings.Split(opts, ",") {
		if strings.TrimSpace(o) == "ro" {
			return true // Linux spelling
		}
	}
	return false
}

func unixVolumes() []volume {
	out, err := runCmd(10*time.Second, "df", "-kP")
	if err != nil {
		return nil
	}
	ro := readOnlyMounts()

	var vols []volume
	for i, l := range strings.Split(out, "\n") {
		if i == 0 {
			continue // header
		}
		source, mount, n, ok := lireLigneDF(l)
		if !ok || volumeSynthetique(source) {
			continue
		}
		vols = append(vols, volume{name: mount, pctUsed: n, readOnly: ro[mount]})
	}
	return vols
}

func windowsVolumes() []volume {
	script := `Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" | ForEach-Object { "$($_.DeviceID)|$($_.Size)|$($_.FreeSpace)" }`
	out, err := runCmd(15*time.Second, "powershell", "-NoProfile", "-NonInteractive", "-Command", script)
	if err != nil {
		return nil
	}
	var vols []volume
	for _, l := range strings.Split(out, "\n") {
		f := strings.Split(strings.TrimSpace(l), "|")
		if len(f) != 3 {
			continue
		}
		size, err1 := strconv.ParseFloat(f[1], 64)
		free, err2 := strconv.ParseFloat(f[2], 64)
		if err1 != nil || err2 != nil || size <= 0 {
			continue
		}
		pct := int((size - free) / size * 100.0)
		vols = append(vols, volume{name: f[0], pctUsed: pct})
	}
	return vols
}

func sanitize(s string) string {
	r := strings.NewReplacer("/", "-", "\\", "-", ":", "", " ", "-")
	return strings.Trim(r.Replace(s), "-")
}
