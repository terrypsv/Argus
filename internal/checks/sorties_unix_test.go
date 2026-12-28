// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package checks

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// Forme relevée sur macOS 26 sans droits. lsof n'y montrait que le premier
// socket, et le port 22 ouvert à tous n'apparaissait nulle part.
const netstatMac = `Active Internet connections (including servers)
Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)
tcp4       0      0  127.0.0.1.55775        *.*                    LISTEN
tcp4       0      0  *.22                   *.*                    LISTEN
tcp6       0      0  ::1.631                *.*                    LISTEN
tcp6       0      0  fe80::1%lo0.8021       *.*                    LISTEN
tcp4       0      0  192.0.2.7.5000         *.*                    LISTEN
tcp4       0      0  192.0.2.7.49210        198.51.100.4.443       ESTABLISHED`

func TestLireNetstatMac(t *testing.T) {
	got, ok := lireNetstatMac(netstatMac)
	attendu := []socketEcoute{{"tcp", 55775, porteeLocale}, {"tcp", 22, porteeToutes}, {"tcp", 631, porteeLocale},
		{"tcp", 8021, porteeLocale}, {"tcp", 5000, porteeUne}}
	if !ok || !slices.Equal(got, attendu) {
		t.Errorf("lu %v (%+v), attendu %+v", ok, got, attendu)
	}
	for _, s := range []string{"", "netstat: erreur", "Proto\ntcp4 0 0 sans-port *.* LISTEN"} {
		if _, ok := lireNetstatMac(s); ok {
			t.Errorf("%q ne doit pas passer pour une table lue", s)
		}
	}
	if got, ok := lireNetstatMac("Proto Recv-Q"); !ok || len(got) != 0 {
		t.Errorf("une table vide est une table lue : %v %v", got, ok)
	}
}

func TestLireLigneDF(t *testing.T) {
	cas := []struct {
		ligne, source, montage string
		occupe                 int
	}{
		{"/dev/disk1s1  489620264  387062080  99558184  80%  /", "/dev/disk1s1", "/", 80},
		{"devfs  205  205  0  100%  /dev", "devfs", "/dev", 100},
		{"/dev/disk2s1  100  100  0  100%  /Volumes/Install macOS", "/dev/disk2s1", "/Volumes/Install macOS", 100},
		{"map auto_home  0  0  0  100%  /System/Volumes/Data/home", "map auto_home", "/System/Volumes/Data/home", 100},
		// Le cas réel: la colonne Used, lue comme un pourcentage, donnait un
		// volume "saturé (396835756%)" et sept points perdus.
		{".host:/VMware Shared Folders   498654204 401358300  97295984    81%    /Volumes/VMware Shared Folders",
			".host:/VMware Shared Folders", "/Volumes/VMware Shared Folders", 81},
	}
	for _, c := range cas {
		source, montage, occupe, ok := lireLigneDF(c.ligne)
		if !ok || source != c.source || montage != c.montage || occupe != c.occupe {
			t.Errorf("%q : %q %q %d %v", c.ligne, source, montage, occupe, ok)
		}
	}
	for _, l := range []string{"", "Filesystem 1024-blocks Used Available Capacity Mounted on", "gvfsd-fuse 0 0 0 - /run/user/1000/gvfs"} {
		if _, _, _, ok := lireLigneDF(l); ok {
			t.Errorf("%q n'est pas un volume mesurable", l)
		}
	}
}

func TestVolumeSynthetique(t *testing.T) {
	for _, s := range []string{"devfs", "tmpfs", "map auto_home", "vmhgfs-fuse", "autofs", ".host:/VMware Shared Folders"} {
		if !volumeSynthetique(s) {
			t.Errorf("%q ne mesure aucun disque de cette machine", s)
		}
	}
	// Un disque chiffré par LUKS ou découpé par LVM passe par /dev/mapper.
	for _, s := range []string{"/dev/disk1s1", "/dev/sda1", "/dev/mapper/debian--vg-root", "/dev/mapper/luks-1a2b"} {
		if volumeSynthetique(s) {
			t.Errorf("%q est un vrai disque", s)
		}
	}
}

// Un profil Firefox sans extension n'a pas de dossier extensions. L'absence se
// constate, elle n'est pas un refus de lecture.
func TestUnProfilFirefoxSansExtensionEstLu(t *testing.T) {
	racine := t.TempDir()
	if err := os.Mkdir(filepath.Join(racine, "abcd.default"), 0o700); err != nil {
		t.Fatal(err)
	}
	if got, ok := readFirefoxExtensions(racine); !ok || len(got) != 0 {
		t.Errorf("lu %v, %d extension(s), attendu lu et vide", ok, len(got))
	}
}
