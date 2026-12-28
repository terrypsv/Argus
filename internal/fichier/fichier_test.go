// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package fichier

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func texte(s string) func(io.Writer) error {
	return func(w io.Writer) error {
		_, err := io.WriteString(w, s)
		return err
	}
}

// enPrivilegie fait suivre le chemin d'une analyse élevée, sans en avoir les
// droits.
func enPrivilegie(t *testing.T, oui bool) {
	t.Helper()
	avant := Privilegie
	Privilegie = func() bool { return oui }
	t.Cleanup(func() { Privilegie = avant })
}

// dossierReel évite les liens du système dans le chemin d'essai, comme /var sous
// macOS, qui n'appartiennent pas au sujet.
func dossierReel(t *testing.T) string {
	t.Helper()
	d, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func contenu(t *testing.T, chemin string) string {
	t.Helper()
	b, err := os.ReadFile(chemin)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// lier pose un lien vers un dossier: une jonction sous Windows, que tout compte
// peut créer sans droits, un lien symbolique ailleurs.
func lier(t *testing.T, cible, lien string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		if out, err := exec.Command("cmd", "/c", "mklink", "/J", lien, cible).CombinedOutput(); err != nil {
			t.Fatalf("mklink: %v %s", err, out)
		}
		return
	}
	if err := os.Symlink(cible, lien); err != nil {
		t.Fatal(err)
	}
}

func TestEcrireRemplaceEnEntier(t *testing.T) {
	for _, privilegie := range []bool{false, true} {
		enPrivilegie(t, privilegie)
		d := dossierReel(t)
		chemin := filepath.Join(d, "a", "b", "rapport.json")
		for _, s := range []string{"premier, plus long", "second"} {
			if err := Ecrire(chemin, RapportEnDossier, texte(s)); err != nil {
				t.Fatalf("privilégié %v: %v", privilegie, err)
			}
			if c := contenu(t, chemin); c != s {
				t.Errorf("contenu = %q", c)
			}
		}
		if runtime.GOOS != "windows" {
			for p, attendu := range map[string]os.FileMode{chemin: 0o600, filepath.Dir(chemin): 0o700} {
				fi, err := os.Stat(p)
				if err != nil {
					t.Fatal(err)
				}
				if fi.Mode().Perm() != attendu {
					t.Errorf("%s en %o, attendu %o", p, fi.Mode().Perm(), attendu)
				}
			}
		}

		// Un échec laisse l'ancien fichier, et rien d'autre.
		panne := errors.New("panne")
		if err := Ecrire(chemin, RapportEnDossier, func(w io.Writer) error { _, _ = io.WriteString(w, "moitié"); return panne }); !errors.Is(err, panne) {
			t.Errorf("erreur = %v", err)
		}
		if c := contenu(t, chemin); c != "second" {
			t.Errorf("après un échec, contenu = %q", c)
		}
		if l, _ := os.ReadDir(filepath.Dir(chemin)); len(l) != 1 {
			t.Errorf("fichiers restants: %v", l)
		}
	}
}

func TestUneEcriturePrivilegieeNeTraverseAucunLien(t *testing.T) {
	if runtime.GOOS != "windows" && os.Geteuid() == 0 {
		t.Skip("lancé en root, les liens de l'essai lui appartiennent et sont donc permis")
	}
	enPrivilegie(t, true)
	d := dossierReel(t)
	protege := filepath.Join(d, "protege")
	if err := os.Mkdir(protege, 0o700); err != nil {
		t.Fatal(err)
	}
	cible := filepath.Join(protege, "argus.json")
	if err := os.WriteFile(cible, []byte("intact"), 0o600); err != nil {
		t.Fatal(err)
	}
	lier(t, protege, filepath.Join(d, "piege"))

	for _, chemin := range []string{
		filepath.Join(d, "piege", "argus.json"),
		filepath.Join(d, "piege", "neuf", "argus.json"),
	} {
		err := Ecrire(chemin, RapportEnDossier, texte("piraté"))
		if err == nil || !strings.Contains(err.Error(), "lien") {
			t.Errorf("%s: %v", chemin, err)
		}
	}
	if runtime.GOOS != "windows" { // un lien vers un fichier y demande des droits
		lien := filepath.Join(d, "rapport.json")
		if err := os.Symlink(cible, lien); err != nil {
			t.Fatal(err)
		}
		if err := Ecrire(lien, Rapport, texte("piraté")); err == nil {
			t.Error("lien vers un fichier accepté")
		}
	}
	if c := contenu(t, cible); c != "intact" {
		t.Errorf("la cible du lien a été écrite: %q", c)
	}
	if l, _ := os.ReadDir(protege); len(l) != 1 {
		t.Errorf("fichiers créés à travers le lien: %v", l)
	}
}

func TestSansPrivilegeUnLienResteUnLien(t *testing.T) {
	enPrivilegie(t, false)
	d := dossierReel(t)
	vrai := filepath.Join(d, "vrai")
	if err := os.Mkdir(vrai, 0o700); err != nil {
		t.Fatal(err)
	}
	lier(t, vrai, filepath.Join(d, "lien"))
	if err := Ecrire(filepath.Join(d, "lien", "r.json"), Rapport, texte("x")); err != nil {
		t.Fatal(err)
	}
	if c := contenu(t, filepath.Join(vrai, "r.json")); c != "x" {
		t.Errorf("contenu = %q", c)
	}
}

func TestCeQuiNEstPasUnFichierEstRefuse(t *testing.T) {
	for _, privilegie := range []bool{false, true} {
		enPrivilegie(t, privilegie)
		d := dossierReel(t)
		f := filepath.Join(d, "fichier")
		if err := os.WriteFile(f, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if Ecrire(d, Rapport, texte("x")) == nil {
			t.Error("un dossier a été remplacé")
		}
		if Ecrire(filepath.Join(f, "r.json"), Rapport, texte("x")) == nil {
			t.Error("un fichier a servi de dossier")
		}
		if Ecrire(filepath.Join(d, "absent", "r.json"), Options{Mode: 0o600}, texte("x")) == nil {
			t.Error("un dossier manquant a été créé sans l'option")
		}
	}
}

func TestLePeripheriqueNulResteEnPlace(t *testing.T) {
	enPrivilegie(t, true)
	if err := Ecrire(os.DevNull, Rapport, texte("x")); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(os.DevNull); err != nil || fi.Mode().IsRegular() {
		t.Errorf("%s = %v, %v", os.DevNull, fi, err)
	}
}
