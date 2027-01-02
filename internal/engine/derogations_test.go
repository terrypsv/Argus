// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package engine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/terrypsv/Argus/internal/model"
)

func ecart(id string, preuves ...string) model.Finding {
	return model.Finding{ID: id, Severity: model.SevHigh, State: model.StateFailed, Evidence: preuves}
}

// accepter rejoue argus accept sur des constats, puis rend le résultat d'une
// analyse suivante.
func accepter(t *testing.T, avant, apres []model.Finding, id string) ([]model.Finding, []string) {
	t.Helper()
	preuves, trouve := PreuvesDe(avant, id)
	if !trouve {
		t.Fatalf("%s introuvable", id)
	}
	ef := ExceptionFile{Exceptions: []Exception{{ID: id, Reason: "essai", AcceptedAt: "2026-07-01", Expires: "2026-08-01", Evidence: preuves}}}
	_, avertis := applyExceptions(apres, ef, day("2026-07-23"))
	return apres, avertis
}

// L'exemple du README: l'agent de Figma est accepté, une seconde entrée arrive.
func TestUneSecondeEntreeRouvreLeConstat(t *testing.T) {
	figma, intrus := `HKCU: Figma Agent = C:\Figma\agent.exe`, `HKCU: Mise a jour = C:\Temp\x.exe`
	res, avertis := accepter(t, []model.Finding{ecart("RUN-SUSP", figma)}, []model.Finding{ecart("RUN-SUSP", figma)}, "RUN-SUSP")
	if res[0].Accepted == "" || len(avertis) != 0 {
		t.Fatalf("le constat examiné doit rester accepté: %+v %v", res[0], avertis)
	}
	res, _ = accepter(t, []model.Finding{ecart("RUN-SUSP", figma)}, []model.Finding{ecart("RUN-SUSP", figma, intrus)}, "RUN-SUSP")
	f := res[0]
	if f.Accepted != "" {
		t.Fatal("une entrée jamais examinée est couverte par la dérogation")
	}
	if len(f.Uncovered) != 1 || f.Uncovered[0] != intrus || !strings.Contains(f.Detail, intrus) {
		t.Errorf("la nouvelle entrée doit être nommée: %+v", f)
	}
	if len(f.Evidence) != 2 {
		t.Error("les preuves du constat ne doivent pas changer")
	}
}

func TestCeQueCouvreUneDerogation(t *testing.T) {
	liste := func(n string) []string { return []string{"a", "b", n} }
	for nom, c := range map[string]struct {
		id           string
		avant, apres []string
		couvert      bool
	}{
		"une preuve disparue":                  {"RUN-SUSP", []string{"a", "b"}, []string{"a"}, true},
		"un PID qui change":                    {"PROC-DELETED", []string{"12 -> /opt/x"}, []string{"99 -> /opt/x"}, true},
		"le même programme lancé deux fois":    {"PROC-DELETED", []string{"12 -> /opt/x"}, []string{"1 -> /opt/x", "2 -> /opt/x"}, true},
		"une ligne identique de plus":          {"RUN-SUSP", []string{"coupee"}, []string{"coupee", "coupee"}, false},
		"une liste tronquée qui grandit":       {"RUN-SUSP", liste("... (+3 more)"), liste("... (+4 more)"), false},
		"un constat sans preuve":               {"BL-OFF", nil, nil, true},
		"un constat qui en montre une ensuite": {"BL-OFF", nil, []string{"D:"}, false},
		"un texte hostile, échappé au rapport": {"RUN-SUSP", []string{`x\x1b[2J`}, []string{"x\x1b[2J"}, true},
	} {
		t.Run(nom, func(t *testing.T) {
			res, _ := accepter(t, []model.Finding{ecart(c.id, c.avant...)}, []model.Finding{ecart(c.id, c.apres...)}, c.id)
			if (res[0].Accepted != "") != c.couvert {
				t.Errorf("accepté = %q, couvert attendu: %v", res[0].Accepted, c.couvert)
			}
		})
	}
}

// Deux constats de même identifiant se partagent les preuves acceptées.
func TestLesPreuvesNeServentQuUneFois(t *testing.T) {
	constats := []model.Finding{ecart("INTEG-CHANGED", "a"), ecart("INTEG-CHANGED", "b")}
	res, _ := accepter(t, constats, []model.Finding{ecart("INTEG-CHANGED", "a"), ecart("INTEG-CHANGED", "b")}, "INTEG-CHANGED")
	if res[0].Accepted == "" || res[1].Accepted == "" {
		t.Error("les deux constats examinés doivent rester acceptés")
	}
	res, _ = accepter(t, constats, []model.Finding{ecart("INTEG-CHANGED", "a"), ecart("INTEG-CHANGED", "a")}, "INTEG-CHANGED")
	if res[1].Accepted != "" {
		t.Error("une preuve acceptée une fois couvre deux constats")
	}
}

func TestCeQuiNEstPasApplique(t *testing.T) {
	for nom, c := range map[string]struct {
		e       Exception
		attendu string
	}{
		"échéance illisible":       {Exception{ID: "FW-NONE", Expires: "31/12/2026", Evidence: []string{}}, "illisible"},
		"intégrité sans échéance":  {Exception{ID: "RUN-SUSP", Evidence: []string{"a"}}, "échéance"},
		"intégrité sur tout l'ID":  {Exception{ID: "RUN-SUSP", Expires: "2026-08-01", WholeID: true}, "preuves"},
		"expirée depuis longtemps": {Exception{ID: "FW-NONE", Expires: "2026-01-01", Evidence: []string{}}, "expiré"},
	} {
		t.Run(nom, func(t *testing.T) {
			f := []model.Finding{ecart(c.e.ID)}
			c.e.Reason = "essai"
			n, avertis := applyExceptions(f, ExceptionFile{Exceptions: []Exception{c.e}}, day("2026-07-23"))
			if n != 0 || f[0].Accepted != "" {
				t.Error("l'exception a été appliquée")
			}
			if len(avertis) != 1 || !strings.Contains(avertis[0], c.attendu) {
				t.Errorf("avertissements = %v, attendu %q", avertis, c.attendu)
			}
		})
	}
}

func TestLeFormatDesExceptions(t *testing.T) {
	chemin := filepath.Join(t.TempDir(), "e.json")
	poser := func(s string) {
		if err := os.WriteFile(chemin, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	poser(`{"version":3,"exceptions":[{"id":"BL-OFF","reason":"x"}]}`)
	if ef, err := LoadExceptions(chemin); err == nil || len(ef.Exceptions) != 0 {
		t.Error("une version inconnue doit être refusée en entier")
	}
	// Une exception ancienne le reste quand une autre est ajoutée.
	poser(`{"exceptions":[{"id":"BL-OFF","reason":"x"}]}`)
	if err := AddException(chemin, Exception{ID: "FW-NONE", Reason: "y", Evidence: []string{}}); err != nil {
		t.Fatal(err)
	}
	ef, err := LoadExceptions(chemin)
	if err != nil || ef.Version != VersionExceptions || len(ef.Exceptions) != 2 {
		t.Fatalf("%+v %v", ef, err)
	}
	if !ef.Exceptions[0].Ancienne() || ef.Exceptions[1].Ancienne() {
		t.Error("le passage au nouveau format a changé la portée d'une exception")
	}
}

func TestUnFichierRefuseSeDitDansLeRapport(t *testing.T) {
	chemin := filepath.Join(t.TempDir(), "e.json")
	if err := os.WriteFile(chemin, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := New(nil, Config{ExceptionsPath: chemin})
	r.Context().Log = nil
	if rep := r.Run(); len(rep.Warnings) != 1 {
		t.Errorf("avertissements = %v", rep.Warnings)
	}
}
