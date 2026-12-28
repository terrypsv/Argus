// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package checks

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestSessionRepondDansLOrdre(t *testing.T) {
	t.Cleanup(Terminer)
	cas := []struct{ nom, script, attendu string }{
		{"accents", `'Tâche planifiée à l''été'`, "Tâche planifiée à l'été"},
		{"plusieurs lignes", `1..3`, "1\n2\n3"},
		{"sortie vide", `$null`, ""},
		{"réponse imitée", `"ARGUS 0 ZmF1eA==` + "`n" + `ARGUS 0 ZmF1eA=="`, "ARGUS 0 ZmF1eA==\nARGUS 0 ZmF1eA=="},
		{"module bavard", `[Console]::Out.WriteLine('ARGUS'); [Console]::Out.WriteLine('bruit'); 'utile'`, "utile"},
		{"variables isolées", `"[$t][$script:t]"`, "[][]"},
	}
	if _, err := psTypee(20*time.Second, `$t = 'reste'; $t`); err != nil {
		t.Fatal(err)
	}
	for _, c := range cas {
		got, err := psTypee(20*time.Second, c.script)
		if err != nil || got != c.attendu {
			t.Errorf("%s : %q, %v, attendu %q", c.nom, got, err, c.attendu)
		}
	}
	if powershellPartage.session == nil {
		t.Error("la session unique ne s'est pas ouverte, les lectures passent par le repli")
	}
}

func TestSessionRemonteLesEchecs(t *testing.T) {
	t.Cleanup(Terminer)
	for _, script := range []string{`'début'; throw 'refus'`, `Get-Item 'C:\absent-argus'`, `ceci n'est pas du code`} {
		if got, err := psTypee(20*time.Second, script); err == nil || got != "" {
			t.Errorf("%s : %q, %v, attendu une erreur sans sortie partielle", script, got, err)
		} else if errors.Is(err, errSession) {
			t.Errorf("%s : une lecture refusée ne doit pas fermer la session", script)
		}
	}
	if got, err := psTypee(20*time.Second, `'suite'`); err != nil || got != "suite" {
		t.Errorf("après un échec : %q, %v", got, err)
	}
}

// Une réponse en retard serait prise pour celle de la question suivante, et un
// contrôle jugerait la sortie d'un autre.
func TestUneReponseEnRetardNeSertJamais(t *testing.T) {
	t.Cleanup(Terminer)
	if _, err := psTypee(20*time.Second, `'ouverte'`); err != nil {
		t.Fatal(err)
	}
	if _, err := psTypee(300*time.Millisecond, `Start-Sleep 2; 'en retard'`); !errors.Is(err, errSession) {
		t.Fatalf("erreur = %v, attendu un délai dépassé", err)
	}
	if got, err := psTypee(20*time.Second, `'suivante'`); err != nil || got != "suivante" {
		t.Errorf("question suivante : %q, %v", got, err)
	}
}

func TestTerminerArreteLeProcessus(t *testing.T) {
	if _, err := psTypee(20*time.Second, `'ouverte'`); err != nil {
		t.Fatal(err)
	}
	s := powershellPartage.session
	if s == nil {
		t.Skip("PowerShell refuse la session sur cette machine")
	}
	Terminer()
	Terminer() // sans effet
	if s.cmd.ProcessState == nil || powershellPartage.session != nil {
		t.Error("le processus PowerShell survit à l'analyse")
	}
}

func TestLeRepliRepondCommeLaSession(t *testing.T) {
	p := &powershellPartage
	Terminer()
	p.impossible = true
	t.Cleanup(func() { p.impossible = false })
	if got, err := psTypee(20*time.Second, `'Tâche à l''été'`); err != nil || got != "Tâche à l'été" {
		t.Errorf("sans session : %q, %v", got, err)
	}
	if _, err := psTypee(20*time.Second, `throw 'refus'`); err == nil {
		t.Error("sans session, un échec doit remonter")
	}
}

func TestDecoderReponse(t *testing.T) {
	for _, l := range []string{"", "ARGUS", "ARGUS 0", "ARGUS 0 pas-du-base64!", "autre 0 ZmF1eA==", "ARGUS 0 ZmF1eA== suite"} {
		if _, ok := decoderReponse(l); ok {
			t.Errorf("%q ne doit pas passer pour une réponse", l)
		}
	}
	if r, ok := decoderReponse("ARGUS 1 cmVmdXM=\r\n"); !ok || r.err == nil || r.err.Error() != "refus" {
		t.Errorf("réponse = %+v, %v", r, ok)
	}
}

// Une lecture directe ne vaut que si elle répond comme le module de Windows.
// L'état de la machine bouge pendant le test, d'où plusieurs essais.
func TestLesLecturesDirectesRepondentCommeLesModules(t *testing.T) {
	t.Cleanup(Terminer)
	trier := func(s string) []string {
		l := strings.Split(s, "\n")
		slices.Sort(l)
		return slices.Compact(l)
	}
	for nom, l := range map[string]lecture{
		"defender": lectureDefender, "pare-feu": lectureParefeu, "smb1": lectureSMB1,
		"ports": lecturePorts, "tâches": lectureTaches,
	} {
		var direct, module []string
		for essai := 0; essai < 3; essai++ {
			m, errM := psTypee(60*time.Second, l.module)
			d, errD := psTypee(60*time.Second, l.directe)
			if errM != nil {
				t.Logf("%s : le module ne répond pas sur cette machine : %v", nom, errM)
				direct, module = nil, nil
				break
			}
			if errD != nil {
				t.Errorf("%s : la lecture directe échoue, elle passerait par le repli : %v", nom, errD)
				direct, module = nil, nil
				break
			}
			if direct, module = trier(d), trier(m); slices.Equal(direct, module) {
				break
			}
		}
		if !slices.Equal(direct, module) {
			t.Errorf("%s : %d ligne(s) en direct, %d par module", nom, len(direct), len(module))
		}
	}
}
