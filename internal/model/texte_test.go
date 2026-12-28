// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package model

import (
	"encoding/json"
	"testing"
	"unicode/utf8"
)

func TestVisible(t *testing.T) {
	cas := map[string]string{
		"/home/zoé/été ✓":      "/home/zoé/été ✓",
		"x\x1b[2J\x1b[H":       `x\x1b[2J\x1b[H`,
		"a\n  CRITICAL 0":      `a\n  CRITICAL 0`,
		"a\rb":                 `a\rb`,
		"* * *\troot":          "* * * root",
		"titre\x1b]0;faux\x07": `titre\x1b]0;faux\x07`,
		"\u009b2J":             `\x9b2J`,
		"facture\u202efdp.exe": `facture\u202efdp.exe`,
		"brut\xff":             `brut\xff`,
		"ligne\u2028suite":     `ligne\u2028suite`,
		"":                     "",
	}
	for entree, attendu := range cas {
		if obtenu := Visible(entree); obtenu != attendu {
			t.Errorf("Visible(%q) = %q, attendu %q", entree, obtenu, attendu)
		}
	}
}

func FuzzVisible(f *testing.F) {
	f.Add("x\x1b[2J\n\xff\u202e")
	f.Fuzz(func(t *testing.T, s string) {
		v := Visible(s)
		if !utf8.ValidString(v) {
			t.Fatalf("sortie invalide pour %q", s)
		}
		for _, r := range v {
			if agitSurAffichage(r) {
				t.Fatalf("%q laisse passer %U", s, r)
			}
		}
		if Visible(v) != v {
			t.Fatalf("une seconde passe change %q", v)
		}
	})
}

// Le contrôle passe par le JSON, donc par tous les champs publiés: un champ
// ajouté au rapport et oublié par Neutraliser serait vu ici s'il est rempli.
func TestNeutraliserCouvreLeRapport(t *testing.T) {
	const h = "\x1b[2J"
	r := Report{
		Tool: h, Version: h, Author: h, Repository: h, Grade: h, Verdict: h, Profile: h,
		Host:      HostInfo{Hostname: h, OS: h, Arch: h, Kernel: h, Platform: h},
		Hardening: AxisScore{Grade: h, RawGrade: h},
		Integrity: AxisScore{Grade: h, RawGrade: h},
		Findings: []Finding{{
			ID: h, Category: h, Title: h, Detail: h, Remediation: h, Evidence: []string{h},
			Err: h, Accepted: h, Superseded: h, References: []Reference{{Framework: h, ID: h, Title: h}},
		}},
	}
	r.Neutraliser()
	brut, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var libre any
	if err := json.Unmarshal(brut, &libre); err != nil {
		t.Fatal(err)
	}
	var voir func(any)
	voir = func(v any) {
		switch v := v.(type) {
		case string:
			if Visible(v) != v {
				t.Errorf("texte hostile conservé: %q", v)
			}
		case []any:
			for _, e := range v {
				voir(e)
			}
		case map[string]any:
			for _, e := range v {
				voir(e)
			}
		}
	}
	voir(libre)
}
