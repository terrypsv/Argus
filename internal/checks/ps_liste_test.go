// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package checks

import (
	"encoding/base64"
	"regexp"
	"slices"
	"strings"
	"testing"
)

var formePSListe = regexp.MustCompile(`^\(\[Text\.Encoding\]::UTF8\.GetString\(\[Convert\]::FromBase64String\('([A-Za-z0-9+/=]*)'\)\) -split \[char\]0\)$`)

// Quel que soit le texte, seul l'alphabet de l'encodage entre dans le script, et
// le texte en ressort intact.
func FuzzPSListe(f *testing.F) {
	for _, q := range []string{"'", "\u2018", "\u2019", "\u201a", "\u201b", "\"", "`", "$(", "\n"} {
		f.Add(`C:\a` + q + `); exit; @(` + q + `b`)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if strings.Contains(s, "\x00") {
			t.Skip()
		}
		m := formePSListe.FindStringSubmatch(psListe([]string{s, "fin"}))
		if m == nil {
			t.Fatalf("%q modifie la forme du script", s)
		}
		brut, err := base64.StdEncoding.DecodeString(m[1])
		if err != nil || !slices.Equal(strings.Split(string(brut), "\x00"), []string{s, "fin"}) {
			t.Fatalf("%q ressort en %q, %v", s, brut, err)
		}
	})
}
