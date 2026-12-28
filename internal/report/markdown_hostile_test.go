// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package report

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/terrypsv/Argus/internal/model"
)

func TestCodeMD(t *testing.T) {
	for entree, attendu := range map[string]string{
		"/usr/bin/ls": "`/usr/bin/ls`",
		"a`b":         "`` a`b ``",
		"a``b`":       "``` a``b` ```",
	} {
		if obtenu := codeMD(entree); obtenu != attendu {
			t.Errorf("codeMD(%q) = %q, attendu %q", entree, obtenu, attendu)
		}
	}
}

func TestTexteMD(t *testing.T) {
	if obtenu := texteMD("\\[a](b)"); obtenu != "\\\\\\[a](b)" {
		t.Errorf("un antislash annule l'échappement: %q", obtenu)
	}
}

func TestLeMarkdownNEstPasInjectable(t *testing.T) {
	const h = "<img src=x> [ici](http://exemple.invalid) a|b"
	var b bytes.Buffer
	Markdown(&b, model.Report{Counts: map[string]int{"accepted": 1}, Host: model.HostInfo{Hostname: h}, Findings: []model.Finding{
		{ID: "A", Category: "disk", Title: h, Detail: h, Severity: model.SevHigh, State: model.StateFailed},
		{ID: "B", Category: "disk", Title: h, Accepted: h, Severity: model.SevHigh, State: model.StateFailed},
		{ID: "C", Category: "disk", Title: h, Err: h, State: model.StateUnevaluated},
		{ID: "D", Category: "disk", Title: h, State: model.StatePassed},
		{ID: "E", Category: "disk", Title: h, State: model.StateInfo},
	}})
	for _, brut := range []string{"<img", " [ici]", "a|b"} {
		if strings.Contains(b.String(), brut) {
			t.Errorf("%q passe tel quel dans le Markdown", brut)
		}
	}
}

func TestUnRapportFabriqueEstNeutraliseALaLecture(t *testing.T) {
	chemin := filepath.Join(t.TempDir(), "r.json")
	brut := `{"host":{"hostname":"h\u001b[2J"},"findings":[{"id":"A","severity":"HIGH","title":"t\n","evidence":["e\u001b[H"]}]}`
	if err := os.WriteFile(chemin, []byte(brut), 0o600); err != nil {
		t.Fatal(err)
	}
	rep, err := LoadReport(chemin)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Host.Hostname != `h\x1b[2J` || rep.Findings[0].Title != `t\n` || rep.Findings[0].Evidence[0] != `e\x1b[H` {
		t.Errorf("rapport relu sans neutralisation: %+v", rep)
	}
}
