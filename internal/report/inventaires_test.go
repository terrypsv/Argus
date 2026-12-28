// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package report

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/terrypsv/Argus/internal/model"
)

// Ce test lit les contrôles des trois systèmes plutôt que de les exécuter. Un
// constat qui porte des preuves sans être classé serait muet dans argus diff,
// et personne ne s'en apercevrait.
func TestToutInventaireEstClasse(t *testing.T) {
	// Nombre d'arguments avant les preuves, selon le constructeur.
	fixes := map[string]int{"fail": 6, "info": 4}
	fichiers, err := filepath.Glob(filepath.Join("..", "checks", "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	lus := 0
	for _, f := range fichiers {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		arbre, err := parser.ParseFile(token.NewFileSet(), f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(arbre, func(n ast.Node) bool {
			appel, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			nom, ok := appel.Fun.(*ast.Ident)
			if !ok || fixes[nom.Name] == 0 || len(appel.Args) <= fixes[nom.Name] {
				return true
			}
			litteral, ok := appel.Args[0].(*ast.BasicLit)
			if !ok {
				t.Errorf("%s : un constat à identifiant calculé porte des preuves, le classer ici", f)
				return true
			}
			id, _ := strconv.Unquote(litteral.Value)
			lus++
			_, ignore := ignoredInventories[id]
			if watchedInventories[id] == ignore {
				t.Errorf("%s : %s doit figurer dans une seule des deux tables d'inventaires", f, id)
			}
			return true
		})
	}
	if lus < 40 {
		t.Fatalf("%d constats lus seulement, la lecture ne correspond plus au code", lus)
	}
	for id, raison := range ignoredInventories {
		if raison == "" {
			t.Errorf("%s est ignoré sans raison écrite", id)
		}
	}
}

func inventaire(id string, lignes ...string) model.Finding {
	return model.Finding{ID: id, State: model.StateInfo, Passed: true, Evidence: lignes}
}

func ecart(id string, lignes ...string) model.Finding {
	return model.Finding{ID: id, State: model.StateFailed, Severity: model.SevHigh, Evidence: lignes}
}

// lignes résume une comparaison: "+" pour une ligne apparue, "-" pour disparue.
func lignes(d Diff) string {
	var out []string
	for _, c := range d.Changes {
		switch c.Kind {
		case KindAppeared:
			out = append(out, "+"+c.Line)
		case KindDisappeared:
			out = append(out, "-"+c.Line)
		}
	}
	return strings.Join(out, " ; ")
}

func TestCeQuiIdentifieUneLigne(t *testing.T) {
	const kext = "  143    0 0xffffff7f%s 0x6000     0x6000     com.exemple.pilote (16.1) 1A2B <8 6 5>"
	cas := []struct {
		nom, id, avant, apres string
		change                bool
	}{
		// Un redémarrage ne change rien.
		{"PID sous Linux", "PROC-TEMPEXEC", "812 -> /tmp/agent", "4410 -> /tmp/agent", false},
		{"PID sous macOS", "PROC-TEMPSIGNED", "/tmp/agent (pid 812, signed by X)", "/tmp/agent (pid 77, signed by X)", false},
		{"adresse du noyau", "KEXT-3RD", strings.Replace(kext, "%s", "81a00000", 1), strings.Replace(kext, "%s", "93c00000", 1), false},
		// Une mise à jour non plus.
		{"version d'une extension", "EXT-INVENTORY", "Chrome: Bloqueur 1.2 (abcdef)", "Chrome: Bloqueur 1.10 (abcdef)", false},
		{"version et permissions", "EXT-PERMISSIONS", "Chrome: Notes (beta) 1.2 (abcdef) -> tabs (onglets)", "Chrome: Notes (beta) 1.3 (abcdef) -> tabs (onglets)", false},
		{"version d'une extension système", "SYSEXT-ACTIVE", "* * EQUIPE com.exemple.filtre (1.2/1) Filtre [activated enabled]", "* * EQUIPE com.exemple.filtre (1.3/9) Filtre [activated enabled]", false},
		{"port dynamique en IPv6", "NET-LISTEN", "tcp6/49664 (toutes interfaces)", "tcp6/60773 (toutes interfaces)", false},
		// Ce qui compte reste visible.
		{"autre programme", "PROC-TEMPEXEC", "812 -> /tmp/agent", "812 -> /tmp/autre", true},
		{"permission gagnée", "EXT-PERMISSIONS", "Chrome: Bloqueur 1.2 (abcdef) -> tabs (onglets)", "Chrome: Bloqueur 1.2 (abcdef) -> cookies (sessions); tabs (onglets)", true},
		{"extension remplacée", "EXT-INVENTORY", "Chrome: Bloqueur 1.2 (abcdef)", "Chrome: Bloqueur 1.2 (fedcba)", true},
		{"autre extension noyau", "KEXT-3RD", strings.Replace(kext, "%s", "81a00000", 1), "  9 0 0xffffff7f81a00000 0x1 0x1 com.exemple.autre (1) 1A <8>", true},
		{"extension système désactivée", "SYSEXT-ACTIVE", "* * EQUIPE com.exemple.filtre (1.2/1) Filtre [activated enabled]", "* EQUIPE com.exemple.filtre (1.2/1) Filtre [terminated waiting]", true},
	}
	for _, c := range cas {
		d := Compare(mkReport(inventaire(c.id, c.avant)), mkReport(inventaire(c.id, c.apres)))
		if got := len(d.Changes) > 0; got != c.change {
			t.Errorf("%s : changement %v, attendu %v (%s)", c.nom, got, c.change, lignes(d))
		}
	}
}

func TestUnSecondBinaireAltereSeVoit(t *testing.T) {
	d := Compare(
		mkReport(ecart("INTEG-TAMPERED", "/usr/bin/ssh")),
		mkReport(ecart("INTEG-TAMPERED", "/usr/bin/ssh", "/usr/bin/sudo")))
	if got := lignes(d); got != "+/usr/bin/sudo" || d.Alarming != 1 {
		t.Errorf("lignes = %q, %d alarme(s)", got, d.Alarming)
	}
}

func TestUnInventaireQuiApparaitOuDisparait(t *testing.T) {
	vide, kext := mkReport(), mkReport(inventaire("KEXT-3RD", "com.exemple.pilote"))
	if got := lignes(Compare(vide, kext)); got != "+com.exemple.pilote" {
		t.Errorf("première extension tierce : %q", got)
	}
	if got := lignes(Compare(kext, vide)); got != "-com.exemple.pilote" {
		t.Errorf("dernière extension retirée : %q", got)
	}

	// Un contrôle qui ne répondait pas n'apprend pas que tout est nouveau, et
	// un contrôle qui ne répond plus n'apprend pas que tout a disparu.
	aveugle := mkReport(model.Finding{ID: "KEXT-UNKNOWN", Err: "refus"})
	if got := lignes(Compare(aveugle, kext)) + lignes(Compare(kext, aveugle)); got != "" {
		t.Errorf("lecture impossible d'un côté : %q", got)
	}

	// Un écart corrigé est dit résolu une fois, pas ligne à ligne en plus.
	d := Compare(mkReport(ecart("RUN-SUSP", "x")), vide)
	if len(d.Changes) != 1 || d.Changes[0].Kind != KindResolved {
		t.Errorf("changements = %+v", d.Changes)
	}
}

func TestUnIdentifiantRepeteEstRegroupe(t *testing.T) {
	d := Compare(
		mkReport(ecart("KRN-ENVPRELOAD", "LD_PRELOAD=/opt/a.so")),
		mkReport(ecart("KRN-ENVPRELOAD", "LD_PRELOAD=/opt/a.so"), ecart("KRN-ENVPRELOAD", "LD_PRELOAD=/tmp/b.so")))
	if got := lignes(d); got != "+LD_PRELOAD=/tmp/b.so" || len(d.Changes) != 1 {
		t.Errorf("lignes = %q, changements = %+v", got, d.Changes)
	}

	// Accepter l'un des deux ne rend pas l'autre invisible.
	accepte := ecart("KRN-ENVPRELOAD")
	accepte.Accepted, accepte.Severity = "connu", model.SevCritical
	for _, ordre := range [][]model.Finding{{accepte, ecart("KRN-ENVPRELOAD")}, {ecart("KRN-ENVPRELOAD"), accepte}} {
		if findChange(t, Compare(mkReport(), mkReport(ordre...)), KindNew, "KRN-ENVPRELOAD") == nil {
			t.Error("l'écart ouvert est caché par l'écart accepté")
		}
	}
}

func TestLesRapportsPeuComparablesSontSignales(t *testing.T) {
	a := model.Report{Version: "v1.4.0", Profile: "workstation", Host: model.HostInfo{Hostname: "poste-01"}}
	b := model.Report{Version: "v1.4.1", Profile: "audit", Host: model.HostInfo{Hostname: "poste-02"}}
	if w := Compare(a, a).Warnings; len(w) != 0 {
		t.Errorf("avertissements = %q", w)
	}
	d := Compare(a, b)
	if len(d.Warnings) != 3 {
		t.Fatalf("avertissements = %q, attendu machine, profil et version", d.Warnings)
	}
	// Un rapport ancien qui ne dit pas son profil ne lève pas de doute.
	b.Profile, b.Version, b.Host.Hostname = "", "", ""
	if w := Compare(a, b).Warnings; len(w) != 0 {
		t.Errorf("avertissements = %q", w)
	}

	var ecran, fichier bytes.Buffer
	ConsoleDiff(&ecran, d, false)
	if err := JSONDiff(&fichier, d); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{ecran.String(), fichier.String()} {
		if !strings.Contains(s, "v1.4.1") || !strings.Contains(s, "poste-02") {
			t.Errorf("avertissement absent de :\n%s", s)
		}
	}
}
