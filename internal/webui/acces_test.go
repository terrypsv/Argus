// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package webui

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/terrypsv/Argus/internal/model"
)

func serveurDEssai(t *testing.T) (*acces, http.Handler) {
	t.Helper()
	a, err := nouvelAcces(4321)
	if err != nil {
		t.Fatal(err)
	}
	s := &server{report: model.Report{Verdict: "rapport secret"}, done: make(chan struct{})}
	return a, a.garder(s.routes())
}

func demander(h http.Handler, adresse, hote string, cookies ...*http.Cookie) *http.Response {
	r := httptest.NewRequest(http.MethodGet, adresse, nil)
	r.Host = hote
	for _, c := range cookies {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Result()
}

func TestLeJetonNeSertQuUneFois(t *testing.T) {
	a, h := serveurDEssai(t)
	const hote = "argus.localhost:4321"
	chemin := strings.TrimPrefix(a.adresse(), "http://"+hote)
	if !strings.HasPrefix(chemin, "/?t=") {
		t.Fatalf("adresse = %s", a.adresse())
	}

	for _, sans := range []string{"/", "/report.json", "/ping", "/quit", "/?t=faux", "/report.json" + chemin[1:]} {
		if r := demander(h, sans, hote); r.StatusCode != http.StatusForbidden {
			t.Errorf("%s sans droit: %d", sans, r.StatusCode)
		}
	}

	r := demander(h, chemin, hote)
	if r.StatusCode != http.StatusSeeOther || r.Header.Get("Location") != "/" {
		t.Fatalf("échange: %d vers %q", r.StatusCode, r.Header.Get("Location"))
	}
	c := r.Cookies()
	if len(c) != 1 || !c[0].HttpOnly || c[0].SameSite != http.SameSiteStrictMode {
		t.Fatalf("cookie = %+v", c)
	}
	if r := demander(h, chemin, hote); r.StatusCode != http.StatusForbidden {
		t.Errorf("le jeton sert une seconde fois: %d", r.StatusCode)
	}

	r = demander(h, "/report.json", hote, c[0])
	corps, _ := io.ReadAll(r.Body)
	if r.StatusCode != http.StatusOK || !strings.Contains(string(corps), "rapport secret") {
		t.Errorf("rapport avec le cookie: %d", r.StatusCode)
	}
	if r := demander(h, "/report.json", "127.0.0.1:4321", c[0]); r.StatusCode != http.StatusOK {
		t.Errorf("rapport par 127.0.0.1: %d", r.StatusCode)
	}
	for _, faux := range []string{"mechant.exemple:4321", "argus.localhost:80", "argus.localhost", "", "localhost:4321"} {
		if r := demander(h, "/report.json", faux, c[0]); r.StatusCode != http.StatusForbidden {
			t.Errorf("hôte %q accepté: %d", faux, r.StatusCode)
		}
	}
}

func TestLaPageNAccepteQueSonScript(t *testing.T) {
	a, h := serveurDEssai(t)
	c := &http.Cookie{Name: a.cookie(), Value: a.session}
	vus := map[string]bool{}
	for range 2 {
		r := demander(h, "/", "argus.localhost:4321", c)
		corps, _ := io.ReadAll(r.Body)
		csp := r.Header.Get("Content-Security-Policy")
		_, reste, ok := strings.Cut(csp, "script-src 'nonce-")
		nonce, _, _ := strings.Cut(reste, "'")
		if !ok || len(nonce) < 32 || strings.Contains(strings.Split(reste, ";")[0], "unsafe-inline") {
			t.Fatalf("CSP = %s", csp)
		}
		if !strings.Contains(string(corps), `<script nonce="`+nonce+`">`) || strings.Contains(string(corps), "{{NONCE}}") {
			t.Error("le script de la page ne porte pas le nonce")
		}
		if vus[nonce] {
			t.Error("le nonce se répète")
		}
		vus[nonce] = true
	}
	if r := demander(h, "/autre", "argus.localhost:4321", c); r.StatusCode != http.StatusNotFound {
		t.Errorf("adresse inconnue: %d", r.StatusCode)
	}
}

func TestEcouterResteSurLaBoucleLocale(t *testing.T) {
	l, port, err := ecouter()
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range l {
		defer e.Close()
		if hote := e.Addr().String(); !strings.HasPrefix(hote, "127.0.0.1:") && !strings.HasPrefix(hote, "[::1]:") {
			t.Errorf("écoute sur %s", hote)
		}
	}
	if port == 0 {
		t.Error("port nul")
	}
}
