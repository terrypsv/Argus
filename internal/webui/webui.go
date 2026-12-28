// Package webui serves a scan report as an interactive page in the local
// browser.
//
// The design constraints come from what Argus is. A security report must not be
// reachable from the network, not even for a second, so the listener binds to
// the loopback interface on a port the kernel picks. Any other local process
// could still reach that port, so the address carries a single-use token that
// the first page trades for a cookie, see acces.go. And because a scanner has no business outliving its own report, the
// server shuts itself down once the page stops answering.
package webui

import (
	"bytes"
	"context"
	"crypto/rand"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"runtime"
	"sync"
	"time"

	"github.com/terrypsv/Argus/internal/fichier"
	"github.com/terrypsv/Argus/internal/model"
	"github.com/terrypsv/Argus/internal/outil"
)

//go:embed index.html
var assets embed.FS

// idleTimeout is how long the server waits without a heartbeat before closing.
// The page pings while it is open, so closing the tab ends the process.
const idleTimeout = 45 * time.Second

type server struct {
	report model.Report

	mu       sync.Mutex
	lastSeen time.Time
	done     chan struct{}
	closeOne sync.Once
}

// Serve renders the report in the browser and blocks until the page is closed.
func Serve(rep model.Report, out io.Writer, openBrowser bool) error {
	ecoutes, port, err := ecouter()
	if err != nil {
		return fmt.Errorf("cannot open a local listener: %w", err)
	}
	a, err := nouvelAcces(port)
	if err != nil {
		return fmt.Errorf("cannot generate an access token: %w", err)
	}

	s := &server{
		report:   rep,
		lastSeen: time.Now(),
		done:     make(chan struct{}),
	}
	httpSrv := &http.Server{
		Handler:           a.garder(s.routes()),
		ReadHeaderTimeout: 5 * time.Second,
	}

	url := a.adresse()
	fmt.Fprintf(out, "\nRapport interactif : %s\n", url)
	fmt.Fprintf(out, "Cette adresse ne sert qu'une fois. Le rapport se ferme tout seul quand vous quittez la page.\n")

	switch {
	case !openBrowser:
	case fichier.Privilegie():
		// Un navigateur lancé d'ici aurait tous les droits, sur tout le web.
		fmt.Fprintf(out, "\nArgus a les droits d'administration, il n'ouvre donc pas le navigateur. Ouvrez l'adresse\n"+
			"vous-même, ou enregistrez le rapport puis affichez-le sous votre compte :\n"+
			"  argus scan --json rapport.json\n  argus serve --report rapport.json\n")
	default:
		_ = open(url)
	}

	go s.watchIdle()
	go func() {
		<-s.done
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(ctx)
	}()

	fins := make(chan error, len(ecoutes))
	for _, l := range ecoutes {
		go func() { fins <- httpSrv.Serve(l) }()
	}
	for range ecoutes {
		if err := <-fins; err != nil && err != http.ErrServerClosed {
			_ = httpSrv.Close()
			return err
		}
	}
	return nil
}

func (s *server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", s.handleIndex)
	mux.HandleFunc("/report.json", s.handleReport)
	mux.HandleFunc("/ping", s.handlePing)
	mux.HandleFunc("/quit", s.handleQuit)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.touch()
		mux.ServeHTTP(w, r)
	})
}

func (s *server) touch() {
	s.mu.Lock()
	s.lastSeen = time.Now()
	s.mu.Unlock()
}

func (s *server) watchIdle() {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-s.done:
			return
		case <-t.C:
			s.mu.Lock()
			idle := time.Since(s.lastSeen)
			s.mu.Unlock()
			if idle > idleTimeout {
				s.shutdown()
				return
			}
		}
	}
}

func (s *server) shutdown() {
	s.closeOne.Do(func() { close(s.done) })
}

func (s *server) handleIndex(w http.ResponseWriter, r *http.Request) {
	page, err := assets.ReadFile("index.html")
	if err != nil {
		http.Error(w, "page introuvable", http.StatusInternalServerError)
		return
	}
	nonce, err := randomToken()
	if err != nil {
		http.Error(w, "page indisponible", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	// The page loads nothing from anywhere: say so, and let the browser enforce it.
	w.Header().Set("Content-Security-Policy",
		"default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-"+nonce+"'; connect-src 'self'; "+
			"base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	_, _ = w.Write(bytes.Replace(page, []byte("{{NONCE}}"), []byte(nonce), 1))
}

func (s *server) handleReport(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(s.report)
}

func (s *server) handlePing(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) handleQuit(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusNoContent)
	go func() {
		time.Sleep(200 * time.Millisecond)
		s.shutdown()
	}()
}

func randomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// open asks the desktop to show the URL. Failure is not fatal: the address has
// already been printed, so the person can paste it themselves.
func open(url string) error {
	nom, args := "xdg-open", []string{url}
	switch runtime.GOOS {
	case "windows":
		nom, args = "rundll32", []string{"url.dll,FileProtocolHandler", url}
	case "darwin":
		nom = "open"
	}
	// The desktop session's own environment is kept here: without it, the browser
	// cannot find the display it must open on.
	chemin, err := outil.Chemin(nom)
	if err != nil {
		return err
	}
	return exec.Command(chemin, args...).Start()
}
