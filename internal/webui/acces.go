// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package webui

import (
	"crypto/subtle"
	"net"
	"net/http"
	"strconv"
	"sync"
)

// nomLocal désigne Argus dans la barre d'adresse. Tout nom en .localhost mène à
// cette machine, sans configuration, et deux outils ouverts en même temps ne se
// confondent pas.
const nomLocal = "argus.localhost"

// acces décide qui lit le rapport.
//
// L'adresse ouverte porte un jeton, et cette adresse se voit: elle passe dans la
// ligne de commande du navigateur, que les autres comptes lisent sous Linux. Le
// jeton ne sert donc qu'une fois. La première page l'échange contre un cookie, et
// une adresse relevée ensuite n'ouvre plus rien.
type acces struct {
	port    int
	session string

	mu    sync.Mutex
	jeton string // vide une fois échangé
}

func nouvelAcces(port int) (*acces, error) {
	jeton, err := randomToken()
	if err != nil {
		return nil, err
	}
	session, err := randomToken()
	if err != nil {
		return nil, err
	}
	return &acces{port: port, session: session, jeton: jeton}, nil
}

func (a *acces) adresse() string {
	return "http://" + net.JoinHostPort(nomLocal, strconv.Itoa(a.port)) + "/?t=" + a.jeton
}

// cookie porte le port dans son nom: les cookies n'en tiennent pas compte, et
// deux rapports ouverts en même temps s'effaceraient l'un l'autre.
func (a *acces) cookie() string { return "argus-" + strconv.Itoa(a.port) }

// hoteConnu refuse une page web qui ferait pointer son propre nom de domaine
// vers cette machine pour lire le rapport depuis le navigateur.
func (a *acces) hoteConnu(hote string) bool {
	port := strconv.Itoa(a.port)
	return hote == net.JoinHostPort(nomLocal, port) || hote == net.JoinHostPort("127.0.0.1", port)
}

func (a *acces) echanger(jeton string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.jeton == "" || subtle.ConstantTimeCompare([]byte(jeton), []byte(a.jeton)) != 1 {
		return false
	}
	a.jeton = ""
	return true
}

func (a *acces) reconnu(r *http.Request) bool {
	c, err := r.Cookie(a.cookie())
	return err == nil && subtle.ConstantTimeCompare([]byte(c.Value), []byte(a.session)) == 1
}

// garder protège toutes les adresses du serveur.
func (a *acces) garder(suite http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")

		if !a.hoteConnu(r.Host) {
			http.Error(w, "hôte refusé", http.StatusForbidden)
			return
		}
		if r.Method != http.MethodGet {
			http.Error(w, "méthode refusée", http.StatusMethodNotAllowed)
			return
		}
		if t := r.URL.Query().Get("t"); t != "" && r.URL.Path == "/" && a.echanger(t) {
			http.SetCookie(w, &http.Cookie{
				Name: a.cookie(), Value: a.session, Path: "/",
				HttpOnly: true, SameSite: http.SameSiteStrictMode,
			})
			// La redirection retire le jeton de la barre d'adresse.
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		if !a.reconnu(r) {
			http.Error(w, "Accès refusé. L'adresse d'un rapport ne sert qu'une fois, dans un seul navigateur.\n"+
				"Si vous ne l'avez pas encore ouverte, un autre programme l'a fait: arrêtez argus et relancez-le.",
				http.StatusForbidden)
			return
		}
		suite.ServeHTTP(w, r)
	})
}

// ecouter prend le même port en IPv4 et en IPv6. Le navigateur peut essayer ::1
// d'abord, et un autre programme qui y écouterait recevrait le jeton.
func ecouter() ([]net.Listener, int, error) {
	var dernier error
	for range 20 {
		v4, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			return nil, 0, err
		}
		port := v4.Addr().(*net.TCPAddr).Port
		v6, err := net.Listen("tcp6", net.JoinHostPort("::1", strconv.Itoa(port)))
		if err == nil {
			return []net.Listener{v4, v6}, port, nil
		}
		if !ipv6Local() {
			return []net.Listener{v4}, port, nil
		}
		_ = v4.Close()
		dernier = err
	}
	return nil, 0, dernier
}

func ipv6Local() bool {
	l, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		return false
	}
	_ = l.Close()
	return true
}
