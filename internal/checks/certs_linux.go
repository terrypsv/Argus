//go:build linux

package checks

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/terrypsv/Argus/internal/engine"
	"github.com/terrypsv/Argus/internal/model"
)

// Debian and Red Hat both reserve a directory for administrator-added anchors,
// which gives a clean separation the check can rely on: anything found there was
// put there deliberately by someone on this machine.
var (
	vendorBundles = []string{
		"/etc/ssl/certs/ca-certificates.crt", // Debian, Ubuntu, Kali, Arch
		"/etc/pki/tls/certs/ca-bundle.crt",   // Red Hat, Fedora
		"/etc/ssl/cert.pem",                  // Alpine
	}
	localAnchorDirs = []string{
		"/usr/local/share/ca-certificates",          // Debian family
		"/etc/pki/ca-trust/source/anchors",          // Red Hat family
		"/etc/ca-certificates/trust-source/anchors", // Arch
	}
	// Ce que le paquet de la distribution livre, quand il le dépose aussi à
	// l'unité. Une racine du paquet absente d'ici a été ajoutée au fichier.
	vendorAnchorDirs = []string{"/usr/share/ca-certificates/mozilla"}
	// OpenSSL y cherche une racine par son nom condensé, sans passer par le
	// paquet: un fichier déposé là suffit à faire accepter un certificat.
	hashedDirs = []string{"/etc/ssl/certs", "/etc/pki/tls/certs"}

	nomCondense = regexp.MustCompile(`^[0-9a-f]{8}\.[0-9]+$`)
)

func certStoreCheck(ctx *engine.Context) []model.Finding {
	return rootStoreFindings(racinesLinux(), "paquet de la distribution et ancres locales")
}

func estFichierCert(nom string) bool {
	nom = strings.ToLower(nom)
	return strings.HasSuffix(nom, ".crt") || strings.HasSuffix(nom, ".pem")
}

// lireAncres lit les certificats des fichiers retenus d'un dossier.
func lireAncres(dir string, retenir func(string) bool, local bool) []certInfo {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []certInfo
	for _, e := range entries {
		if !e.IsDir() && retenir(e.Name()) {
			out = append(out, parsePEMCerts(readFile(filepath.Join(dir, e.Name())), local)...)
		}
	}
	return out
}

func racinesLinux() []certInfo {
	var all []certInfo

	for _, bundle := range vendorBundles {
		if !fileExists(bundle) {
			continue
		}
		all = append(all, parsePEMCerts(readFile(bundle), false)...)
		break // the first bundle found is this distribution's store
	}

	livrees := map[string]bool{}
	for _, dir := range vendorAnchorDirs {
		for _, c := range lireAncres(dir, estFichierCert, false) {
			livrees[c.cle()] = true
		}
	}
	if len(livrees) > 0 {
		for i := range all {
			all[i].local = !livrees[all[i].cle()]
		}
	}

	duPaquet := map[string]bool{}
	for _, c := range all {
		duPaquet[c.cle()] = true
	}
	for _, dir := range hashedDirs {
		for _, c := range lireAncres(dir, nomCondense.MatchString, true) {
			// Le certificat autosigné d'un service y a sa place, et ne peut rien signer.
			if c.ac && !duPaquet[c.cle()] && !livrees[c.cle()] {
				all = append(all, c)
			}
		}
	}

	for _, dir := range localAnchorDirs {
		all = append(all, lireAncres(dir, estFichierCert, true)...)
	}
	return all
}
