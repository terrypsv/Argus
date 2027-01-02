// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package checks

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func pemInvente(t *testing.T, nom string, ac bool) string {
	t.Helper()
	cle, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	m := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: nom},
		NotBefore: time.Now(), NotAfter: time.Now().AddDate(5, 0, 0),
		IsCA: ac, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, m, m, &cle.PublicKey, cle)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestRacinesLinux(t *testing.T) {
	racine := t.TempDir()
	ecrire := func(chemin, contenu string) {
		t.Helper()
		chemin = filepath.Join(racine, chemin)
		if err := os.MkdirAll(filepath.Dir(chemin), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(chemin, []byte(contenu), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	remplacer := func(cible *[]string, valeurs ...string) {
		ancien := *cible
		t.Cleanup(func() { *cible = ancien })
		*cible = nil
		for _, v := range valeurs {
			*cible = append(*cible, filepath.Join(racine, v))
		}
	}
	remplacer(&vendorBundles, "ssl/ca-certificates.crt")
	remplacer(&localAnchorDirs, "local")
	remplacer(&vendorAnchorDirs, "livrees")
	remplacer(&hashedDirs, "ssl")

	livree, ancre := pemInvente(t, "Livrée", true), pemInvente(t, "Ancre", true)
	glissee, condensee := pemInvente(t, "Glissée", true), pemInvente(t, "Condensée", true)
	service := pemInvente(t, "Service", false)

	locales := func() string {
		f := findByID(rootStoreFindings(racinesLinux(), "essai"), "CERT-LOCAL")
		if f == nil {
			return ""
		}
		return strings.Join(f.Evidence, "\n")
	}

	// update-ca-certificates recopie l'ancre locale dans le paquet.
	ecrire("ssl/ca-certificates.crt", livree+ancre)
	ecrire("local/ancre.crt", ancre)
	if got := locales(); !strings.Contains(got, "Ancre") || strings.Contains(got, "Livrée") {
		t.Errorf("sans référence du paquet, racines ajoutées = %q", got)
	}

	ecrire("ssl/ca-certificates.crt", livree+ancre+glissee)
	ecrire("livrees/livree.crt", livree)
	ecrire("ssl/0a1b2c3d.0", condensee)
	bloc, _ := pem.Decode([]byte(pemInvente(t, "Format OpenSSL", true)))
	ecrire("ssl/3a1b2c3d.0", string(pem.EncodeToMemory(&pem.Block{
		Type: "TRUSTED CERTIFICATE", Bytes: append(bloc.Bytes, 0x30, 0x00),
	})))
	ecrire("ssl/4a1b2c3d.0", pemInvente(t, "", true))
	ecrire("ssl/1a1b2c3d.0", livree)
	ecrire("ssl/2a1b2c3d.0", service)
	ecrire("ssl/ignoree.pem", pemInvente(t, "Sans nom condensé", true))
	got := locales()
	for _, attendu := range []string{"Ancre", "Glissée", "Condensée", "Format OpenSSL", sansNom} {
		if !strings.Contains(got, attendu) {
			t.Errorf("%s devrait être une racine ajoutée: %q", attendu, got)
		}
	}
	for _, exclu := range []string{"Livrée", "Service", "Sans nom"} {
		if strings.Contains(got, exclu) {
			t.Errorf("%s ne devrait pas être signalée: %q", exclu, got)
		}
	}
}
