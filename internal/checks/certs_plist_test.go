// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package checks

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
	"time"
)

const (
	empreinteA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	empreinteB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	empreinteC = "cccccccccccccccccccccccccccccccccccccccc"
)

func exportConfiance(entrees string) string {
	return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>trustList</key>
	<dict>` + entrees + `</dict>
	<key>trustVersion</key>
	<integer>1</integer>
</dict>
</plist>`
}

func TestLireReglagesConfiance(t *testing.T) {
	der, err := asn1.Marshal(pkix.Name{CommonName: "AC inventée"}.ToRDNSequence())
	if err != nil {
		t.Fatal(err)
	}
	nom := base64.StdEncoding.EncodeToString(der)
	entree := func(empreinte, contenu string) string {
		return "<key>" + strings.ToUpper(empreinte) + "</key><dict>" + contenu + "</dict>\n"
	}
	decision := func(resultats ...string) string {
		s := "<key>trustSettings</key><array>"
		for _, r := range resultats {
			s += "<dict>" + r + "</dict>"
		}
		return s + "</array>"
	}
	resultat := func(n int) string {
		return fmt.Sprintf("<key>kSecTrustSettingsResult</key><integer>%d</integer>", n)
	}

	cas := []struct {
		nom, contenu string
		accorde      bool
	}{
		{"sans réglage détaillé", "", true},
		{"liste vide", "<key>trustSettings</key><array/>", true},
		{"décision absente", decision("<key>kSecTrustSettingsPolicyName</key><string>sslServer</string>"), true},
		{"racine de confiance", decision(resultat(1)), true},
		{"confiance comme racine", decision(resultat(2)), true},
		{"refusée", decision(resultat(3)), false},
		{"non précisée", decision(resultat(4)), false},
		{"refusée pour un usage, accordée pour un autre", decision(resultat(3), resultat(1)), true},
	}
	for _, c := range cas {
		t.Run(c.nom, func(t *testing.T) {
			corps := "<key>issuerName</key><data>\n\t" + nom[:8] + "\n\t" + nom[8:] + "\n</data>" + c.contenu
			got, err := lireReglagesConfiance(strings.NewReader(exportConfiance(entree(empreinteA, corps))))
			if err != nil || len(got) != 1 {
				t.Fatalf("lecture = %v, %v", got, err)
			}
			if got[0] != (reglageConfiance{sha1: empreinteA, nom: "AC inventée", accorde: c.accorde}) {
				t.Errorf("réglage = %+v", got[0])
			}
		})
	}

	if got, err := lireReglagesConfiance(strings.NewReader(exportConfiance(""))); err != nil || len(got) != 0 {
		t.Errorf("un domaine sans réglage doit se lire sans erreur: %v, %v", got, err)
	}
	for _, s := range []string{"", "pas du xml", "<plist></plist>", "<plist><dict/></plist>", "<autre><dict/></autre>"} {
		if _, err := lireReglagesConfiance(strings.NewReader(s)); err == nil {
			t.Errorf("%q devrait être refusé", s)
		}
	}
}

func TestRacinesMac(t *testing.T) {
	futur := time.Now().AddDate(5, 0, 0)
	apple := []certInfo{cert("Racine Apple", false, futur, empreinteA)}
	trousseaux := []certInfo{
		cert("AC ajoutée", false, futur, empreinteB),
		cert("Identité créée par macOS", false, futur, strings.Repeat("d", 40)),
	}
	racines, autres := racinesMac(apple, trousseaux, map[string][]reglageConfiance{
		"":            {{sha1: empreinteB, accorde: true}, {sha1: empreinteA, accorde: false}},
		domaineCompte: {{sha1: empreinteC, nom: "AC retirée", accorde: true}},
	})

	fs := rootStoreFindings(racines, "essai")
	inventaire := strings.Join(findByID(fs, "CERT-ROOT-INV").Evidence, "\n")
	if strings.Contains(inventaire, "Identité créée") {
		t.Error("un certificat sans réglage de confiance n'est pas une racine")
	}
	local := strings.Join(findByID(fs, "CERT-LOCAL").Evidence, "\n")
	for _, attendu := range []string{"AC ajoutée", "AC retirée (absent des trousseaux)  (échéance inconnue)  [compte utilisateur]"} {
		if !strings.Contains(local, attendu) {
			t.Errorf("%q manque dans %q", attendu, local)
		}
	}
	if strings.Contains(local, "Racine Apple") {
		t.Error("une racine d'Apple n'est pas une racine ajoutée")
	}
	if findByID(fs, "CERT-EXPIRED") != nil {
		t.Error("une échéance inconnue n'est pas une échéance passée")
	}
	if len(autres) != 1 || !strings.Contains(autres[0], "Racine Apple") || !strings.Contains(autres[0], "confiance retirée, machine") {
		t.Errorf("réglages restants = %v", autres)
	}
}
