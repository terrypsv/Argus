// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package checks

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"
)

// Les réglages de confiance de macOS se lisent dans l'export que produit
// security, pas dans son affichage: dump-trust-settings ne montre que les
// certificats encore présents dans un trousseau. Une confiance accordée à un
// certificat retiré depuis reste active, et l'affichage répond pourtant
// qu'aucun réglage n'existe.
//
// Ce fichier n'a pas de contrainte de compilation, pour que ses règles soient
// vérifiées sur les trois systèmes.

// reglageConfiance est une décision de confiance portée sur un certificat.
type reglageConfiance struct {
	sha1    string
	nom     string // émetteur, seul nom que porte l'export
	accorde bool   // la décision rend le certificat digne de confiance
}

// Les décisions de SecTrustSettingsResult. Une décision absente vaut confiance.
const (
	confianceRacine     = "1"
	confianceCommeTelle = "2"
)

// noeud est un élément de liste de propriétés, sans interprétation.
type noeud struct {
	XMLName xml.Name
	Texte   string  `xml:",chardata"`
	Enfants []noeud `xml:",any"`
}

// valeur rend l'élément qui suit la clé demandée dans un dictionnaire.
func (n noeud) valeur(cle string) (noeud, bool) {
	for i := 0; i+1 < len(n.Enfants); i += 2 {
		if n.Enfants[i].XMLName.Local == "key" && n.Enfants[i].Texte == cle {
			return n.Enfants[i+1], true
		}
	}
	return noeud{}, false
}

// lirePlist lit une liste de propriétés XML et rend son dictionnaire. Les
// éléments ne deviennent que du texte: rien de ce qu'écrit le fichier ne choisit
// un type ni ne déclenche de code.
func lirePlist(texte string) (noeud, error) {
	var racine noeud
	if err := xml.Unmarshal([]byte(texte), &racine); err != nil {
		return noeud{}, err
	}
	if racine.XMLName.Local != "plist" || len(racine.Enfants) != 1 || racine.Enfants[0].XMLName.Local != "dict" {
		return noeud{}, errors.New("liste de propriétés sans dictionnaire")
	}
	return racine.Enfants[0], nil
}

// lireReglagesConfiance lit l'export de security trust-settings-export.
func lireReglagesConfiance(r io.Reader) ([]reglageConfiance, error) {
	texte, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	racine, err := lirePlist(string(texte))
	if err != nil {
		return nil, fmt.Errorf("export des réglages de confiance illisible: %w", err)
	}
	liste, ok := racine.valeur("trustList")
	if !ok || liste.XMLName.Local != "dict" {
		return nil, errors.New("export des réglages de confiance sans liste")
	}

	var out []reglageConfiance
	for i := 0; i+1 < len(liste.Enfants); i += 2 {
		empreinte := strings.ToLower(strings.TrimSpace(liste.Enfants[i].Texte))
		if !empreinteValide(empreinte, 40) {
			continue // clé réservée au réglage par défaut, sans certificat
		}
		entree := liste.Enfants[i+1]
		out = append(out, reglageConfiance{
			sha1: empreinte, nom: nomEmetteur(entree), accorde: confianceAccordee(entree),
		})
	}
	return out, nil
}

// confianceAccordee suit la règle d'Apple: sans réglage détaillé, le certificat
// est de confiance pour tout usage. Avec, un seul usage accordé suffit.
func confianceAccordee(entree noeud) bool {
	reglages, ok := entree.valeur("trustSettings")
	if !ok || len(reglages.Enfants) == 0 {
		return true
	}
	for _, r := range reglages.Enfants {
		decision, precisee := r.valeur("kSecTrustSettingsResult")
		if !precisee {
			return true
		}
		if d := strings.TrimSpace(decision.Texte); d == confianceRacine || d == confianceCommeTelle {
			return true
		}
	}
	return false
}

func nomEmetteur(entree noeud) string {
	const inconnu = "émetteur inconnu"
	champ, ok := entree.valeur("issuerName")
	if !ok {
		return inconnu
	}
	der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(champ.Texte), ""))
	if err != nil {
		return inconnu
	}
	var rdn pkix.RDNSequence
	if _, err := asn1.Unmarshal(der, &rdn); err != nil {
		return inconnu
	}
	var nom pkix.Name
	nom.FillFromRDNSequence(&rdn)
	if s := nomCourt(nom); s != "" {
		return s
	}
	return inconnu
}

// racinesMac réunit les racines d'Apple et celles qu'un réglage de confiance
// ajoute. Un certificat présent dans un trousseau sans réglage n'est pas une
// racine de confiance: c'est le cas de ceux que macOS crée pour lui-même.
//
// autres rend les réglages qui n'ajoutent pas de racine: une confiance retirée,
// ou un réglage posé sur une racine d'Apple.
func racinesMac(apple, trousseaux []certInfo, reglages map[string][]reglageConfiance) (racines []certInfo, autres []string) {
	racines = append(racines, apple...)
	deApple, connus := map[string]bool{}, map[string]certInfo{}
	for _, c := range apple {
		deApple[c.sha1] = true
		connus[c.sha1] = c
	}
	for _, c := range trousseaux {
		if !deApple[c.sha1] {
			connus[c.sha1] = c
		}
	}
	for _, domaine := range []string{"", domaineCompte} {
		for _, r := range reglages[domaine] {
			c, present := connus[r.sha1]
			if !present {
				c = certInfo{subject: r.nom + " (absent des trousseaux)", sha1: r.sha1}
			}
			if r.accorde && !deApple[r.sha1] {
				c.local, c.compte = true, domaine
				racines = append(racines, c)
				continue
			}
			decision := "confiance retirée"
			if r.accorde {
				decision = "confiance accordée"
			}
			portee := "machine"
			if domaine != "" {
				portee = domaine
			}
			autres = append(autres, fmt.Sprintf("%s, %s, %s", c.label(), decision, portee))
		}
	}
	return racines, autres
}

// domaineCompte désigne les réglages du compte qui lance l'analyse.
const domaineCompte = "utilisateur"
