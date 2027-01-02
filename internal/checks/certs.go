package checks

import (
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/terrypsv/Argus/internal/model"
)

// A trusted root certificate is the most leveraged object on a machine. Anyone
// holding the matching private key can issue a certificate for any domain, and
// every browser on the host will accept it silently. That makes the root store
// worth watching, and it is the one place where "what changed" matters far more
// than "what is there": a legitimate store holds dozens of vendor roots, so a
// reference list would drift constantly, while a root that appeared since the
// last scan is unambiguous.
//
// The inventory findings here are therefore registered as watched inventories in
// the diff engine, which is what turns this from a list into a detection.

// certInfo is one trusted root, reduced to what a report needs.
type certInfo struct {
	subject string
	expires time.Time
	sha1    string
	sha256  string // vide quand seul le nom du certificat est connu
	local   bool   // added on this machine rather than shipped by the vendor
	compte  string // compte qui seul lui fait confiance, vide pour la machine
	ac      bool   // autorisé à signer d'autres certificats
}

// cle identifie un certificat d'un magasin à l'autre.
func (c certInfo) cle() string {
	if c.sha256 != "" {
		return c.sha256
	}
	return c.sha1
}

// empreinteValide dit si s est une empreinte de n chiffres hexadécimaux.
func empreinteValide(s string, n int) bool {
	return len(s) == n && strings.Trim(s, "0123456789abcdef") == ""
}

// label renders a certificate as a stable inventory line. The fingerprint comes
// first so that two certificates sharing a subject stay distinguishable, and so
// that a re-issued certificate reads as a change rather than as noise.
func (c certInfo) label() string {
	// Subject first so the sorted inventory reads alphabetically, fingerprint
	// last so that two certificates sharing a subject stay distinguishable and
	// a re-issued one reads as a change rather than as noise.
	//
	// Les seize premiers caractères du SHA-1 restent écrits le temps d'une
	// version: c'est ce qui permet à argus diff de reconnaître les certificats
	// d'un rapport plus ancien.
	date := "échéance inconnue"
	if !c.expires.IsZero() {
		date = "expire le " + c.expires.Format("2006-01-02")
	}
	s := fmt.Sprintf("%s  (%s)", trunc(c.subject, 90), date)
	if c.compte != "" {
		s += "  [compte " + c.compte + "]"
	}
	s += "  " + c.sha1[:16]
	if c.sha256 != "" {
		s += "  sha256 " + c.sha256
	}
	return s
}

// interceptionMarkers name products that install a root in order to decrypt
// TLS. Matching on names is a weak signal by construction: it recognises the
// commercial products that announce themselves, and it will never catch an
// attacker who names their root "DigiCert Global Root CA". It is the diff on
// the inventory, not this list, that covers the stealthy case.
var interceptionMarkers = []string{
	"ssl filter", "ssl inspection", "ssl proxy", "ssl scanner",
	"deep packet", "decrypt", "mitmproxy", "fiddler", "charles proxy",
	"portswigger", "zscaler", "netskope", "bluecoat", "blue coat",
	"forcepoint", "websense", "cloudflare warp", "sophos utm",
	"kaspersky anti-virus personal root", "avast trusted ca",
	"bitdefender personal ca", "eset ssl filter",
}

func looksLikeInterception(subject string) bool {
	return containsAny(strings.ToLower(subject), interceptionMarkers...)
}

// parsePEMCerts decodes a PEM stream into certificates, ignoring anything that
// is not a parseable certificate. A malformed entry is skipped rather than
// aborting the check: one bad block in a bundle of a hundred must not cost the
// other ninety-nine.
func parsePEMCerts(data string, local bool) []certInfo {
	var out []certInfo
	rest := []byte(data)
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		der := block.Bytes
		switch block.Type {
		case "CERTIFICATE", "X509 CERTIFICATE":
		case "TRUSTED CERTIFICATE":
			// OpenSSL ajoute ses propres réglages après le certificat.
			var seul asn1.RawValue
			if _, err := asn1.Unmarshal(der, &seul); err != nil {
				continue
			}
			der = seul.FullBytes
		default:
			continue
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			continue
		}
		sum, sum256 := sha1.Sum(c.Raw), sha256.Sum256(c.Raw)
		out = append(out, certInfo{
			subject: certSubject(c),
			expires: c.NotAfter,
			sha1:    hex.EncodeToString(sum[:]),
			sha256:  hex.EncodeToString(sum256[:]),
			local:   local,
			ac:      c.IsCA || c.Version < 3, // avant la version 3, rien ne le dit
		})
	}
	return out
}

// certSubject prefers the common name and falls back to the organisation, since
// some roots carry only one of the two.
func certSubject(c *x509.Certificate) string {
	if s := nomCourt(c.Subject); s != "" {
		return s
	}
	if s := c.Subject.String(); s != "" {
		return s
	}
	return sansNom
}

// sansNom tient lieu de nom à un certificat qui n'en a pas. L'ignorer suffirait
// à cacher une racine.
const sansNom = "certificat sans nom"

func nomCourt(n pkix.Name) string {
	if n.CommonName != "" {
		return n.CommonName
	}
	return strings.Join(n.Organization, ", ")
}

// reunir ne garde qu'une entrée par certificat. Une racine ajoutée puis recopiée
// dans le paquet du système reste une racine ajoutée: c'est ce que fait
// update-ca-certificates, et garder la première rencontrée la donnait pour
// livrée par la distribution.
func reunir(all []certInfo) []certInfo {
	rang := map[string]int{}
	var out []certInfo
	for _, c := range all {
		i, vu := rang[c.cle()]
		if !vu {
			rang[c.cle()] = len(out)
			out = append(out, c)
			continue
		}
		out[i].local = out[i].local || c.local
		if c.compte == "" {
			out[i].compte = "" // la machine entière lui fait confiance
		}
	}
	return out
}

// rootStoreFindings turns a collected store into findings. It is shared by all
// three platforms so that the same situation reads the same way everywhere,
// whatever the command used to gather the certificates.
func rootStoreFindings(all []certInfo, vendorLabel string) []model.Finding {
	if len(all) == 0 {
		return []model.Finding{errFinding("CERT-ROOT-INV", "certificates",
			"Magasin de racines de confiance illisible",
			"Aucun certificat n'a pu être analysé. Rien n'est affirmé sur les ancres de confiance de cette machine.")}
	}

	now := time.Now()
	var inventory, localOnes, intercept, expired []string

	for _, c := range reunir(all) {
		inventory = append(inventory, c.label())
		if c.local {
			localOnes = append(localOnes, c.label())
		}
		if looksLikeInterception(c.subject) {
			intercept = append(intercept, c.label())
		}
		if !c.expires.IsZero() && c.expires.Before(now) {
			expired = append(expired, c.label())
		}
	}
	sort.Strings(inventory)
	sort.Strings(localOnes)
	sort.Strings(intercept)
	sort.Strings(expired)

	var out []model.Finding

	if len(intercept) > 0 {
		out = append(out, fail("CERT-INTERCEPT", "certificates",
			fmt.Sprintf("%d racine(s) de confiance appartiennent à un produit d'interception TLS", len(intercept)),
			model.SevMedium,
			"Le trafic vers chaque site HTTPS de cette machine est déchiffré puis rechiffré par le détenteur de cette racine. C'est ainsi qu'un antivirus ou un proxy d'entreprise inspecte le TLS, et cela signifie qu'une fuite de cette clé privée permettrait de contrefaire n'importe quel site pour cette machine.",
			"Si c'est délibéré, consigner la décision avec argus accept CERT-INTERCEPT --reason \"...\". Sinon, retirer la racine et déterminer comment elle est arrivée là.",
			capEvidence(intercept)...))
	}

	if len(localOnes) > 0 {
		out = append(out, info("CERT-LOCAL", "certificates",
			fmt.Sprintf("%d racine(s) de confiance ont été ajoutées sur cette machine", len(localOnes)),
			"Elles ne sont pas livrées par l'éditeur du système. Chacune peut se porter garante de n'importe quel domaine, donc chacune devrait correspondre à quelque chose que vous avez installé sciemment.",
			capEvidence(localOnes)...))
	}

	if len(expired) > 0 {
		out = append(out, info("CERT-EXPIRED", "certificates",
			fmt.Sprintf("%d racine(s) de confiance ont expiré", len(expired)),
			"Une racine expirée ne peut plus valider de chaîne. Il s'agit donc de ménage et non d'exposition, et elle n'est pas comptée dans la note pour cette raison.",
			capEvidence(expired)...))
	}

	out = append(out, info("CERT-ROOT-INV", "certificates",
		fmt.Sprintf("%d certificat(s) racine de confiance (%s)", len(inventory), vendorLabel),
		"Chacune peut se porter garante de n'importe quel domaine. Une racine apparue depuis l'analyse précédente est le signal sur lequel agir, à comparer avec argus diff.",
		capEvidence(inventory)...))

	return out
}
