//go:build darwin

package checks

import (
	"os"
	"path/filepath"
	"time"

	"github.com/terrypsv/Argus/internal/engine"
	"github.com/terrypsv/Argus/internal/model"
)

// macOS keeps Apple's shipped anchors and locally installed ones in separate
// keychains, so the distinction between vendor and local needs no guesswork.
const (
	appleRootKeychain = "/System/Library/Keychains/SystemRootCertificates.keychain"
	systemKeychain    = "/Library/Keychains/System.keychain"
)

func certStoreCheck(ctx *engine.Context) []model.Finding {
	if !cmdAvailable("security") {
		return []model.Finding{errFinding("CERT-ROOT-INV", "certificates",
			"Magasin de racines de confiance illisible",
			"La commande security est indisponible, les trousseaux n'ont donc pas été lus.")}
	}

	apple := lireTrousseau(appleRootKeychain)
	// Sans chemin, security parcourt les trousseaux du compte et celui du système.
	trousseaux := append(lireTrousseau(systemKeychain), lireTrousseau("")...)

	var findings []model.Finding
	reglages := map[string][]reglageConfiance{}
	for _, d := range []struct {
		nom     string
		options []string
	}{{"", []string{"-d"}}, {domaineCompte, nil}} {
		lus, err := exporterReglages(d.options...)
		if err != nil {
			portee := "de la machine"
			if d.nom != "" {
				portee = "du compte"
			}
			findings = append(findings, errFinding("CERT-TRUST-READ", "certificates",
				"Réglages de confiance "+portee+" illisibles",
				"Une racine ajoutée par ces réglages ne serait pas signalée. "+err.Error()))
			continue
		}
		reglages[d.nom] = lus
	}
	if os.Geteuid() == 0 && os.Getenv("SUDO_USER") != "" {
		findings = append(findings, nonEvalue("CERT-TRUST-USER", "certificates",
			"Réglages de confiance du compte non lus",
			"Sous sudo, macOS donne les réglages de root et non ceux du compte. Une analyse sans sudo les lit."))
	}

	racines, autres := racinesMac(apple, trousseaux, reglages)
	findings = append(rootStoreFindings(racines, "ancres Apple et réglages de confiance"), findings...)

	// Une décision de confiance peut aussi retirer ce qu'Apple accordait. Elle ne
	// change pas la liste des racines, donc elle se lit à part.
	if len(autres) > 0 {
		findings = append(findings, info("CERT-TRUSTOVERRIDE", "certificates",
			"Des décisions de confiance ont été modifiées",
			"Quelqu'un a modifié la décision de confiance pour un ou plusieurs certificats de cette machine. Cela peut accorder une confiance que l'éditeur n'accordait pas, ou retirer celle qu'il accordait.",
			capEvidence(autres)...))
	}
	return findings
}

func lireTrousseau(chemin string) []certInfo {
	args := []string{"find-certificate", "-a", "-p"}
	if chemin != "" {
		args = append(args, chemin)
	}
	// Une erreur accompagne parfois une lecture partielle: ce qui est lu sert.
	out, _ := runCmd(30*time.Second, "security", args...)
	return parsePEMCerts(out, false)
}

// exporterReglages lit un domaine de réglages. security n'écrit que dans un
// fichier, posé ici dans un dossier que seul ce compte peut ouvrir.
func exporterReglages(options ...string) ([]reglageConfiance, error) {
	dossier, err := os.MkdirTemp("", "argus-confiance-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dossier)
	chemin := filepath.Join(dossier, "reglages.plist")
	args := append([]string{"trust-settings-export"}, options...)
	if _, err := runCmd(20*time.Second, "security", append(args, chemin)...); err != nil {
		return nil, err
	}
	f, err := os.OpenInRoot(dossier, filepath.Base(chemin))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return lireReglagesConfiance(f)
}
