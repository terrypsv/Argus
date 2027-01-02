// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package checks

import (
	"strings"

	"github.com/terrypsv/Argus/internal/model"
)

// Ce fichier juge ce que répondent les outils de macOS. Une réponse non reconnue
// donne une erreur de contrôle, jamais un verdict. Il n'a pas de contrainte de
// compilation, pour que ses règles soient vérifiées sur les trois systèmes.

// jugerSIP lit csrutil status. Une configuration personnalisée laisse la
// protection en place avec des trous, et la liste des trous est ce qui compte.
func jugerSIP(sortie string) []model.Finding {
	bas := strings.ToLower(sortie)
	etat, suite, _ := strings.Cut(bas, "\n")
	_, etat, connu := strings.Cut(etat, "status:")
	etat = strings.TrimSuffix(strings.TrimSpace(etat), ".")

	const remede = "Le réactiver depuis le mode Recovery avec csrutil enable. Désactivé, il laisse un programme malveillant modifier le système."
	switch {
	case connu && strings.Contains(etat, "custom configuration"):
		var coupees []string
		lues := 0
		for _, l := range strings.Split(suite, "\n") {
			nom, valeur, ok := strings.Cut(strings.TrimSpace(l), ":")
			valeur = strings.TrimSpace(valeur)
			if !ok || valeur != "enabled" && valeur != "disabled" {
				continue
			}
			lues++
			// Réservé aux machines d'Apple, il est coupé partout ailleurs.
			if valeur == "disabled" && nom != "apple internal" {
				coupees = append(coupees, nom)
			}
		}
		switch {
		case len(coupees) > 0:
			return []model.Finding{fail("SIP-CUSTOM", "hardening",
				"System Integrity Protection est en partie désactivé", model.SevHigh,
				"Protections coupées : "+strings.Join(coupees, ", ")+".", remede)}
		case lues > 0:
			return []model.Finding{pass("SIP-ON", "hardening", "System Integrity Protection est actif")}
		}
	case connu && etat == "enabled":
		return []model.Finding{pass("SIP-ON", "hardening", "System Integrity Protection est actif")}
	case connu && etat == "disabled":
		return []model.Finding{fail("SIP-OFF", "hardening",
			"System Integrity Protection est désactivé", model.SevHigh, trunc(sortie, 200), remede)}
	}
	return []model.Finding{errFinding("SIP-UNKNOWN", "hardening",
		"État de System Integrity Protection illisible", nonReconnue("csrutil", sortie))}
}

func nonReconnue(outil, sortie string) string {
	return outil + " a répondu dans une forme non reconnue : " + trunc(strings.Join(strings.Fields(sortie), " "), 120)
}

func jugerGatekeeper(sortie string) []model.Finding {
	bas := strings.ToLower(sortie)
	switch {
	case strings.Contains(bas, "assessments enabled"):
		return []model.Finding{pass("GK-ON", "hardening", "Gatekeeper est actif")}
	case strings.Contains(bas, "assessments disabled"):
		return []model.Finding{fail("GK-OFF", "hardening",
			"Gatekeeper est désactivé", model.SevHigh,
			trunc(sortie, 200), "Le réactiver avec sudo spctl --master-enable, pour que les applications non signées soient bloquées.")}
	}
	return []model.Finding{errFinding("GK-UNKNOWN", "hardening", "État de Gatekeeper illisible", nonReconnue("spctl", sortie))}
}

func jugerFileVault(sortie string) []model.Finding {
	bas := strings.ToLower(sortie)
	switch {
	case strings.Contains(bas, "filevault is on"):
		return []model.Finding{pass("FV-ON", "disk", "Le chiffrement FileVault est actif")}
	case strings.Contains(bas, "filevault is off"):
		return []model.Finding{fail("FV-OFF", "disk",
			"Le chiffrement FileVault est inactif", model.SevMedium,
			"Les données du disque ne sont pas chiffrées au repos.", "Activer FileVault dans Réglages Système, Confidentialité et sécurité.")}
	}
	return []model.Finding{errFinding("FV-UNKNOWN", "disk", "État de FileVault illisible", nonReconnue("fdesetup", sortie))}
}

// jugerParefeuMac lit l'état du pare-feu applicatif, tel que le donnent
// socketfilterfw ou les préférences du système. 2 bloque toute entrée non
// essentielle, et n'est pas un pare-feu coupé.
func jugerParefeuMac(sortie string) []model.Finding {
	etat := strings.TrimSpace(sortie)
	if _, apres, ok := strings.Cut(strings.ToLower(etat), "state = "); ok {
		etat = strings.TrimSpace(strings.TrimRight(apres, ") \n"))
	}
	switch etat {
	case "1", "2":
		return []model.Finding{pass("FW-ON", "network", "Le pare-feu applicatif est actif")}
	case "0":
		return []model.Finding{fail("FW-OFF", "network",
			"Le pare-feu applicatif est inactif", model.SevMedium,
			"Rien ne filtre les connexions entrantes vers les applications de cette machine.",
			"L'activer dans Réglages Système, Réseau, Pare-feu.",
			trunc(strings.TrimSpace(sortie), 120))}
	}
	return []model.Finding{errFinding("FW-UNKNOWN", "network", "État du pare-feu illisible", nonReconnue("macOS", sortie))}
}
