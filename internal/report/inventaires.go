// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package report

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/terrypsv/Argus/internal/model"
)

// Un inventaire est un constat dont les preuves forment une liste. Son
// identifiant ne change jamais: un port qui s'ouvre ou un programme qui se lance
// au démarrage n'apparaît que comme une ligne de plus, et c'est souvent là
// qu'une intrusion se voit en premier.
//
// Tout constat qui porte des preuves est rangé dans l'une des deux tables. Un
// test lit les contrôles et refuse celui qui n'est dans aucune: un inventaire
// oublié ne se signale pas de lui-même, il se tait.

// watchedInventories sont comparés ligne à ligne.
var watchedInventories = map[string]bool{
	// Réseau et protections.
	"NET-LISTEN": true, "FW-OFF": true, "AV-THIRDPARTY": true,
	// Démarrage et persistance.
	"RUN-INV": true, "RUN-SIGNED": true, "RUN-SUSP": true,
	"TASK-SUSP": true, "TASK-SIGNED": true, "CRON-SUSP": true, "SVC-SUSP": true,
	"LA-INV": true, "LA-SIGNED": true, "LA-SUSP": true,
	// Noyau.
	"KEXT-3RD": true, "SYSEXT-ACTIVE": true, "KRN-TAINT": true,
	"KRN-LDPRELOAD": true, "KRN-ENVPRELOAD": true,
	// Fichiers.
	"SUID-INV": true, "SUID-SUSP": true, "WW-SYSTEM": true, "WW-DIR": true,
	"INTEG-CHANGED": true, "INTEG-TAMPERED": true, "INTEG-UPDATED": true, "INTEG-MISSING": true,
	"PKG-ALTERED": true, "PKG-MISSING": true, "PKG-CONFIG": true,
	// Processus.
	"PROC-DELETED": true, "PROC-TEMPEXEC": true, "PROC-TEMPSIGNED": true,
	"PROC-MEMFD": true, "PROC-VANISHED": true,
	// Comptes, certificats, navigateurs.
	"ADM-LIST": true, "ACC-UID0": true, "ACC-EMPTYPW": true,
	"CERT-ROOT-INV": true, "CERT-LOCAL": true, "CERT-INTERCEPT": true, "CERT-TRUSTOVERRIDE": true,
	"EXT-INVENTORY": true, "EXT-PERMISSIONS": true,
}

// ignoredInventories portent des preuves dont le changement ne dit rien d'une
// attaque. La raison est écrite, pour qu'elle puisse être discutée.
var ignoredInventories = map[string]string{
	"DISK-INV":        "l'occupation d'un disque change à chaque analyse",
	"CERT-EXPIRED":    "un certificat expire avec le temps, sans que personne n'agisse",
	"PKG-DOC":         "la documentation d'un paquet n'exécute rien",
	"PROC-UPGRADED":   "une mise à jour de paquet remplace des binaires en cours d'exécution",
	"PROC-UNRESOLVED": "des processus ordinaires, dont seul le nom est connu",
}

var (
	pidLinux = regexp.MustCompile(`^\d+ -> `)
	pidMac   = regexp.MustCompile(`\(pid \d+, `)
	// Une extension s'écrit "navigateur: nom version (identifiant)".
	versionExtension = regexp.MustCompile(`^(.*) \S+ (\([^()]*\))$`)
	versionSysteme   = regexp.MustCompile(` \(\d[^()]*\)`)
	identifiantKext  = regexp.MustCompile(`(?:^|\s)([A-Za-z][\w-]*(?:\.[\w-]+)+)`)
)

// EvidenceKey rend ce qui identifie une ligne d'inventaire. Le PID et l'adresse
// d'une extension noyau changent à chaque démarrage, la version d'une extension
// à chaque mise à jour: les comparer tels quels ferait apparaître et disparaître
// les mêmes éléments sans fin, et la ligne qui compte s'y perdrait.
func EvidenceKey(id, line string) string {
	switch {
	case strings.HasPrefix(id, "PROC-"):
		return pidMac.ReplaceAllString(pidLinux.ReplaceAllString(line, ""), "(")
	case strings.HasPrefix(id, "EXT-"):
		// Les permissions suivent la flèche. Elles restent dans la clé: une
		// extension qui en gagne une est un changement.
		extension, permissions, _ := strings.Cut(line, " -> ")
		return versionExtension.ReplaceAllString(extension, "$1 $2") + " -> " + permissions
	case id == "SYSEXT-ACTIVE":
		return versionSysteme.ReplaceAllString(line, "")
	case id == "KEXT-3RD":
		if m := identifiantKext.FindStringSubmatch(line); m != nil {
			return m[1]
		}
	}
	return line
}

// ajoutsCert sont les champs qu'une ligne de certificat n'avait pas en 1.4: le
// compte concerné et l'empreinte SHA-256. À retirer après la 1.5.
var ajoutsCert = regexp.MustCompile(`  \[compte [^\]]*\]|  sha256 [0-9a-f]{64}`)

// ancienFormatCert dit si aucune ligne du constat ne porte d'empreinte SHA-256.
func ancienFormatCert(f model.Finding) bool {
	for _, l := range f.Evidence {
		if strings.Contains(l, "  sha256 ") {
			return false
		}
	}
	return len(f.Evidence) > 0
}

// sansAjoutsCert ramène les clés à l'ancien format. Sans cela, le premier
// rapport d'une nouvelle version donnerait toutes les racines pour remplacées.
func sansAjoutsCert(lines map[string]string) map[string]string {
	out := map[string]string{}
	for k, l := range lines {
		out[ajoutsCert.ReplaceAllString(k, "")] = l
	}
	return out
}

// inventoryLines indexe les lignes comparables d'un constat par leur clé.
func inventoryLines(f model.Finding) map[string]string {
	lines := map[string]string{}
	for _, l := range f.Evidence {
		if !noisyEvidence(f.ID, l) {
			lines[EvidenceKey(f.ID, l)] = l
		}
	}
	return lines
}

// compareInventory rend les lignes entrées et sorties, telles que l'analyse les a
// écrites, triées.
func compareInventory(before, after model.Finding) (added, removed []string) {
	old, now := inventoryLines(before), inventoryLines(after)
	if strings.HasPrefix(before.ID, "CERT-") && (ancienFormatCert(before) || ancienFormatCert(after)) {
		old, now = sansAjoutsCert(old), sansAjoutsCert(now)
	}
	for key, l := range now {
		if _, known := old[key]; !known {
			added = append(added, l)
		}
	}
	for key, l := range old {
		if _, still := now[key]; !still {
			removed = append(removed, l)
		}
	}
	sort.Strings(added)
	sort.Strings(removed)
	return added, removed
}

// groupByID réunit les constats qui partagent un identifiant. Le groupe garde
// l'état et la gravité du plus sérieux, et toutes les preuves: n'en garder qu'un
// cachait les autres à la comparaison.
func groupByID(findings []model.Finding) (order []string, byID map[string]model.Finding) {
	byID = map[string]model.Finding{}
	for _, f := range findings {
		g, seen := byID[f.ID]
		if !seen {
			order = append(order, f.ID)
			byID[f.ID] = f
			continue
		}
		evidence := append(append([]string{}, g.Evidence...), f.Evidence...)
		if rank(f) > rank(g) {
			g = f
		}
		g.Evidence = evidence
		byID[f.ID] = g
	}
	return order, byID
}

// rank ordonne deux constats de même identifiant. Un écart ouvert l'emporte sur
// un écart accepté: accepter l'un ne fait pas taire l'autre.
func rank(f model.Finding) int {
	switch f.Status() {
	case model.StateFailed:
		if f.Accepted != "" {
			return 10 + int(f.Severity)
		}
		return 20 + int(f.Severity)
	case model.StateUnevaluated:
		return 5
	}
	return 0
}

// comparisonWarnings dit ce qui rend deux rapports difficilement comparables.
func comparisonWarnings(before, after model.Report) []string {
	var out []string
	differ := func(a, b, message string) {
		if a != "" && b != "" && a != b {
			out = append(out, fmt.Sprintf(message, a, b))
		}
	}
	differ(before.Host.Hostname, after.Host.Hostname,
		"les deux rapports viennent de machines différentes (%s et %s)")
	differ(before.Profile, after.Profile,
		"les deux analyses n'ont pas le même profil (%s et %s), des écarts peuvent venir de là")
	differ(before.Version, after.Version,
		"les deux rapports viennent de versions différentes d'Argus (%s et %s), un contrôle nouveau ou modifié peut passer pour un changement de la machine")
	return out
}
