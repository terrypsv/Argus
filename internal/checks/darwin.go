//go:build darwin

package checks

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/terrypsv/Argus/internal/engine"
	"github.com/terrypsv/Argus/internal/model"
)

func osChecks() []check {
	return []check{
		{Name: "privilege", Category: "system", Fn: macPrivilege},
		{Name: "sip", Category: "hardening", Fn: macSIP},
		{Name: "gatekeeper", Category: "hardening", Fn: macGatekeeper},
		{Name: "filevault", Category: "disk", Fn: macFileVault},
		{Name: "firewall", Category: "network", Fn: macFirewall},
		{Name: "disk-usage", Category: "disk", Fn: diskUsageCheck},
		{Name: "listening-ports", Category: "network", Fn: macPorts},
		{Name: "launch-agents", Category: "persistence", Fn: macLaunchAgents},
		{Name: "kernel-extensions", Category: "kernel", Fn: macKexts},
		{Name: "system-extensions", Category: "kernel", Fn: macSystemExtensions},
		{Name: "accounts", Category: "accounts", Fn: macAccounts},
		{Name: "remote-access", Category: "ssh", Fn: macRemoteAccess},
		{Name: "system-integrity", Category: "hardening", Fn: macSystemIntegrity},
		{Name: "process-anomalies", Category: "process", Fn: macProcesses},
		{Name: "root-certificates", Category: "certificates", Fn: certStoreCheck},
	}
}

// DefaultCriticalPaths are hashed by `argus baseline` on macOS.
func DefaultCriticalPaths() []string {
	return []string{
		"/bin/ls", "/bin/ps", "/bin/bash", "/bin/sh",
		"/usr/bin/sudo", "/usr/bin/su", "/usr/bin/login",
		"/usr/bin/ssh", "/usr/sbin/sshd", "/usr/bin/curl",
		"/etc/sudoers", "/etc/ssh/sshd_config", "/etc/hosts",
	}
}

var macSuspicious = append([]string{"/users/shared/", "/tmp/", "~/library/"}, suspiciousCmdTokens...)

func macPrivilege(ctx *engine.Context) []model.Finding {
	if os.Geteuid() == 0 {
		return []model.Finding{info("PRIV-ROOT", "system", "Exécution en root", "Couverture complète des contrôles.")}
	}
	return []model.Finding{info("PRIV-USER", "system", "Exécution sans les droits root",
		"Certains contrôles seront limités. Relancer avec sudo pour une couverture complète.")}
}

func macSIP(ctx *engine.Context) []model.Finding {
	out, err := runCmd(8*time.Second, "csrutil", "status")
	if err != nil {
		return []model.Finding{errFinding("SIP-UNKNOWN", "hardening", "État de System Integrity Protection illisible", "csrutil a échoué : "+err.Error())}
	}
	if strings.Contains(strings.ToLower(out), "enabled") {
		return []model.Finding{pass("SIP-ON", "hardening", "System Integrity Protection est actif")}
	}
	return []model.Finding{fail("SIP-OFF", "hardening",
		"System Integrity Protection est désactivé", model.SevHigh,
		out, "Le réactiver depuis le mode Recovery avec csrutil enable. Désactivé, il laisse un programme malveillant modifier le système.")}
}

func macGatekeeper(ctx *engine.Context) []model.Finding {
	out, err := runCmd(8*time.Second, "spctl", "--status")
	if err != nil {
		return []model.Finding{errFinding("GK-UNKNOWN", "hardening", "État de Gatekeeper illisible", "spctl a échoué : "+err.Error())}
	}
	if strings.Contains(strings.ToLower(out), "assessments enabled") {
		return []model.Finding{pass("GK-ON", "hardening", "Gatekeeper est actif")}
	}
	return []model.Finding{fail("GK-OFF", "hardening",
		"Gatekeeper est désactivé", model.SevHigh,
		out, "Le réactiver avec sudo spctl --master-enable, pour que les applications non signées soient bloquées.")}
}

func macFileVault(ctx *engine.Context) []model.Finding {
	out, err := runCmd(8*time.Second, "fdesetup", "status")
	if err != nil {
		return []model.Finding{errFinding("FV-UNKNOWN", "disk", "État de FileVault illisible", "fdesetup a échoué : "+err.Error())}
	}
	if strings.Contains(strings.ToLower(out), "filevault is on") {
		return []model.Finding{pass("FV-ON", "disk", "Le chiffrement FileVault est actif")}
	}
	return []model.Finding{fail("FV-OFF", "disk",
		"Le chiffrement FileVault est inactif", model.SevMedium,
		"Les données du disque ne sont pas chiffrées au repos.", "Activer FileVault dans Réglages Système, Confidentialité et sécurité.")}
}

func macFirewall(ctx *engine.Context) []model.Finding {
	const sfw = "/usr/libexec/ApplicationFirewall/socketfilterfw"
	if fileExists(sfw) {
		out, err := runCmd(8*time.Second, sfw, "--getglobalstate")
		if err == nil {
			if strings.Contains(strings.ToLower(out), "enabled") {
				return []model.Finding{pass("FW-ON", "network", "Le pare-feu applicatif est actif")}
			}
			return []model.Finding{fail("FW-OFF", "network",
				"Le pare-feu applicatif est inactif", model.SevMedium,
				"Rien ne filtre les connexions entrantes vers les applications de cette machine.",
				"L'activer dans Réglages Système, Réseau, Pare-feu.",
				strings.TrimSpace(out))}
		}
	}
	// Fallback to the alf preference.
	out, err := runCmd(8*time.Second, "defaults", "read",
		"/Library/Preferences/com.apple.alf", "globalstate")
	if err != nil {
		return []model.Finding{errFinding("FW-UNKNOWN", "network", "État du pare-feu illisible",
			"Ni socketfilterfw ni les préférences du système n'ont répondu. Rien n'est affirmé sur le pare-feu de cette machine.")}
	}
	if strings.TrimSpace(out) == "0" {
		return []model.Finding{fail("FW-OFF", "network",
			"Le pare-feu applicatif est inactif", model.SevMedium,
			"Rien ne filtre les connexions entrantes vers les applications de cette machine.",
			"L'activer dans Réglages Système, Réseau, Pare-feu.",
			"globalstate = 0")}
	}
	return []model.Finding{pass("FW-ON", "network", "Le pare-feu applicatif est actif")}
}

func macPorts(ctx *engine.Context) []model.Finding {
	// lsof exits non-zero both when it finds nothing and when it cannot read a
	// filesystem, so an empty result from it proves nothing on its own. netstat
	// is asked for a second opinion before any claim is made: announcing zero
	// open ports because the enumeration failed is a false all-clear, which is
	// worse than admitting the check did not run.
	var out string
	var ok bool
	if cmdAvailable("lsof") {
		if o, err := runCmd(15*time.Second, "lsof", "-nP", "-iTCP", "-sTCP:LISTEN"); err == nil && o != "" {
			out, ok = o, true
		}
	}
	if !ok && cmdAvailable("netstat") {
		if o, err := runCmd(15*time.Second, "netstat", "-an", "-p", "tcp"); err == nil {
			out, ok = o, true
		}
	}
	if !ok {
		return []model.Finding{errFinding("NET-LISTEN", "network",
			"Sockets en écoute non énumérables",
			"Ni lsof ni netstat n'ont renvoyé de table exploitable. Rien n'est affirmé sur les ports ouverts. Relancer avec des privilèges suffisants.")}
	}

	risky := map[int]struct {
		sev   model.Severity
		label string
	}{
		23:   {model.SevHigh, "telnet"},
		21:   {model.SevMedium, "ftp"},
		5900: {model.SevMedium, "VNC, partage d'écran"},
		445:  {model.SevMedium, "SMB"},
	}

	var inventory []string
	var findings []model.Finding
	seen := map[int]bool{}
	for _, l := range strings.Split(out, "\n") {
		if !strings.Contains(l, "LISTEN") {
			continue
		}
		port, allIf, ok := parseListenAddr(l)
		if !ok {
			continue
		}
		scope := "locale"
		if allIf {
			scope = "toutes interfaces"
		}
		inventory = append(inventory, fmt.Sprintf("tcp/%d (%s)", port, scope))
		if r, ok := risky[port]; ok && allIf && !seen[port] {
			seen[port] = true
			findings = append(findings, fail(fmt.Sprintf("NET-PORT-TCP-%d", port), "network",
				fmt.Sprintf("%s (port %d) exposé sur toutes les interfaces", r.label, port),
				r.sev, "Joignable depuis n'importe quel réseau.", "Restreindre par pare-feu ou désactiver le service."))
		}
	}
	sort.Strings(inventory)
	dedup := uniqueStrings(inventory)
	findings = append(findings, info("NET-LISTEN", "network",
		fmt.Sprintf("%d socket(s) TCP en écoute", len(dedup)),
		"Vérifier que chaque port ouvert est attendu.", capEvidence(dedup)...))
	return findings
}

// parseListenAddr extracts a port and "all interfaces" flag from an lsof/netstat
// line by locating the host:port token.
func parseListenAddr(line string) (int, bool, bool) {
	for _, f := range strings.Fields(line) {
		colon := strings.LastIndex(f, ":")
		if colon < 0 {
			continue
		}
		host, portStr := f[:colon], f[colon+1:]
		portStr = strings.TrimSuffix(portStr, ".") // some netstat formats
		p, err := strconv.Atoi(portStr)
		if err != nil {
			continue
		}
		allIf := host == "*" || host == "0.0.0.0" || host == "[::]" || host == "::"
		return p, allIf, true
	}
	return 0, false, false
}

// readPlist returns a launch item as searchable text.
//
// Many macOS launch items are stored in the binary plist format, where a raw
// string search finds nothing at all. A check that reads those bytes as text
// silently passes on exactly the files an attacker is most likely to have
// written, so binary plists are converted rather than guessed at. plutil ships
// with the system.
func readPlist(path string) (string, bool) {
	raw := readFile(path)
	if !strings.HasPrefix(raw, "bplist") {
		return raw, true
	}
	out, err := runCmd(8*time.Second, "plutil", "-convert", "xml1", "-o", "-", path)
	if err != nil || strings.TrimSpace(out) == "" {
		return "", false
	}
	return out, true
}

// programOf extracts the executable a launch item runs: the Program key, or
// the first element of ProgramArguments. Returned empty when neither is found.
func programOf(plist string) string {
	grab := func(after string) string {
		i := strings.Index(plist, after)
		if i < 0 {
			return ""
		}
		rest := plist[i+len(after):]
		a := strings.Index(rest, "<string>")
		if a < 0 {
			return ""
		}
		rest = rest[a+len("<string>"):]
		b := strings.Index(rest, "</string>")
		if b < 0 {
			return ""
		}
		return strings.TrimSpace(rest[:b])
	}
	if p := grab("<key>Program</key>"); p != "" {
		return p
	}
	return grab("<key>ProgramArguments</key>")
}

// signedBy returns the signing authority of a binary, and whether the signature
// verifies. On macOS every legitimate launch item is signed, so this is the
// same discriminator Authenticode provides on Windows: it separates "matches a
// suspicious pattern" from "is actually untrusted".
func signedBy(program string) (authority string, valid bool) {
	if program == "" || !fileExists(program) {
		return "", false
	}
	if _, err := runCmd(10*time.Second, "codesign", "--verify", "--strict", program); err != nil {
		return "", false
	}
	// Two things matter here. codesign writes its description to stderr, so
	// stdout alone comes back empty; and the certificate chain only appears at
	// verbosity 2, so a single -v reports no publisher at all.
	out, err := runCmdCombined(10*time.Second, "codesign", "-d", "--verbose=2", program)
	if err == nil {
		var teamID, identifier string
		for _, l := range strings.Split(out, "\n") {
			l = strings.TrimSpace(l)
			switch {
			case strings.HasPrefix(l, "Authority="):
				// The first authority is the leaf: the entity that actually
				// signed, rather than the CA that vouched for it.
				return strings.TrimPrefix(l, "Authority="), true
			case strings.HasPrefix(l, "TeamIdentifier=") && teamID == "":
				teamID = strings.TrimPrefix(l, "TeamIdentifier=")
			case strings.HasPrefix(l, "Identifier=") && identifier == "":
				identifier = strings.TrimPrefix(l, "Identifier=")
			}
		}
		if teamID != "" && !strings.EqualFold(teamID, "not set") {
			return "équipe " + teamID, true
		}
		if identifier != "" {
			return "signature ad hoc, identifiant " + identifier, true
		}
	}
	return "signature valide, éditeur non communiqué", true
}

// matchedToken reports which pattern fired, so a false positive is diagnosable
// from the report itself instead of requiring a read of the source.
func matchedToken(content string) string {
	low := strings.ToLower(content)
	for _, t := range macSuspicious {
		if strings.Contains(low, t) {
			return t
		}
	}
	return ""
}

func macLaunchAgents(ctx *engine.Context) []model.Finding {
	dirs := []string{
		filepath.Join(os.Getenv("HOME"), "Library/LaunchAgents"),
		"/Library/LaunchAgents",
		"/Library/LaunchDaemons",
	}
	haveCodesign := cmdAvailable("codesign")

	var suspicious, benign, inventory, unreadable []string
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".plist") {
				continue
			}
			p := filepath.Join(dir, e.Name())
			inventory = append(inventory, p)

			content, ok := readPlist(p)
			if !ok {
				unreadable = append(unreadable, p)
				continue
			}
			token := matchedToken(content)
			if token == "" {
				continue
			}

			// A pattern match alone is not evidence of tampering. Everything
			// shipped by a vendor is signed; accusing a signed daemon of being
			// a persistence trick teaches people to ignore the tool.
			if !haveCodesign {
				suspicious = append(suspicious, fmt.Sprintf("%s  [motif %q, signature non vérifiée]", p, token))
				continue
			}
			authority, valid := signedBy(programOf(content))
			if valid {
				benign = append(benign, fmt.Sprintf("%s  [motif %q, signé par %s]", p, token, trunc(authority, 60)))
				continue
			}
			suspicious = append(suspicious, fmt.Sprintf("%s  [motif %q, aucune signature valide]", p, token))
		}
	}

	var out []model.Finding
	if len(suspicious) > 0 {
		out = append(out, fail("LA-SUSP", "persistence",
			fmt.Sprintf("%d élément(s) de démarrage correspondent à un motif de persistance sans signature valide", len(suspicious)),
			model.SevHigh,
			"Un élément de démarrage qui pointe vers un répertoire temporaire, un dossier partagé ou un outil de téléchargement, et dont le programme n'est pas signé, est un moyen de persistance courant sur macOS.",
			"Inspecter chaque fichier plist, et retirer ce que vous n'avez pas installé.", capEvidence(suspicious)...))
	}
	if len(benign) > 0 {
		out = append(out, info("LA-SIGNED", "persistence",
			fmt.Sprintf("%d élément(s) de démarrage signé(s) correspondent à un motif", len(benign)),
			"Listés pour examen seulement. Le motif s'est déclenché mais le programme porte une signature valide, ce n'est donc pas traité comme une altération.",
			capEvidence(benign)...))
	}
	if len(unreadable) > 0 {
		out = append(out, errFinding("LA-UNREADABLE", "persistence",
			fmt.Sprintf("%d élément(s) de démarrage n'ont pas pu être décodés", len(unreadable)),
			"Des fichiers plist binaires que plutil n'a pas su convertir. Ils n'ont pas été inspectés, il faut donc y voir une zone non vérifiée et non un résultat propre."))
	}
	out = append(out, info("LA-INV", "persistence",
		fmt.Sprintf("%d élément(s) de démarrage", len(inventory)),
		"Passer en revue l'inventaire des éléments lancés automatiquement.", capEvidence(inventory)...))
	return out
}

func macKexts(ctx *engine.Context) []model.Finding {
	var out string
	var err error
	if cmdAvailable("kextstat") {
		out, err = runCmd(10*time.Second, "kextstat", "-l")
	} else {
		out, err = runCmd(10*time.Second, "kmutil", "showloaded")
	}
	if err != nil && out == "" {
		return []model.Finding{errFinding("KEXT-UNKNOWN", "kernel", "Extensions noyau non énumérables", err.Error())}
	}
	var thirdParty []string
	for _, l := range strings.Split(out, "\n") {
		low := strings.ToLower(l)
		if low == "" || strings.Contains(low, "com.apple") {
			continue
		}
		// Heuristic: lines that look like a loaded kext but are not Apple-signed.
		if strings.Contains(low, "com.") || strings.Contains(low, "org.") {
			thirdParty = append(thirdParty, trunc(strings.TrimSpace(l), 120))
		}
	}
	if len(thirdParty) > 0 {
		return []model.Finding{info("KEXT-3RD", "kernel",
			fmt.Sprintf("%d extension(s) noyau tierce(s) chargée(s)", len(thirdParty)),
			"Une extension tierce s'exécute dans le noyau. Vérifier que chaque éditeur est digne de confiance.", capEvidence(thirdParty)...)}
	}
	return []model.Finding{pass("KEXT-OK", "kernel", "Seules des extensions noyau Apple sont chargées")}
}
