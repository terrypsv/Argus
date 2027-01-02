// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package checks

import (
	"errors"
	"path"
	"strings"
	"testing"

	"github.com/terrypsv/Argus/internal/model"
)

func sshEssai(fichiers map[string]string) fichiersSSH {
	return fichiersSSH{
		lire: func(p string) (string, error) {
			if t, ok := fichiers[p]; ok && t != "REFUS" {
				return t, nil
			}
			return "", errors.New("accès refusé")
		},
		chercher: func(motif string) []string {
			var out []string
			for p := range fichiers {
				if ok, _ := path.Match(motif, p); ok {
					out = append(out, p)
				}
			}
			return out
		},
	}
}

func TestAnalyserSSHD(t *testing.T) {
	const cfg = "/etc/ssh/sshd_config"
	const sain = "PasswordAuthentication no\nKbdInteractiveAuthentication no\n"
	cas := map[string]struct {
		fichiers map[string]string
		attendu  string
	}{
		"valeurs par défaut":          {map[string]string{cfg: "# rien\n"}, "SSH-PWAUTH"},
		"durci":                       {map[string]string{cfg: sain}, "SSH-OK"},
		"première valeur retenue":     {map[string]string{cfg: sain + "PasswordAuthentication yes\nPermitRootLogin no\nPermitRootLogin yes"}, "SSH-OK"},
		"première valeur faible":      {map[string]string{cfg: "PermitRootLogin yes\nPermitRootLogin no\n"}, "SSH-ROOT SSH-PWAUTH"},
		"root par clé seulement":      {map[string]string{cfg: sain + "PermitRootLogin yes"}, "SSH-ROOT"},
		"écrit avec un égal":          {map[string]string{cfg: "PasswordAuthentication=no\nKbdInteractiveAuthentication = no"}, "SSH-OK"},
		"écrit entre guillemets":      {map[string]string{cfg: sain + `PermitRootLogin "yes"`}, "SSH-ROOT"},
		"PAM demande un mot de passe": {map[string]string{cfg: "PasswordAuthentication no\nUsePAM yes"}, "SSH-PWAUTH"},
		"ancien nom du réglage":       {map[string]string{cfg: "PasswordAuthentication no\nChallengeResponseAuthentication no\nUsePAM yes"}, "SSH-OK"},
		"clé exigée en plus":          {map[string]string{cfg: "AuthenticationMethods publickey,password"}, "SSH-OK"},
		"clé ou mot de passe":         {map[string]string{cfg: "AuthenticationMethods publickey password"}, "SSH-PWAUTH"},
		"mots de passe vides":         {map[string]string{cfg: "PermitEmptyPasswords yes"}, "SSH-PWAUTH SSH-EMPTYPW"},
		"Include placé avant": {map[string]string{
			cfg: "Include /etc/ssh/sshd_config.d/*.conf\n" + sain, "/etc/ssh/sshd_config.d/50-nuage.conf": "PasswordAuthentication yes",
		}, "SSH-PWAUTH"},
		"Include dans l'ordre des noms": {map[string]string{
			cfg: "Include sshd_config.d/*.conf", "/etc/ssh/sshd_config.d/10-a.conf": sain, "/etc/ssh/sshd_config.d/20-b.conf": "PasswordAuthentication yes",
		}, "SSH-OK"},
		"Include illisible": {map[string]string{
			cfg: "Include sshd_config.d/*.conf\n" + sain, "/etc/ssh/sshd_config.d/10-a.conf": "REFUS",
		}, "SSH-PARTIEL?"},
		"Include en boucle":       {map[string]string{cfg: sain + "Include /etc/ssh/sshd_config"}, "SSH-PARTIEL?"},
		"Match n'est pas général": {map[string]string{cfg: sain + "Match User sauvegarde\nPermitRootLogin no"}, "SSH-OK"},
		"Match affaiblit":         {map[string]string{cfg: sain + "Match Address 192.0.2.0/24\n  PasswordAuthentication yes"}, "SSH-PWAUTH"},
		"Match all s'applique":    {map[string]string{cfg: sain + "Match all\nPermitRootLogin yes"}, "SSH-ROOT"},
		"Match finit avec le fichier inclus": {map[string]string{
			cfg: "Include /etc/ssh/a.conf\n" + sain, "/etc/ssh/a.conf": "Match User x\nX11Forwarding no",
		}, "SSH-OK"},
	}
	for nom, c := range cas {
		r, err := analyserSSHD(cfg, sshEssai(c.fichiers))
		if err != nil {
			t.Fatal(err)
		}
		if got := idsEtat(jugerSSH(r, true)); got != c.attendu {
			t.Errorf("%s : %s, attendu %s", nom, got, c.attendu)
		}
	}
	if _, err := analyserSSHD(cfg, sshEssai(nil)); err == nil {
		t.Error("une configuration illisible doit être une erreur")
	}

	r, _ := analyserSSHD(cfg, sshEssai(map[string]string{cfg: sain + "Match User x\nPasswordAuthentication yes"}))
	if f := jugerSSH(r, true)[0]; !strings.Contains(f.Detail, "Match User x") {
		t.Errorf("la condition doit être nommée : %s", f.Detail)
	}
	r, _ = analyserSSHD(cfg, sshEssai(map[string]string{cfg: ""}))
	if f := jugerSSH(r, false)[0]; f.Status() != model.StateInfo {
		t.Errorf("un service injoignable n'est pas une exposition : %v", f.Status())
	}
}

// idsEtat liste les identifiants, avec un point d'interrogation pour les
// contrôles non évalués.
func idsEtat(fs []model.Finding) string {
	var out []string
	for _, f := range fs {
		id := f.ID
		if f.Status() == model.StateUnevaluated {
			id += "?"
		}
		out = append(out, id)
	}
	return strings.Join(out, " ")
}

func TestLireSSHDT(t *testing.T) {
	r, ok := lireSSHDT("port 2222\nport 22\npermitrootlogin without-password\npasswordauthentication yes\nsubsystem sftp /x\n")
	if !ok || len(r.ports) != 2 || r.valeur("passwordauthentication") != "yes" || r.valeur("subsystem") != "sftp /x" {
		t.Errorf("lecture = %+v, %v", r, ok)
	}
	for _, s := range []string{"", "sshd: no hostkeys available -- exiting.", "permitrootlogin no"} {
		if _, ok := lireSSHDT(s); ok {
			t.Errorf("%q devrait être refusé", s)
		}
	}
}

func nftEssai(elements ...string) string {
	return `{"nftables": [{"metainfo": {"version": "1.1.3", "json_schema_version": 1}}` + strings.Join(append([]string{""}, elements...), ",") + `]}`
}

func TestLireNft(t *testing.T) {
	base := func(famille, politique string) string {
		return `{"chain": {"family": "` + famille + `", "table": "filter", "name": "INPUT", "handle": 1, "type": "filter", "hook": "input", "prio": 0, "policy": "` + politique + `"}}`
	}
	regle := func(chaine, expr string) string {
		return `{"rule": {"family": "inet", "table": "filter", "chain": "` + chaine + `", "handle": 4, "expr": [` + expr + `]}}`
	}
	const condition = `{"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 22}}`
	cas := map[string]struct {
		sortie string
		v4, v6 bool
	}{
		"vide":                     {nftEssai(), false, false},
		"politique drop":           {nftEssai(base("inet", "drop")), true, true},
		"IPv4 seul":                {nftEssai(base("ip", "drop"), base("ip6", "accept")), true, false},
		"rejet final":              {nftEssai(base("inet", "accept"), regle("INPUT", condition+`, {"accept": null}`), regle("INPUT", `{"counter": {"packets": 0, "bytes": 0}}, {"reject": {"type": "icmpx", "expr": "admin-prohibited"}}`)), true, true},
		"rejet conditionnel":       {nftEssai(base("inet", "accept"), regle("INPUT", condition+`, {"drop": null}`)), false, false},
		"limite de débit":          {nftEssai(base("inet", "accept"), regle("INPUT", `{"limit": {"rate": 5}}, {"drop": null}`)), false, false},
		"tout accepté d'abord":     {nftEssai(base("inet", "drop"), regle("INPUT", `{"accept": null}`)), false, false},
		"rejet dans une autre":     {nftEssai(base("inet", "accept"), regle("INPUT", `{"jump": {"target": "fin"}}`), regle("fin", `{"drop": null}`)), true, true},
		"retour avant le rejet":    {nftEssai(base("inet", "accept"), regle("INPUT", `{"goto": {"target": "fin"}}`), regle("INPUT", `{"drop": null}`), regle("fin", `{"return": null}`)), false, false},
		"chaînes en boucle":        {nftEssai(base("inet", "accept"), regle("INPUT", `{"jump": {"target": "a"}}`), regle("a", `{"jump": {"target": "a"}}`)), false, false},
		"Docker, hors de l'entrée": {nftEssai(`{"chain": {"family": "ip", "table": "filter", "name": "FORWARD", "hook": "forward", "policy": "drop"}}`, regle("DOCKER", `{"drop": null}`)), false, false},
	}
	for nom, c := range cas {
		got, err := lireNft(c.sortie)
		if err != nil || got != (filtrageIP{c.v4, c.v6}) {
			t.Errorf("%s : %+v, %v", nom, got, err)
		}
	}
	for _, s := range []string{"", "table inet filter { drop }", `{}`, `{"nftables": []}`} {
		if _, err := lireNft(s); err == nil {
			t.Errorf("%q devrait être refusé", s)
		}
	}
}

func TestLireIptables(t *testing.T) {
	const ouvert = "-P INPUT ACCEPT\n-P FORWARD DROP\n-P OUTPUT ACCEPT\n"
	cas := map[string]struct {
		sortie string
		refuse bool
	}{
		"politique drop sans règle": {"-P INPUT DROP\n-P FORWARD ACCEPT", true},
		"politiques ouvertes":       {ouvert, false},
		"règle posée par Docker":    {ouvert + "-N DOCKER\n-A DOCKER ! -i docker0 -o docker0 -j DROP\n-A DOCKER -j DROP", false},
		"rejet final":               {ouvert + "-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT\n-A INPUT -j REJECT --reject-with icmp-port-unreachable", true},
		"rejet d'un seul port":      {ouvert + "-A INPUT -p tcp -m tcp --dport 23 -j DROP", false},
		"rejet commenté":            {ouvert + `-A INPUT -m comment --comment "tout le reste" -j DROP`, true},
		"journal puis rejet":        {ouvert + "-N FIN\n-A INPUT -j FIN\n-A FIN -j LOG\n-A FIN -j DROP", true},
	}
	for nom, c := range cas {
		if got, err := lireIptables(c.sortie); err != nil || got != c.refuse {
			t.Errorf("%s : %v, %v", nom, got, err)
		}
	}
	for _, s := range []string{"", "-P INPUT", "Chain INPUT (policy DROP)"} {
		if _, err := lireIptables(s); err == nil {
			t.Errorf("%q devrait être refusé", s)
		}
	}
}

func TestJugerParefeu(t *testing.T) {
	tout, rien, quatre := filtrageIP{true, true}, filtrageIP{}, filtrageIP{v4: true}
	cas := map[string]struct {
		e       etatParefeu
		attendu string
	}{
		"nftables complet":         {etatParefeu{nft: tout, lus: 1, ipv6: true}, "FW-NFT"},
		"iptables des deux côtés":  {etatParefeu{iptables: tout, lus: 2, ipv6: true}, "FW-IPT"},
		"ufw":                      {etatParefeu{iptables: tout, lus: 2, ipv6: true, gestionnaire: "ufw"}, "FW-UFW"},
		"un outil refuse, sûr":     {etatParefeu{nft: tout, lus: 1, ipv6: true, refus: "x"}, "FW-NFT"},
		"IPv6 ouvert":              {etatParefeu{nft: quatre, lus: 1, ipv6: true}, "FW-PARTIEL"},
		"IPv6 inutilisé":           {etatParefeu{nft: quatre, lus: 1}, "FW-NFT"},
		"rien":                     {etatParefeu{nft: rien, lus: 3, ipv6: true}, "FW-NONE"},
		"rien, mais lecture ratée": {etatParefeu{nft: rien, lus: 1, refus: "x"}, "FW-UNKNOWN?"},
		"aucun outil":              {etatParefeu{}, "FW-UNKNOWN?"},
	}
	for nom, c := range cas {
		if got := idsEtat(jugerParefeu(c.e)); got != c.attendu {
			t.Errorf("%s : %s, attendu %s", nom, got, c.attendu)
		}
	}
}

func TestEtatsMac(t *testing.T) {
	const perso = "System Integrity Protection status: unknown (Custom Configuration).\n\nConfiguration:\n\tApple Internal: disabled\n\tKext Signing: enabled\n\tFilesystem Protections: %s\n\tDebugging Restrictions: enabled\n\nThis is an unsupported configuration."
	cas := []struct {
		juger           func(string) []model.Finding
		sortie, attendu string
	}{
		{jugerSIP, "System Integrity Protection status: enabled.", "SIP-ON"},
		{jugerSIP, "System Integrity Protection status: disabled.", "SIP-OFF"},
		{jugerSIP, strings.Replace(perso, "%s", "disabled", 1), "SIP-CUSTOM"},
		{jugerSIP, strings.Replace(perso, "%s", "enabled", 1), "SIP-ON"},
		{jugerSIP, "System Integrity Protection status: unknown (Custom Configuration).", "SIP-UNKNOWN?"},
		{jugerSIP, "csrutil: not enabled here", "SIP-UNKNOWN?"},
		{jugerSIP, "", "SIP-UNKNOWN?"},
		{jugerGatekeeper, "assessments enabled", "GK-ON"},
		{jugerGatekeeper, "assessments disabled", "GK-OFF"},
		{jugerGatekeeper, "autre chose", "GK-UNKNOWN?"},
		{jugerFileVault, "FileVault is On.", "FV-ON"},
		{jugerFileVault, "FileVault is Off.", "FV-OFF"},
		{jugerFileVault, "", "FV-UNKNOWN?"},
		{jugerParefeuMac, "Firewall is enabled. (State = 1)", "FW-ON"},
		{jugerParefeuMac, "Firewall is blocking all non-essential incoming connections. (State = 2)", "FW-ON"},
		{jugerParefeuMac, "Firewall is disabled. (State = 0)", "FW-OFF"},
		{jugerParefeuMac, "0\n", "FW-OFF"},
		{jugerParefeuMac, "1", "FW-ON"},
		{jugerParefeuMac, "Le pare-feu est activé", "FW-UNKNOWN?"},
	}
	for _, c := range cas {
		if got := idsEtat(c.juger(c.sortie)); got != c.attendu {
			t.Errorf("%q : %s, attendu %s", c.sortie, got, c.attendu)
		}
	}
	if f := jugerSIP(strings.Replace(perso, "%s", "disabled", 1))[0]; !strings.Contains(f.Detail, "filesystem protections") || strings.Contains(f.Detail, "apple internal") {
		t.Errorf("protections coupées : %s", f.Detail)
	}
}
