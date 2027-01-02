// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package checks

import (
	"encoding/json"
	"errors"
	"strings"

	"github.com/terrypsv/Argus/internal/model"
)

// Ce fichier répond à une seule question: une connexion entrante que personne n'a
// prévue est-elle refusée ? La présence du mot drop ne le dit pas. Docker en pose
// dans ses propres chaînes, et un pare-feu peut tout refuser par sa politique
// sans une seule règle. Il n'a pas de contrainte de compilation, pour que ses
// règles soient vérifiées sur les trois systèmes.

type issue int

const (
	suite   issue = iota // la chaîne ne décide pas
	accepte              // tout ce qui arrive ici entre
	refuse               // tout ce qui arrive ici est refusé
)

// regleFiltre est une règle réduite à ce qu'elle fait sans condition. Une règle
// conditionnelle ne décide pas du sort par défaut et n'est pas retenue.
type regleFiltre struct {
	verdict issue
	saut    string // chaîne appelée
	definit bool   // goto ou return: on ne revient pas dans cette chaîne
}

type chaineFiltre struct {
	entree    bool // branchée sur ce qui entre
	politique issue
	regles    []regleFiltre
}

// sortDe suit une chaîne comme le noyau la suit, jusqu'à une décision.
func sortDe(chaines map[string]*chaineFiltre, nom string, profondeur int) issue {
	c := chaines[nom]
	if c == nil || profondeur > 32 {
		return suite
	}
	for _, r := range c.regles {
		v := r.verdict
		if r.saut != "" {
			v = sortDe(chaines, r.saut, profondeur+1)
		}
		if v != suite || r.definit {
			if v == suite && c.entree {
				return c.politique
			}
			return v
		}
	}
	if c.entree {
		return c.politique
	}
	return suite
}

// refusParDefaut dit si l'une des chaînes d'entrée refuse l'imprévu. Une seule
// suffit: un refus est définitif, une acceptation ne vaut que pour sa chaîne.
func refusParDefaut(chaines map[string]*chaineFiltre) bool {
	for nom, c := range chaines {
		if c.entree && sortDe(chaines, nom, 0) == refuse {
			return true
		}
	}
	return false
}

// filtrageIP est le verdict pour chaque version d'IP.
type filtrageIP struct{ v4, v6 bool }

// lireNft lit la sortie de nft -j list ruleset.
func lireNft(sortie string) (filtrageIP, error) {
	var doc struct {
		Nftables []struct {
			Metainfo *struct{} `json:"metainfo"`
			Chain    *struct {
				Family, Table, Name, Hook, Policy string
			} `json:"chain"`
			Rule *struct {
				Family, Table, Chain string
				Expr                 []map[string]json.RawMessage
			} `json:"rule"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal([]byte(sortie), &doc); err != nil {
		return filtrageIP{}, err
	}
	if len(doc.Nftables) == 0 || doc.Nftables[0].Metainfo == nil {
		return filtrageIP{}, errors.New("nft a répondu dans une forme non reconnue")
	}

	// Une chaîne n'appelle que celles de sa table.
	tables := map[string]map[string]*chaineFiltre{}
	chaine := func(famille, table, nom string) *chaineFiltre {
		cle := famille + " " + table
		if tables[cle] == nil {
			tables[cle] = map[string]*chaineFiltre{}
		}
		if tables[cle][nom] == nil {
			tables[cle][nom] = &chaineFiltre{}
		}
		return tables[cle][nom]
	}
	for _, e := range doc.Nftables {
		if c := e.Chain; c != nil {
			ch := chaine(c.Family, c.Table, c.Name)
			ch.entree = c.Hook == "input"
			ch.politique = accepte
			if c.Policy == "drop" {
				ch.politique = refuse
			}
		}
		if r := e.Rule; r != nil {
			if f, ok := regleNft(r.Expr); ok {
				ch := chaine(r.Family, r.Table, r.Chain)
				ch.regles = append(ch.regles, f)
			}
		}
	}

	var res filtrageIP
	for cle, chaines := range tables {
		famille, _, _ := strings.Cut(cle, " ")
		if (famille == "ip" || famille == "inet") && refusParDefaut(chaines) {
			res.v4 = true
		}
		if (famille == "ip6" || famille == "inet") && refusParDefaut(chaines) {
			res.v6 = true
		}
	}
	return res, nil
}

// regleNft réduit une règle. Le booléen est faux quand elle porte une condition.
func regleNft(expr []map[string]json.RawMessage) (regleFiltre, bool) {
	for _, e := range expr {
		for cle, v := range e {
			switch cle {
			case "counter", "log":
			case "drop", "reject":
				return regleFiltre{verdict: refuse}, true
			case "accept":
				return regleFiltre{verdict: accepte}, true
			case "return":
				return regleFiltre{definit: true}, true
			case "jump", "goto":
				var s struct{ Target string }
				if json.Unmarshal(v, &s) != nil || s.Target == "" {
					return regleFiltre{}, false
				}
				return regleFiltre{saut: s.Target, definit: cle == "goto"}, true
			case "xt":
				// Une extension d'iptables que nft ne sait pas traduire.
				var x struct{ Type, Name string }
				if json.Unmarshal(v, &x) != nil {
					return regleFiltre{}, false
				}
				switch {
				case x.Name == "comment", x.Type == "target" && (x.Name == "LOG" || x.Name == "NFLOG"):
				case x.Type == "target" && x.Name == "REJECT":
					return regleFiltre{verdict: refuse}, true
				default:
					return regleFiltre{}, false
				}
			default:
				return regleFiltre{}, false
			}
		}
	}
	return regleFiltre{}, false
}

// lireIptables lit la sortie de iptables -S ou ip6tables -S.
func lireIptables(sortie string) (bool, error) {
	chaines := map[string]*chaineFiltre{}
	chaine := func(nom string) *chaineFiltre {
		if chaines[nom] == nil {
			chaines[nom] = &chaineFiltre{}
		}
		return chaines[nom]
	}
	for _, l := range strings.Split(sortie, "\n") {
		m := motsDe(l)
		if len(m) < 2 {
			continue
		}
		switch m[0] {
		case "-P":
			if len(m) < 3 {
				return false, errors.New("iptables a répondu dans une forme non reconnue")
			}
			c := chaine(m[1])
			c.entree = m[1] == "INPUT"
			c.politique = accepte
			if m[2] == "DROP" {
				c.politique = refuse
			}
		case "-A":
			if r, ok := regleIptables(m[2:]); ok {
				c := chaine(m[1])
				c.regles = append(c.regles, r)
			}
		}
	}
	if c := chaines["INPUT"]; c == nil || !c.entree {
		return false, errors.New("iptables n'a pas donné la politique d'entrée")
	}
	return refusParDefaut(chaines), nil
}

func regleIptables(m []string) (regleFiltre, bool) {
	// Un commentaire n'est pas une condition.
	if len(m) >= 4 && m[0] == "-m" && m[1] == "comment" && m[2] == "--comment" {
		m = m[4:]
	}
	if len(m) < 2 || m[0] != "-j" && m[0] != "-g" {
		return regleFiltre{}, false
	}
	switch m[1] {
	case "DROP", "REJECT":
		return regleFiltre{verdict: refuse}, true
	case "ACCEPT":
		return regleFiltre{verdict: accepte}, true
	case "RETURN":
		return regleFiltre{definit: true}, true
	case "LOG", "NFLOG":
		return regleFiltre{}, false
	}
	return regleFiltre{saut: m[1], definit: m[0] == "-g"}, true
}

// etatParefeu est ce que les outils du système ont répondu.
type etatParefeu struct {
	nft, iptables filtrageIP
	lus           int    // outils qui ont répondu
	refus         string // première raison d'un échec, vide sans échec
	ipv6          bool   // la machine a une adresse IPv6 hors de la boucle locale
	gestionnaire  string // ufw ou firewalld, quand l'un des deux a posé les règles
}

func jugerParefeu(e etatParefeu) []model.Finding {
	v4, v6 := e.nft.v4 || e.iptables.v4, e.nft.v6 || e.iptables.v6
	if v4 && (v6 || !e.ipv6) {
		id, nom := "FW-NFT", "nftables"
		if !e.nft.v4 {
			id, nom = "FW-IPT", "iptables"
		}
		if e.gestionnaire != "" {
			nom = e.gestionnaire
		}
		if e.gestionnaire == "ufw" {
			id = "FW-UFW"
		}
		f := pass(id, "network", "Le pare-feu refuse par défaut ce qui entre ("+nom+")")
		if !e.ipv6 {
			f.Detail = "IPv6 n'est pas utilisé sur cette machine, seul IPv4 a été jugé."
		}
		return []model.Finding{f}
	}
	if e.lus == 0 || e.refus != "" {
		raison := e.refus
		if raison == "" {
			raison = "aucun outil de pare-feu n'a répondu"
		}
		return []model.Finding{nonEvalue("FW-UNKNOWN", "network", "État du pare-feu indéterminable",
			"Relancer en root. "+raison+".")}
	}
	if v4 != v6 {
		ouverte := "IPv6"
		if v6 {
			ouverte = "IPv4"
		}
		return []model.Finding{fail("FW-PARTIEL", "network",
			"Le pare-feu laisse tout entrer en "+ouverte, model.SevMedium,
			"L'autre version d'IP est filtrée, mais un service en écoute reste joignable par "+ouverte+".",
			"Appliquer les mêmes règles aux deux, avec une table inet sous nftables ou ip6tables.")}
	}
	return []model.Finding{fail("FW-NONE", "network",
		"Aucun pare-feu local ne refuse ce qui entre", model.SevMedium,
		"Une connexion que personne n'a prévue est acceptée. Des règles peuvent exister, pour Docker par exemple, sans fermer les ports de la machine.",
		"Activer ufw ou firewalld, ou poser une politique drop sur la chaîne d'entrée de nftables.")}
}
