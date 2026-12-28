// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package checks

import (
	"encoding/hex"
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/terrypsv/Argus/internal/model"
)

// Règles communes aux trois systèmes pour les ports en écoute. Chaque système
// lit ses sockets à sa façon, le jugement est le même partout: un service exposé
// ne doit pas être grave sous Linux et invisible sous Windows.

// Portées d'un socket. Les rapports reconnaissent ces libellés pour séparer ce
// que le réseau peut joindre du reste.
const (
	porteeToutes = "toutes interfaces"
	porteeUne    = "une interface"
	porteeLocale = "locale"
)

// socketEcoute est un socket en écoute. proto vaut tcp, tcp6, udp ou udp6.
type socketEcoute struct {
	proto  string
	port   int
	portee string
}

func porteeDe(ip netip.Addr) string {
	switch ip = ip.Unmap(); {
	case ip.IsUnspecified():
		return porteeToutes
	case ip.IsLoopback():
		return porteeLocale
	}
	return porteeUne
}

// porteeHexa lit une adresse de /proc/net, écrite par mots de quatre octets dans
// l'ordre du processeur, petit-boutiste sur toutes les cibles publiées.
func porteeHexa(adresse string) string {
	octets, err := hex.DecodeString(adresse)
	if err != nil || (len(octets) != 4 && len(octets) != 16) {
		// Une adresse illisible est supposée joignable: se tromper dans l'autre
		// sens cacherait un port ouvert.
		return porteeUne
	}
	for i := 0; i < len(octets); i += 4 {
		octets[i], octets[i+1], octets[i+2], octets[i+3] = octets[i+3], octets[i+2], octets[i+1], octets[i]
	}
	ip, _ := netip.AddrFromSlice(octets)
	return porteeDe(ip)
}

// servicesARisque associe un port à la gravité de son exposition au réseau.
var servicesARisque = map[string]struct {
	gravite model.Severity
	nom     string
}{
	"tcp/21":    {model.SevMedium, "FTP, en clair"},
	"tcp/23":    {model.SevHigh, "telnet, en clair"},
	"tcp/445":   {model.SevMedium, "SMB"},
	"tcp/513":   {model.SevMedium, "rlogin"},
	"tcp/514":   {model.SevMedium, "rsh"},
	"tcp/1433":  {model.SevMedium, "SQL Server"},
	"tcp/2375":  {model.SevHigh, "Docker, sans authentification"},
	"tcp/3306":  {model.SevMedium, "MySQL"},
	"tcp/3389":  {model.SevMedium, "RDP"},
	"tcp/5432":  {model.SevMedium, "PostgreSQL"},
	"tcp/5900":  {model.SevMedium, "VNC, partage d'écran"},
	"tcp/5985":  {model.SevMedium, "WinRM (HTTP)"},
	"tcp/6379":  {model.SevHigh, "Redis, souvent sans authentification"},
	"tcp/9200":  {model.SevMedium, "Elasticsearch"},
	"tcp/11211": {model.SevHigh, "Memcached, sans authentification"},
	"tcp/27017": {model.SevHigh, "MongoDB"},
	"udp/69":    {model.SevHigh, "TFTP, sans authentification"},
	"udp/111":   {model.SevMedium, "rpcbind"},
	"udp/137":   {model.SevMedium, "noms NetBIOS"},
	"udp/138":   {model.SevMedium, "datagrammes NetBIOS"},
	"udp/161":   {model.SevMedium, "SNMP, souvent avec les communautés par défaut"},
	"udp/623":   {model.SevHigh, "IPMI, rarement mis à jour"},
}

// jugerSockets rend un constat par service à risque joignable du réseau, dans
// l'ordre des sockets, et l'inventaire trié. Un service lié à une seule adresse
// du réseau est aussi joignable qu'un service ouvert partout.
func jugerSockets(sockets []socketEcoute) (constats []model.Finding, inventaire []string) {
	portees := map[string]string{}
	var ordre []string
	for _, s := range sockets {
		inventaire = append(inventaire, fmt.Sprintf("%s/%d (%s)", s.proto, s.port, s.portee))
		cle := fmt.Sprintf("%s/%d", strings.TrimSuffix(s.proto, "6"), s.port)
		if _, risque := servicesARisque[cle]; !risque || s.portee == porteeLocale {
			continue
		}
		if _, vu := portees[cle]; !vu {
			ordre = append(ordre, cle)
			portees[cle] = s.portee
		}
		if s.portee == porteeToutes {
			portees[cle] = porteeToutes
		}
	}

	for _, cle := range ordre {
		service := servicesARisque[cle]
		proto, port, _ := strings.Cut(cle, "/")
		exposition := "exposé sur toutes les interfaces"
		if portees[cle] == porteeUne {
			exposition = "exposé sur une adresse du réseau"
		}
		constats = append(constats, fail(
			"NET-PORT-"+strings.ToUpper(proto)+"-"+port, "network",
			fmt.Sprintf("%s (port %s %s) %s", service.nom, proto, port, exposition),
			service.gravite,
			"Joignable depuis le réseau, sauf si un pare-feu le filtre.",
			"Restreindre l'écoute à la boucle locale, exiger une authentification, ou filtrer le port."))
	}
	sort.Strings(inventaire)
	return constats, uniqueStrings(inventaire)
}
