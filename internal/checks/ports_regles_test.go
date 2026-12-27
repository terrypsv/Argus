// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package checks

import (
	"strings"
	"testing"

	"github.com/terrypsv/Argus/internal/model"
)

func TestPorteeHexa(t *testing.T) {
	cas := map[string]string{
		"00000000":                         porteeToutes,
		"0100007F":                         porteeLocale, // 127.0.0.1
		"3500007F":                         porteeLocale, // 127.0.0.53, le résolveur de systemd
		"070200C0":                         porteeUne,    // 192.0.2.7
		"00000000000000000000000000000000": porteeToutes,
		"00000000000000000000000001000000": porteeLocale, // ::1
		"0000000000000000FFFF00000100007F": porteeLocale, // ::ffff:127.0.0.1
		"0000000000000000FFFF000000000000": porteeToutes, // ::ffff:0.0.0.0
		"B80D0120000000000000000001000000": porteeUne,    // 2001:db8::1
		"illisible":                        porteeUne,
	}
	for adresse, attendu := range cas {
		if got := porteeHexa(adresse); got != attendu {
			t.Errorf("%s : %s, attendu %s", adresse, got, attendu)
		}
	}
}

func TestJugerSockets(t *testing.T) {
	constats, inventaire := jugerSockets([]socketEcoute{
		{"tcp", 5432, porteeLocale},
		{"tcp", 23, porteeUne},
		{"tcp", 445, porteeUne},
		{"tcp6", 445, porteeToutes},
		{"udp6", 161, porteeToutes},
		{"tcp", 8443, porteeToutes},
		{"tcp", 6379, porteeLocale},
		{"udp", 5432, porteeToutes}, // PostgreSQL écoute en TCP
	})
	attendus := []struct {
		id, exposition string
		gravite        model.Severity
	}{
		{"NET-PORT-TCP-23", "une adresse du réseau", model.SevHigh},
		{"NET-PORT-TCP-445", "toutes les interfaces", model.SevMedium},
		{"NET-PORT-UDP-161", "toutes les interfaces", model.SevMedium},
	}
	if len(constats) != len(attendus) {
		t.Fatalf("%d constats, attendu %d : %s", len(constats), len(attendus), ids(constats))
	}
	for i, a := range attendus {
		c := constats[i]
		if c.ID != a.id || c.Severity != a.gravite || !strings.Contains(c.Title, a.exposition) {
			t.Errorf("constat %d : %s %s %q", i, c.ID, c.Severity, c.Title)
		}
	}
	if len(inventaire) != 8 || inventaire[0] != "tcp/23 (une interface)" {
		t.Errorf("inventaire = %q", inventaire)
	}
}
