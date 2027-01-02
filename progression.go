// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package main

import (
	"fmt"
	"io"
	"regexp"
)

// formeJeton est celle du jeton que la console passe à --progression. Il nomme
// un canal, jamais un fichier: une analyse élevée qui écrirait là où on le lui
// dit écraserait n'importe quel fichier de la machine.
var formeJeton = regexp.MustCompile(`^[0-9a-f]{32}$`)

// suiviVers rend une fonction qui écrit chaque étape dans le canal, sous la
// forme que la console sait lire. Un canal coupé n'arrête pas l'analyse.
func suiviVers(canal io.Writer) func(string, ...any) {
	return func(format string, args ...any) {
		_, _ = fmt.Fprintf(canal, "\u2026 "+format+"\n", args...)
	}
}
