// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
)

// Codes de sortie d'Argus. Un script décide sur ces valeurs: chacune a un seul
// sens, et la page de manuel, l'aide et le README les documentent.
const (
	codeOK         = 0
	codeUsage      = 1 // commande, option ou argument refusé, rien n'a été fait
	codeNote       = 2 // --fail-under
	codeIntegrite  = 3 // --fail-under-integrity
	codeChangement = 4 // argus diff --fail-on-change
	codeNonEvalues = 5 // --max-unevaluated
	codeEchec      = 6 // la commande est juste, mais n'a pas pu aboutir
)

// lireOptions analyse les options d'une commande. Quand suite est faux, la
// commande s'arrête avec le code rendu.
//
// flag.ExitOnError sortait en 2 sur une option mal formée, le code d'une note
// sous le seuil: une faute de frappe passait pour une machine mal notée.
func lireOptions(fs *flag.FlagSet, args []string) (code int, suite bool) {
	switch err := fs.Parse(args); {
	case errors.Is(err, flag.ErrHelp):
		return codeOK, false
	case err != nil:
		return codeUsage, false
	}
	return codeOK, true
}

// refuserSurplus signale les arguments qu'une commande n'attend pas.
//
// Go cesse de lire les options au premier mot qui n'en est pas une. Dans
// "scan rapports --fail-under 80", le seuil était ignoré sans un mot, et une
// surveillance qui repose dessus ne se déclenchait jamais.
func refuserSurplus(surplus []string) bool {
	if len(surplus) == 0 {
		return false
	}
	fmt.Fprintf(os.Stderr, "argument inattendu: %s\nLes options qui le suivent ne seraient pas lues, rien n'a été fait.\n", strings.Join(surplus, " "))
	return true
}
