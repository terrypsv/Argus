// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package model

import "strings"

// State dit ce qu'un contrôle a établi.
//
// Passed ne suffisait pas: un contrôle qui n'avait rien pu lire se rangeait
// parmi les réussites, et une analyse sans droits paraissait meilleure qu'une
// analyse complète. Passed reste publié pour les programmes qui le lisent.
type State string

const (
	StatePassed State = "passed"
	StateFailed State = "failed"
	// StateInfo décrit la machine sans la juger, un inventaire par exemple.
	StateInfo State = "info"
	// StateUnevaluated dit que rien n'est établi: ni réussite, ni échec.
	StateUnevaluated State = "unevaluated"
)

// Status rend l'état du constat. Un rapport écrit avant l'existence du champ
// n'en porte pas: l'état est alors déduit, pour qu'argus diff reste capable de
// comparer les deux.
func (f Finding) Status() State {
	switch f.State {
	case StatePassed, StateFailed, StateInfo, StateUnevaluated:
		return f.State
	}
	switch {
	case f.Err != "" || (f.Passed && formerlyMistaken(f.ID)):
		return StateUnevaluated
	case f.Passed:
		return StatePassed
	case f.Severity == SevInfo:
		return StateInfo
	default:
		return StateFailed
	}
}

// formerlyMistaken reconnaît les constats que les versions 1.3.0 et antérieures
// publiaient comme réussis alors que le contrôle n'avait pas eu lieu.
func formerlyMistaken(id string) bool {
	if strings.HasSuffix(id, "-UNKNOWN") || strings.HasSuffix(id, "-SKIP") {
		return true
	}
	switch id {
	case "ACC-SHADOW", "DISK-NONE", "INTEG-NOBASE", "PKG-NONE", "PKG-SKIPPED", "PKG-WARN":
		return true
	}
	return false
}
