// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package engine

import "github.com/terrypsv/Argus/internal/model"

// coverage compte, pour un axe, les contrôles menés et ceux menés en entier.
//
// Le compte porte sur les contrôles et non sur les constats: un contrôle qui
// trouve cinq écarts ne doit pas peser cinq fois dans la couverture.
type coverage struct{ controls, evaluated int }

// record ajoute le résultat d'un contrôle à la couverture de chaque axe qu'il
// renseigne. Un seul constat non évalué suffit à rendre le contrôle partiel. La
// catégorie system décrit l'analyse elle-même et n'évalue rien.
func record(cov map[model.Axis]*coverage, res []model.Finding) {
	complete := map[model.Axis]bool{}
	for _, f := range res {
		if f.Category == "system" {
			continue
		}
		axis := model.AxisOf(f)
		if _, seen := complete[axis]; !seen {
			complete[axis] = true
		}
		if f.Status() == model.StateUnevaluated {
			complete[axis] = false
		}
	}
	for axis, ok := range complete {
		if cov[axis] == nil {
			cov[axis] = &coverage{}
		}
		cov[axis].controls++
		if ok {
			cov[axis].evaluated++
		}
	}
}
