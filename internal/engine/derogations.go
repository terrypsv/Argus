// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package engine

import (
	"fmt"
	"strings"
	"time"

	"github.com/terrypsv/Argus/internal/model"
	"github.com/terrypsv/Argus/internal/report"
)

// VersionExceptions est le format écrit par cette version. Un fichier sans
// version vient d'avant les preuves et reste lu.
const VersionExceptions = 2

// JoursMaxIntegrite borne une dérogation sur l'axe intégrité. Un indice
// d'intrusion qu'on porte sans date de revue est un indice qu'on a oublié.
const JoursMaxIntegrite = 90

// Ancienne dit si l'exception date d'avant les preuves. Elle couvre alors tout
// ce que son identifiant pourra un jour signaler.
func (e Exception) Ancienne() bool { return e.Evidence == nil && !e.WholeID }

// Echeance rend la date de fin, ou une erreur si elle ne se lit pas. Une date
// nulle veut dire sans échéance.
func (e Exception) Echeance() (time.Time, error) {
	if e.Expires == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse(DateLayout, e.Expires)
	if err != nil {
		return t, fmt.Errorf("échéance illisible %q, attendu AAAA-MM-JJ", e.Expires)
	}
	return t, nil
}

// SurIntegrite dit si un identifiant relève de l'axe intégrité.
func SurIntegrite(id string) bool {
	return model.AxisOf(model.Finding{ID: strings.ToUpper(id)}) == model.AxisIntegrity
}

// clePreuve rend ce qui identifie une ligne d'une analyse à l'autre, sous la
// forme qu'elle a dans un rapport, seule forme que l'acceptation ait pu lire.
func clePreuve(id, ligne string) string {
	return report.EvidenceKey(id, model.Visible(ligne))
}

// PreuvesDe réunit les preuves des écarts qui portent cet identifiant, et dit si
// au moins un écart le porte. La liste n'est jamais nulle: un constat sans
// preuve est désigné par son seul identifiant, et s'il en montre un jour, elles
// seront nouvelles.
func PreuvesDe(constats []model.Finding, id string) (preuves []string, trouve bool) {
	preuves = []string{}
	for _, f := range constats {
		if f.Status() != model.StateFailed || !strings.EqualFold(f.ID, id) {
			continue
		}
		trouve = true
		for _, l := range f.Evidence {
			preuves = append(preuves, clePreuve(f.ID, l))
		}
	}
	return preuves, trouve
}

// nouvelles rend les preuves que l'exception ne couvre pas.
//
// Deux lignes identiques comptent pour deux, sans quoi une entrée de démarrage
// au nom assez long pour être coupée se cacherait derrière celle qu'on a
// acceptée. Les processus font exception: le même programme tourne en autant
// d'exemplaires qu'il veut. La ligne qui annonce une liste tronquée compte comme
// une preuve, parce que son nombre change quand une entrée s'ajoute.
func (e Exception) nouvelles(f model.Finding, reste map[string]int) []string {
	var out []string
	for _, l := range f.Evidence {
		cle := clePreuve(f.ID, l)
		if reste[cle] == 0 {
			out = append(out, l)
			continue
		}
		if !strings.HasPrefix(f.ID, "PROC-") {
			reste[cle]--
		}
	}
	return out
}

// applyExceptions tags accepted findings in place. Severity and Passed are
// deliberately left untouched: the finding keeps its real weight so the report
// can still show what it costs, and scoring simply skips anything carrying an
// Accepted reason. Nothing is hidden - only acknowledged.
//
// Un constat qui porte une preuve que personne n'a examinée reste ouvert en
// entier. Les avertissements disent ce qui, dans le fichier, n'a pas été
// appliqué ou couvre trop.
func applyExceptions(findings []model.Finding, ef ExceptionFile, now time.Time) (suppressed int, warnings []string) {
	type active struct {
		Exception
		reste map[string]int
	}
	actives := map[string]active{}
	for _, e := range ef.Exceptions {
		id := strings.ToUpper(strings.TrimSpace(e.ID))
		if id == "" {
			continue
		}
		fin, err := e.Echeance()
		switch {
		case err != nil:
			warnings = append(warnings, fmt.Sprintf("l'exception pour %s n'est pas appliquée, %v", id, err))
			continue
		case e.Expired(now):
			warnings = append(warnings, fmt.Sprintf("l'exception pour %s a expiré et ne s'applique plus", id))
			continue
		case SurIntegrite(id) && !e.Ancienne() && (fin.IsZero() || e.WholeID):
			warnings = append(warnings, fmt.Sprintf(
				"l'exception pour %s n'est pas appliquée, un indice d'altération ne s'assume qu'avec ses preuves et une échéance", id))
			continue
		case e.Ancienne():
			warnings = append(warnings, fmt.Sprintf(
				"l'exception pour %s date d'un ancien format et couvre aussi ce qui s'ajoutera, la reprendre avec argus accept", id))
		}
		reste := map[string]int{}
		for _, p := range e.Evidence {
			reste[p]++
		}
		actives[id] = active{e, reste}
	}
	for i := range findings {
		f := &findings[i]
		if f.Passed || f.Severity == model.SevInfo {
			continue
		}
		e, ok := actives[strings.ToUpper(f.ID)]
		if !ok {
			continue
		}
		if !e.Ancienne() && !e.WholeID {
			if neuves := e.nouvelles(*f, e.reste); len(neuves) > 0 {
				f.Uncovered = neuves
				f.Detail = strings.TrimSpace(f.Detail + " " + resumeNouvelles(neuves, e.AcceptedAt))
				continue
			}
		}
		f.Accepted = e.Reason
		suppressed++
	}
	return suppressed, warnings
}

// resumeNouvelles nomme ce qui a rouvert le constat.
func resumeNouvelles(neuves []string, le string) string {
	const montrees = 3
	s := fmt.Sprintf("Une dérogation du %s existe, mais elle ne couvre pas %d élément(s) : %s",
		le, len(neuves), strings.Join(neuves[:min(montrees, len(neuves))], " ; "))
	if n := len(neuves) - montrees; n > 0 {
		s += fmt.Sprintf(" et %d de plus", n)
	}
	return s + "."
}
