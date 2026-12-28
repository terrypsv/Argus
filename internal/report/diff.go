package report

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/terrypsv/Argus/internal/model"
)

// Kinds of difference between two scans.
const (
	KindNew         = "new"
	KindResolved    = "resolved"
	KindWorse       = "worse"
	KindBetter      = "better"
	KindAppeared    = "appeared"
	KindDisappeared = "disappeared"
	// KindBlind marks a control that answered in the old report and no longer
	// does. Reading it as a resolution would turn a lost sensor into good news.
	KindBlind = "unevaluated"
)

// Change is one difference between two scans.
type Change struct {
	Kind     string         `json:"kind"`
	ID       string         `json:"id"`
	Category string         `json:"category"`
	Title    string         `json:"title"`
	Severity model.Severity `json:"-"`
	Line     string         `json:"line,omitempty"` // evidence line, for appeared/disappeared
	Alarming bool           `json:"alarming"`
}

// Diff is the full comparison of two reports.
type Diff struct {
	Old      model.Report
	New      model.Report
	Changes  []Change
	Alarming int
	// Warnings say why the two reports may not be comparable as they stand.
	Warnings []string
}

// LoadReport reads a JSON report produced by a previous scan.
func LoadReport(path string) (model.Report, error) {
	var rep model.Report
	raw, err := os.ReadFile(path)
	if err != nil {
		return rep, err
	}
	if err := json.Unmarshal(raw, &rep); err != nil {
		return rep, fmt.Errorf("%s: %w", path, err)
	}
	rep.Neutraliser()
	// Severity is serialised as a label; restore the numeric value.
	for i := range rep.Findings {
		rep.Findings[i].Severity = model.SeverityFromString(rep.Findings[i].SeverityStr)
		// A report older than the state field gets the one it should have had.
		rep.Findings[i].State = rep.Findings[i].Status()
		if rep.Findings[i].State == model.StateUnevaluated {
			rep.Findings[i].Passed = false
		}
	}
	return rep, nil
}

// noisyEvidence reports whether an evidence line changes so often that diffing
// it yields noise rather than signal. Windows RPC and Linux ephemeral sockets
// bind a fresh port from the dynamic range on every boot, so those additions
// mean nothing.
func noisyEvidence(id, line string) bool {
	// "... (+N more)" stands in for truncated entries. Its counter moves with
	// the inventory size, so comparing it would report a change on every scan
	// where anything at all moved, and drown the entry that actually appeared.
	if strings.HasPrefix(strings.TrimSpace(line), "... (+") {
		return true
	}
	if id != "NET-LISTEN" {
		return false
	}
	proto, rest, ok := strings.Cut(line, "/")
	if !ok || strings.Trim(proto, "6") != "tcp" && strings.Trim(proto, "6") != "udp" {
		return false
	}
	if end := strings.IndexAny(rest, " ("); end > 0 {
		rest = rest[:end]
	}
	p, err := strconv.Atoi(strings.TrimSpace(rest))
	if err != nil {
		return false
	}
	return p >= 49152 // IANA dynamic / private range
}

// Compare produces the ordered list of differences between two scans.
func Compare(oldRep, newRep model.Report) Diff {
	d := Diff{Old: oldRep, New: newRep, Warnings: comparisonWarnings(oldRep, newRep)}

	oldOrder, oldByID := groupByID(oldRep.Findings)
	newOrder, newByID := groupByID(newRep.Findings)

	// An accepted finding is not an open problem: waiving one should read as a
	// resolution in the diff, not linger as an unchanged failure.
	isProblem := func(f model.Finding) bool {
		return f.Status() == model.StateFailed && f.Accepted == ""
	}

	// Controls that stopped answering. A finding and its "could not read"
	// counterpart share a family, the part of the ID before the first dash, but
	// rarely an ID: BL-OFF becomes BL-UNKNOWN.
	blindFamilies, announced := map[string]bool{}, map[string]bool{}
	for _, id := range newOrder {
		nf := newByID[id]
		if nf.Status() != model.StateUnevaluated {
			continue
		}
		blindFamilies[familyOf(nf.ID)] = true
		if of, existed := oldByID[nf.ID]; existed && of.Status() == model.StateUnevaluated {
			continue
		}
		announced[familyOf(nf.ID)] = true
		d.Changes = append(d.Changes, Change{
			Kind: KindBlind, ID: nf.ID, Category: nf.Category,
			Title: nf.Title, Severity: nf.Severity, Alarming: true,
		})
	}

	// Appeared or changed severity.
	for _, id := range newOrder {
		nf := newByID[id]
		of, existed := oldByID[nf.ID]
		if !isProblem(nf) {
			continue
		}
		if !existed || !isProblem(of) {
			d.Changes = append(d.Changes, Change{
				Kind: KindNew, ID: nf.ID, Category: nf.Category,
				Title: nf.Title, Severity: nf.Severity, Alarming: true,
			})
			continue
		}
		switch {
		case nf.Severity > of.Severity:
			d.Changes = append(d.Changes, Change{
				Kind: KindWorse, ID: nf.ID, Category: nf.Category,
				Title:    fmt.Sprintf("%s (%s -> %s)", nf.Title, of.Severity, nf.Severity),
				Severity: nf.Severity, Alarming: true,
			})
		case nf.Severity < of.Severity:
			d.Changes = append(d.Changes, Change{
				Kind: KindBetter, ID: nf.ID, Category: nf.Category,
				Title:    fmt.Sprintf("%s (%s -> %s)", nf.Title, of.Severity, nf.Severity),
				Severity: nf.Severity,
			})
		}
	}

	// Resolved.
	for _, id := range oldOrder {
		of := oldByID[id]
		if !isProblem(of) {
			continue
		}
		nf, still := newByID[of.ID]
		if (!still || nf.Status() == model.StateUnevaluated) && blindFamilies[familyOf(of.ID)] {
			// Nobody looked: this is not a resolution. Unless the lost control
			// is already listed above, the finding it used to raise is named.
			if !announced[familyOf(of.ID)] {
				d.Changes = append(d.Changes, Change{
					Kind: KindBlind, ID: of.ID, Category: of.Category,
					Title: of.Title, Severity: of.Severity, Alarming: true,
				})
			}
			continue
		}
		if !still || !isProblem(nf) {
			d.Changes = append(d.Changes, Change{
				Kind: KindResolved, ID: of.ID, Category: of.Category,
				Title: of.Title, Severity: of.Severity,
			})
		}
	}

	// Evidence-level changes on watched inventories. One that was absent is
	// compared with an empty list, or its first entry would go unseen.
	oldBlind := map[string]bool{}
	for _, f := range oldByID {
		if f.Status() == model.StateUnevaluated {
			oldBlind[familyOf(f.ID)] = true
		}
	}
	line := func(kind string, f model.Finding, l string) {
		d.Changes = append(d.Changes, Change{
			Kind: kind, ID: f.ID, Category: f.Category,
			Title: f.Title, Line: l, Alarming: kind == KindAppeared,
		})
	}
	for _, id := range newOrder {
		nf := newByID[id]
		if !watchedInventories[id] || nf.Status() == model.StateUnevaluated {
			continue
		}
		of, existed := oldByID[id]
		if of.Status() == model.StateUnevaluated && existed || !existed && oldBlind[familyOf(id)] {
			continue // nobody had looked: what is there now is not new
		}
		added, removed := compareInventory(of, nf)
		for _, l := range added {
			line(KindAppeared, nf, l)
		}
		for _, l := range removed {
			line(KindDisappeared, nf, l)
		}
	}
	// An inventory that is gone altogether has lost all its lines. A problem that
	// is gone is already listed as resolved.
	for _, id := range oldOrder {
		of := oldByID[id]
		_, still := newByID[id]
		if still || !watchedInventories[id] || isProblem(of) ||
			of.Status() == model.StateUnevaluated || blindFamilies[familyOf(id)] {
			continue
		}
		_, removed := compareInventory(of, model.Finding{ID: id})
		for _, l := range removed {
			line(KindDisappeared, of, l)
		}
	}

	for _, c := range d.Changes {
		if c.Alarming {
			d.Alarming++
		}
	}
	return d
}

// familyOf returns the part of a finding ID that names its check.
func familyOf(id string) string {
	family, _, _ := strings.Cut(id, "-")
	return family
}

func deltaStr(before, after int) string {
	switch {
	case after > before:
		return fmt.Sprintf("+%d", after-before)
	case after < before:
		return fmt.Sprintf("%d", after-before)
	}
	return "="
}

// ConsoleDiff renders a comparison to w.
func ConsoleDiff(w io.Writer, d Diff, color bool) {
	p := newPalette(color)

	fmt.Fprintf(w, "\n%s%s  ARGUS  comparaison d'analyses%s\n", p.bold, p.cyan, p.reset)
	fmt.Fprintf(w, "%s\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500%s\n", p.gray, p.reset)
	fmt.Fprintf(w, "Machine   : %s\n", d.New.Host.Hostname)
	fmt.Fprintf(w, "Avant     : %s\n", d.Old.FinishedAt.Format("2006-01-02 15:04:05"))
	fmt.Fprintf(w, "Après     : %s\n\n", d.New.FinishedAt.Format("2006-01-02 15:04:05"))

	fmt.Fprintf(w, "  DURCISSEMENT  %3d -> %3d  (%s)\n",
		d.Old.Hardening.Score, d.New.Hardening.Score,
		deltaStr(d.Old.Hardening.Score, d.New.Hardening.Score))
	fmt.Fprintf(w, "  INTÉGRITÉ     %3d -> %3d  (%s)\n\n",
		d.Old.Integrity.Score, d.New.Integrity.Score,
		deltaStr(d.Old.Integrity.Score, d.New.Integrity.Score))

	for _, a := range d.Warnings {
		fmt.Fprintf(w, "  %sattention : %s%s\n", p.yellow, a, p.reset)
	}
	if len(d.Warnings) > 0 {
		fmt.Fprintln(w)
	}

	if len(d.Changes) == 0 {
		fmt.Fprintf(w, "%s  Rien n'a changé entre les deux analyses.%s\n", p.green, p.reset)
		return
	}

	sections := []struct {
		kind, label, colour string
	}{
		{KindNew, "NOUVEAU - problèmes absents de l'analyse précédente", p.red},
		{KindWorse, "AGGRAVÉ", p.red},
		{KindBlind, "NON ÉVALUÉ - contrôles qui ne répondent plus, rien ne dit que la machine va mieux", p.yellow},
		{KindAppeared, "APPARU - nouvelles entrées dans un inventaire surveillé", p.yellow},
		{KindDisappeared, "DISPARU - entrées sorties d'un inventaire surveillé", p.gray},
		{KindBetter, "AMÉLIORÉ", p.green},
		{KindResolved, "RÉSOLU", p.green},
	}

	for _, s := range sections {
		var group []Change
		for _, c := range d.Changes {
			if c.Kind == s.kind {
				group = append(group, c)
			}
		}
		if len(group) == 0 {
			continue
		}
		fmt.Fprintf(w, "%s[%s]%s\n", p.bold+s.colour, s.label, p.reset)
		for _, c := range group {
			if c.Line != "" {
				fmt.Fprintf(w, "  %s%-14s%s %s\n", s.colour, c.ID, p.reset, c.Line)
				continue
			}
			fmt.Fprintf(w, "  %s%-5s%s %s  (%s)\n",
				s.colour, c.Severity.Abbrev(), p.reset, c.Title, c.ID)
		}
		fmt.Fprintln(w)
	}

	fmt.Fprintf(w, "%s%d changement(s), dont %d méritant attention.%s\n",
		p.gray, len(d.Changes), d.Alarming, p.reset)
	if d.Alarming > 0 {
		fmt.Fprintf(w, "%sUn nouveau port en écoute, une entrée de démarrage ou un binaire SUID sont la façon dont une intrusion se voit en premier.%s\n",
			p.gray, p.reset)
	}
}
