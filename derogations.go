// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package main

import (
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/terrypsv/Argus/internal/checks"
	"github.com/terrypsv/Argus/internal/engine"
	"github.com/terrypsv/Argus/internal/model"
	"github.com/terrypsv/Argus/internal/report"
)

const usageAccept = `usage: argus accept <ID> --reason "..." [--by nom] [--days 90] [--report rapport.json]`

// lireIdentifiant sort l'identifiant des arguments, qu'il soit écrit avant ou
// après les options. Le paquet flag s'arrête au premier argument libre: laissé
// en tête, l'identifiant ferait perdre toutes les options sans un mot.
func lireIdentifiant(fs *flag.FlagSet, usage string) (id string, code int, suite bool) {
	args := os.Args[1:]
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		id, args = args[0], args[1:]
	}
	if code, suite := lireOptions(fs, args); !suite {
		return "", code, false
	}
	surplus := fs.Args()
	if id == "" && len(surplus) > 0 {
		id, surplus = surplus[0], surplus[1:]
	}
	if refuserSurplus(surplus) {
		return "", codeUsage, false
	}
	id = strings.ToUpper(strings.TrimSpace(id))
	if id == "" {
		fmt.Fprintln(os.Stderr, usage)
		return "", codeUsage, false
	}
	return id, codeOK, true
}

// runAccept enregistre un constat examiné et assumé, avec les preuves qu'il
// portait. Elle refuse de le faire sans motif: une acceptation que personne ne
// sait justifier est pire que le constat qu'elle recouvre.
func runAccept() int {
	fs := flag.NewFlagSet("accept", flag.ContinueOnError)
	exceptions := fs.String("exceptions", "argus-exceptions.json", "fichier des écarts acceptés")
	reason := fs.String("reason", "", "pourquoi ce constat est acceptable (obligatoire)")
	by := fs.String("by", "", "qui l'a décidé")
	days := fs.Int("days", 0, "échéance en jours (0 = jamais)")
	rapport := fs.String("report", "", "rapport JSON où le constat a été examiné (sinon, une analyse est lancée)")
	baseline := fs.String("baseline", "argus-baseline.json", "référence d'intégrité utilisée par l'analyse")
	integrite := fs.Bool("integrity", false, "confirmer l'acceptation d'un indice d'altération, avec --days")
	entier := fs.Bool("whole-id", false, "couvrir aussi ce qui s'ajoutera sous cet identifiant (déconseillé)")
	inconnu := fs.Bool("unknown-id", false, "accepter un identifiant que l'analyse ne signale pas")

	id, code, suite := lireIdentifiant(fs, usageAccept)
	if !suite {
		return code
	}
	refus := func(format string, a ...any) int {
		fmt.Fprintf(os.Stderr, format+"\n", a...)
		return codeUsage
	}
	switch {
	case strings.TrimSpace(*reason) == "":
		return refus("--reason est obligatoire : une exception sans motif est un risque caché")
	case *days < 0:
		return refus("--days attend un nombre de jours positif")
	case engine.SurIntegrite(id) && (!*integrite || *days < 1 || *days > engine.JoursMaxIntegrite):
		return refus("%s est un indice d'altération. L'assumer demande --integrity et une échéance, --days de 1 à %d",
			model.Visible(id), engine.JoursMaxIntegrite)
	case engine.SurIntegrite(id) && *entier:
		return refus("un indice d'altération ne s'assume qu'avec les preuves examinées, sans --whole-id")
	}

	e := engine.Exception{
		ID:         id,
		Reason:     strings.TrimSpace(*reason),
		AcceptedBy: strings.TrimSpace(*by),
		AcceptedAt: time.Now().Format(engine.DateLayout),
		WholeID:    *entier,
	}
	if *days > 0 {
		e.Expires = time.Now().AddDate(0, 0, *days).Format(engine.DateLayout)
	}

	var constats []model.Finding
	if *rapport != "" {
		rep, err := report.LoadReport(*rapport)
		if err != nil {
			fmt.Fprintf(os.Stderr, "lecture impossible de %s : %v\n", *rapport, err)
			return codeEchec
		}
		constats = rep.Findings
	} else if !*inconnu {
		fmt.Fprintln(os.Stderr, "Analyse en cours, pour retenir ce que ce constat signale aujourd'hui.")
		runner := engine.New(controles(), engine.Config{BaselinePath: *baseline})
		runner.Context().Log = nil
		constats = runner.Run().Findings
		checks.Terminer()
	}
	preuves, trouve := engine.PreuvesDe(constats, id)
	if !trouve && !*inconnu {
		return refus("aucun écart ne porte l'identifiant %s.\n"+
			"Donner le rapport où il a été vu avec --report, ou confirmer avec --unknown-id.", model.Visible(id))
	}
	if !*entier {
		e.Evidence = preuves
	}

	if err := engine.AddException(*exceptions, e); err != nil {
		fmt.Fprintf(os.Stderr, "écriture impossible de %s : %v\n", *exceptions, err)
		return codeEchec
	}
	quand := "sans échéance"
	if e.Expires != "" {
		quand = "jusqu'au " + e.Expires
	}
	fmt.Printf("%s accepté %s, enregistré dans %s.\n", model.Visible(id), quand, *exceptions)
	fmt.Println("Portée : " + portee(e) + ".")
	fmt.Println("Le constat reste dans les rapports, marqué accepté, et n'entre plus dans la note.")
	return codeOK
}

// portee dit en clair ce qu'une exception couvre.
func portee(e engine.Exception) string {
	switch {
	case e.Ancienne():
		return "tout l'identifiant, ancien format, à reprendre avec argus accept"
	case e.WholeID:
		return "tout l'identifiant, y compris ce qui s'ajoutera"
	case len(e.Evidence) == 0:
		return "ce constat, qui ne portait aucune preuve"
	}
	return fmt.Sprintf("%d élément(s) examiné(s), tout nouvel élément rouvrira le constat", len(e.Evidence))
}

// runUnaccept révoque une acceptation.
func runUnaccept() int {
	fs := flag.NewFlagSet("unaccept", flag.ContinueOnError)
	exceptions := fs.String("exceptions", "argus-exceptions.json", "fichier des écarts acceptés")
	id, code, suite := lireIdentifiant(fs, "usage: argus unaccept <ID>")
	if !suite {
		return code
	}
	removed, err := engine.RemoveException(*exceptions, id)
	if err != nil {
		fmt.Fprintf(os.Stderr, "mise à jour impossible de %s : %v\n", *exceptions, err)
		return codeEchec
	}
	if !removed {
		fmt.Printf("Aucune exception enregistrée pour %s.\n", model.Visible(id))
		return codeUsage
	}
	fmt.Printf("%s n'est plus accepté, il comptera de nouveau dans la note.\n", model.Visible(id))
	return codeOK
}

// runExceptions liste ce qui est porté, exceptions expirées comprises. Une
// échéance illisible la fait sortir en échec: l'exception ne s'applique plus, et
// celui qui l'a écrite croit le contraire.
func runExceptions() int {
	fs := flag.NewFlagSet("exceptions", flag.ContinueOnError)
	path := fs.String("exceptions", "argus-exceptions.json", "fichier des écarts acceptés")
	if code, suite := lireOptions(fs, os.Args[1:]); !suite {
		return code
	}
	if refuserSurplus(fs.Args()) {
		return codeUsage
	}

	ef, err := engine.LoadExceptions(*path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "lecture impossible de %s : %v\n", *path, err)
		return codeEchec
	}
	if len(ef.Exceptions) == 0 {
		fmt.Printf("Aucune exception enregistrée dans %s.\n", *path)
		return codeOK
	}
	code := codeOK
	now := time.Now()
	fmt.Printf("Exceptions enregistrées dans %s :\n\n", *path)
	for _, e := range ef.Exceptions {
		etat := "active, sans échéance"
		if _, err := e.Echeance(); err != nil {
			etat = "NON APPLIQUÉE, " + err.Error()
			fmt.Fprintf(os.Stderr, "%s : %v\n", model.Visible(e.ID), err)
			code = codeEchec
		} else if e.Expired(now) {
			etat = "EXPIRÉE, ne s'applique plus"
		} else if e.Expires != "" {
			etat = "expire le " + e.Expires
		}
		fmt.Printf("  %-16s %s\n", model.Visible(e.ID), model.Visible(etat))
		fmt.Printf("    motif  : %s\n", model.Visible(e.Reason))
		fmt.Printf("    portée : %s\n", portee(e))
		for i, p := range e.Evidence {
			if i == 5 {
				fmt.Printf("             et %d de plus\n", len(e.Evidence)-i)
				break
			}
			fmt.Printf("             %s\n", model.Visible(p))
		}
		if e.AcceptedBy != "" {
			fmt.Printf("    par    : %s le %s\n", model.Visible(e.AcceptedBy), model.Visible(e.AcceptedAt))
		}
		fmt.Println()
	}
	fmt.Println("Révoquer avec : argus unaccept <ID>")
	return code
}
