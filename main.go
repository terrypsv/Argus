// Argus - cross-platform host security posture scanner.
//
// Usage:
//
//	argus                 run a scan, print the report to the console
//	argus scan [flags]    run a scan with options
//	argus baseline        record trusted hashes of critical files
//	argus version         print version
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/terrypsv/Argus/internal/checks"
	"github.com/terrypsv/Argus/internal/engine"
	"github.com/terrypsv/Argus/internal/fichier"
	"github.com/terrypsv/Argus/internal/model"
	"github.com/terrypsv/Argus/internal/report"
	"github.com/terrypsv/Argus/internal/webui"
)

// controles rend les contrôles à mener. Les tests des codes de sortie les
// remplacent, pour ne pas analyser la machine qui les exécute.
var controles = checks.All

func main() {
	// Avant toute sortie: sans cela, une console Windows en page de code
	// heritee rend les traits, les puces et les fleches en caracteres de
	// remplacement, et le rapport devient illisible.
	report.EnableUTF8()

	// A double-click gives no chance to type a subcommand, so offer the choice
	// once, there and only there. From a terminal or a CI job this is silent.
	if len(os.Args) == 1 {
		offerBrowserReport()
	}
	code := run()
	// os.Exit skips deferred calls, so the pause has to happen here, after the
	// command has produced all of its output.
	pauseIfLaunchedFromExplorer()
	os.Exit(code)
}

func run() int {
	cmd := "scan"
	if len(os.Args) > 1 && slices.Contains([]string{"-h", "-help", "--help", "-version", "--version"}, os.Args[1]) {
		cmd = strings.TrimLeft(os.Args[1], "-")
	} else if len(os.Args) > 1 && !strings.HasPrefix(os.Args[1], "-") {
		cmd = os.Args[1]
		os.Args = append(os.Args[:1], os.Args[2:]...) // drop the subcommand for flag parsing
	}

	switch cmd {
	case "scan":
		return runScan()
	case "baseline":
		return runBaseline()
	case "accept":
		return runAccept()
	case "unaccept":
		return runUnaccept()
	case "exceptions":
		return runExceptions()
	case "diff":
		return runDiff()
	case "serve":
		return runServe()
	case "version":
		fmt.Printf("Argus %s (%s/%s)\n", engine.Version, osName(), archName())
		fmt.Printf("Éditeur : %s\n%s\n", engine.Author, engine.Repository)
		return codeOK
	case "help", "h":
		usage()
		return codeOK
	default:
		fmt.Fprintf(os.Stderr, "commande inconnue %q\n\n", cmd)
		usage()
		return codeUsage
	}
}

func runScan() int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	jsonPath := fs.String("json", "", "write a JSON report to this path")
	mdPath := fs.String("md", "", "write a Markdown report to this path")
	outDir := fs.String("out", "", "write both argus-report.json and argus-report.md into this directory")
	baseline := fs.String("baseline", "argus-baseline.json", "file-integrity baseline path")
	exceptions := fs.String("exceptions", "argus-exceptions.json", "file of knowingly accepted findings")
	roots := fs.String("roots", "", "comma-separated filesystem roots to scan (overrides defaults)")
	quick := fs.Bool("quick", false, "skip slow filesystem walks (SUID / world-writable)")
	profile := fs.String("profile", "workstation", "machine class: "+strings.Join(engine.ProfileNames(), ", "))
	verifyPkgs := fs.Bool("verify-packages", false, "compare every installed file against the distribution's digests (Linux, slow)")
	noColor := fs.Bool("no-color", false, "disable coloured console output")
	quiet := fs.Bool("quiet", false, "suppress per-check progress on stderr")
	brief := fs.Bool("brief", false, "print a single parseable line instead of the full report")
	failUnder := fs.Int("fail-under", -1, "exit with code 2 if the overall score is below this value (for CI)")
	failIntegrity := fs.Int("fail-under-integrity", -1, "exit with code 3 if the integrity score is below this value")
	maxBlind := fs.Int("max-unevaluated", -1, "exit with code 5 if more than this many controls could not be evaluated")
	progression := fs.String("progression", "", "réservée à la console Argus, canal où suivre l'avancement")
	if code, suite := lireOptions(fs, os.Args[1:]); !suite {
		return code
	}
	if refuserSurplus(fs.Args()) {
		return codeUsage
	}

	if _, err := engine.LookupProfile(*profile); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return codeUsage
	}
	cfg := engine.Config{
		BaselinePath:   *baseline,
		ExceptionsPath: *exceptions,
		Profile:        *profile,
		Quick:          *quick,
		VerifyPackages: *verifyPkgs,
	}
	if *roots != "" {
		cfg.ScanRoots = splitCSV(*roots)
	}

	runner := engine.New(controles(), cfg)
	if *quiet {
		runner.Context().Log = nil
	}
	if *progression != "" {
		if !formeJeton.MatchString(*progression) {
			fmt.Fprintln(os.Stderr, "--progression est réservée à la console Argus")
			return codeUsage
		}
		// L'avancement n'est qu'un affichage. Un canal pris par un autre
		// programme ne doit pas empêcher l'analyse.
		if canal, err := ouvrirProgression(*progression); err != nil {
			fmt.Fprintln(os.Stderr, err)
		} else {
			defer canal.Close()
			runner.Context().Log = suiviVers(canal)
		}
	}
	rep := runner.Run()
	checks.Terminer()

	// Console output.
	if *brief {
		report.Brief(os.Stdout, rep)
	} else {
		report.Console(os.Stdout, rep, useColor(*noColor))
	}

	// Optional file outputs.
	ecrits := true
	if *outDir != "" {
		ecrits = writeJSON(filepath.Join(*outDir, "argus-report.json"), fichier.RapportEnDossier, rep) && ecrits
		ecrits = writeMD(filepath.Join(*outDir, "argus-report.md"), fichier.RapportEnDossier, rep) && ecrits
	}
	if *jsonPath != "" {
		ecrits = writeJSON(*jsonPath, fichier.Rapport, rep) && ecrits
	}
	if *mdPath != "" {
		ecrits = writeMD(*mdPath, fichier.Rapport, rep) && ecrits
	}

	// Un seuil franchi l'emporte sur un rapport non écrit. L'inverse laisserait
	// un disque plein masquer une alerte d'intégrité.
	if *failIntegrity >= 0 && rep.Integrity.Score < *failIntegrity {
		fmt.Fprintf(os.Stderr, "\nintegrity score %d is below threshold %d\n", rep.Integrity.Score, *failIntegrity)
		return codeIntegrite
	}
	if *failUnder >= 0 && rep.Score < *failUnder {
		fmt.Fprintf(os.Stderr, "\nscore %d is below threshold %d\n", rep.Score, *failUnder)
		return codeNote
	}
	if n := rep.Counts["unevaluated"]; *maxBlind >= 0 && n > *maxBlind {
		fmt.Fprintf(os.Stderr, "\n%d contrôle(s) non évalué(s), au-delà du seuil de %d\n", n, *maxBlind)
		return codeNonEvalues
	}
	if !ecrits {
		return codeEchec
	}
	return codeOK
}

// runAccept records a reviewed finding as a known exception. It refuses to run
// without a reason: an acceptance nobody can justify later is worse than the
// finding it hides.
func runAccept() int {
	fs := flag.NewFlagSet("accept", flag.ContinueOnError)
	exceptions := fs.String("exceptions", "argus-exceptions.json", "exception file to write to")
	reason := fs.String("reason", "", "why this finding is accepted (required)")
	by := fs.String("by", "", "who accepted it")
	days := fs.Int("days", 0, "expire the acceptance after N days (0 = never)")

	// Go's flag package stops parsing at the first positional argument, so
	// `accept BL-OFF --reason "..."` would silently discard every flag. Lift
	// the finding ID out first, then parse what remains. This accepts the ID
	// on either side of the flags.
	args := os.Args[1:]
	var id string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		id = args[0]
		args = args[1:]
	}
	if code, suite := lireOptions(fs, args); !suite {
		return code
	}
	surplus := fs.Args()
	if id == "" && len(surplus) > 0 {
		id, surplus = surplus[0], surplus[1:]
	}
	if refuserSurplus(surplus) {
		return codeUsage
	}

	if strings.TrimSpace(id) == "" {
		fmt.Fprintln(os.Stderr, "usage: argus accept <FINDING-ID> --reason \"...\" [--by name] [--days 90]")
		return codeUsage
	}
	id = strings.ToUpper(strings.TrimSpace(id))
	if strings.TrimSpace(*reason) == "" {
		fmt.Fprintln(os.Stderr, "--reason is required: an undocumented exception is just a hidden risk")
		return codeUsage
	}

	e := engine.Exception{
		ID:         id,
		Reason:     strings.TrimSpace(*reason),
		AcceptedBy: strings.TrimSpace(*by),
		AcceptedAt: time.Now().Format(engine.DateLayout),
	}
	if *days > 0 {
		e.Expires = time.Now().AddDate(0, 0, *days).Format(engine.DateLayout)
	}
	if err := engine.AddException(*exceptions, e); err != nil {
		fmt.Fprintf(os.Stderr, "cannot write %s: %v\n", *exceptions, err)
		return codeEchec
	}
	if e.Expires != "" {
		fmt.Printf("%s accepted until %s, recorded in %s.\n", id, e.Expires, *exceptions)
	} else {
		fmt.Printf("%s accepted (no expiry), recorded in %s.\n", id, *exceptions)
	}
	fmt.Println("It will still appear in reports, flagged as accepted, but will no longer affect the score.")
	return codeOK
}

func runBaseline() int {
	fs := flag.NewFlagSet("baseline", flag.ContinueOnError)
	baseline := fs.String("baseline", "argus-baseline.json", "where to write the baseline")
	add := fs.String("add", "", "comma-separated extra files to include")
	if code, suite := lireOptions(fs, os.Args[1:]); !suite {
		return code
	}
	if refuserSurplus(fs.Args()) {
		return codeUsage
	}

	paths := checks.DefaultCriticalPaths()
	if *add != "" {
		paths = append(paths, splitCSV(*add)...)
	}
	n, err := checks.WriteBaseline(*baseline, paths)
	if err != nil {
		fmt.Fprintf(os.Stderr, "baseline failed: %v\n", err)
		return codeEchec
	}
	fmt.Printf("Référence écrite dans %s (%d fichiers empreintés).\n", *baseline, n)
	fmt.Println("Reprenez-la après toute mise à jour légitime du système.")
	return codeOK
}

func writeJSON(path string, opt fichier.Options, rep model.Report) bool {
	return ecrireRapport("JSON", path, opt, func(w io.Writer) error { return report.JSON(w, rep) })
}

func writeMD(path string, opt fichier.Options, rep model.Report) bool {
	return ecrireRapport("Markdown", path, opt, func(w io.Writer) error {
		report.Markdown(w, rep)
		return nil
	})
}

// ecrireRapport écrit un rapport et dit s'il l'est en entier.
func ecrireRapport(format, path string, opt fichier.Options, ecrire func(io.Writer) error) bool {
	if err := fichier.Ecrire(path, opt, ecrire); err != nil {
		fmt.Fprintf(os.Stderr, "rapport %s non écrit dans %s: %v\n", format, path, err)
		return false
	}
	fmt.Fprintf(os.Stderr, "Rapport %s écrit dans %s\n", format, path)
	return true
}

// runUnaccept revokes a previously accepted finding.
func runUnaccept() int {
	fs := flag.NewFlagSet("unaccept", flag.ContinueOnError)
	exceptions := fs.String("exceptions", "argus-exceptions.json", "exception file to edit")

	args := os.Args[1:]
	var id string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		id = args[0]
		args = args[1:]
	}
	if code, suite := lireOptions(fs, args); !suite {
		return code
	}
	surplus := fs.Args()
	if id == "" && len(surplus) > 0 {
		id, surplus = surplus[0], surplus[1:]
	}
	if refuserSurplus(surplus) {
		return codeUsage
	}
	if strings.TrimSpace(id) == "" {
		fmt.Fprintln(os.Stderr, "usage: argus unaccept <FINDING-ID>")
		return codeUsage
	}

	removed, err := engine.RemoveException(*exceptions, id)
	if err != nil {
		fmt.Fprintf(os.Stderr, "cannot update %s: %v\n", *exceptions, err)
		return codeEchec
	}
	if !removed {
		fmt.Printf("No exception recorded for %s.\n", strings.ToUpper(id))
		return codeUsage
	}
	fmt.Printf("%s is no longer accepted; it will count against the score again.\n", strings.ToUpper(id))
	return codeOK
}

// runExceptions lists what is currently being carried, expired entries included.
func runExceptions() int {
	fs := flag.NewFlagSet("exceptions", flag.ContinueOnError)
	path := fs.String("exceptions", "argus-exceptions.json", "exception file to read")
	if code, suite := lireOptions(fs, os.Args[1:]); !suite {
		return code
	}
	if refuserSurplus(fs.Args()) {
		return codeUsage
	}

	ef, err := engine.LoadExceptions(*path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "cannot read %s: %v\n", *path, err)
		return codeEchec
	}
	if len(ef.Exceptions) == 0 {
		fmt.Printf("No exceptions recorded in %s.\n", *path)
		return codeOK
	}
	now := time.Now()
	fmt.Printf("Exceptions recorded in %s:\n\n", *path)
	for _, e := range ef.Exceptions {
		state := "active, no expiry"
		if e.Expired(now) {
			state = "EXPIRED - no longer applied"
		} else if e.Expires != "" {
			state = "expires " + e.Expires
		}
		fmt.Printf("  %-16s %s\n", model.Visible(e.ID), model.Visible(state))
		fmt.Printf("    reason : %s\n", model.Visible(e.Reason))
		if e.AcceptedBy != "" {
			fmt.Printf("    by     : %s on %s\n", model.Visible(e.AcceptedBy), model.Visible(e.AcceptedAt))
		}
		fmt.Println()
	}
	fmt.Println("Revoke one with: argus unaccept <FINDING-ID>")
	return codeOK
}

// runDiff compares two JSON reports. In host security the meaningful signal is
// rarely the absolute state - it is the change: a port that opened, an autostart
// entry that appeared, a hash that moved.
func runDiff() int {
	fs := flag.NewFlagSet("diff", flag.ContinueOnError)
	noColor := fs.Bool("no-color", false, "disable coloured output")
	failOnChange := fs.Bool("fail-on-change", false, "sort en 4 si un changement mérite attention")
	sortieJSON := fs.String("json", "", "écrire la comparaison au format JSON dans ce fichier")

	args := os.Args[1:]
	var paths []string
	for len(paths) < 2 && len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		paths = append(paths, args[0])
		args = args[1:]
	}
	if code, suite := lireOptions(fs, args); !suite {
		return code
	}
	surplus := fs.Args()
	for len(paths) < 2 && len(surplus) > 0 {
		paths, surplus = append(paths, surplus[0]), surplus[1:]
	}
	if refuserSurplus(surplus) {
		return codeUsage
	}
	if len(paths) < 2 {
		fmt.Fprintln(os.Stderr, "usage: argus diff <ancien.json> <nouveau.json> [--json <fichier>] [--fail-on-change]")
		return codeUsage
	}

	oldRep, err := report.LoadReport(paths[0])
	if err != nil {
		fmt.Fprintf(os.Stderr, "lecture impossible de %s: %v\n", paths[0], err)
		return codeEchec
	}
	newRep, err := report.LoadReport(paths[1])
	if err != nil {
		fmt.Fprintf(os.Stderr, "lecture impossible de %s: %v\n", paths[1], err)
		return codeEchec
	}
	d := report.Compare(oldRep, newRep)
	if *sortieJSON != "" {
		// À l'écran, la comparaison les affiche elle-même.
		for _, a := range d.Warnings {
			fmt.Fprintf(os.Stderr, "attention : %s\n", a)
		}
		err := fichier.Ecrire(*sortieJSON, fichier.Rapport, func(w io.Writer) error { return report.JSONDiff(w, d) })
		if err != nil {
			fmt.Fprintf(os.Stderr, "écriture impossible de %s: %v\n", *sortieJSON, err)
			return codeEchec
		}
		fmt.Fprintf(os.Stderr, "comparaison écrite dans %s\n", *sortieJSON)
	} else {
		report.ConsoleDiff(os.Stdout, d, useColor(*noColor))
	}

	if *failOnChange && d.Alarming > 0 {
		return codeChangement
	}
	return codeOK
}

// runServe scans, then hands the result to the local browser. The listener is
// loopback-only and token-protected: see internal/webui for why.
func runServe() int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	baseline := fs.String("baseline", "argus-baseline.json", "file-integrity baseline path")
	exceptions := fs.String("exceptions", "argus-exceptions.json", "file of knowingly accepted findings")
	quick := fs.Bool("quick", false, "skip slow filesystem walks")
	profile := fs.String("profile", "workstation", "machine class: "+strings.Join(engine.ProfileNames(), ", "))
	verifyPkgs := fs.Bool("verify-packages", false, "check installed files against the distro digests (Linux)")
	noOpen := fs.Bool("no-open", false, "print the address instead of opening a browser")
	reportPath := fs.String("report", "", "serve an existing JSON report instead of running a new scan")
	if code, suite := lireOptions(fs, os.Args[1:]); !suite {
		return code
	}
	if refuserSurplus(fs.Args()) {
		return codeUsage
	}

	if _, err := engine.LookupProfile(*profile); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return codeUsage
	}

	// Serving a saved report matters on Unix: the scan needs root, but running
	// a browser as root does not. Scan with sudo, write the JSON, then serve it
	// as yourself.
	if *reportPath != "" {
		rep, err := report.LoadReport(*reportPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "cannot read %s: %v\n", *reportPath, err)
			return codeEchec
		}
		if err := webui.Serve(rep, os.Stdout, !*noOpen); err != nil {
			fmt.Fprintf(os.Stderr, "cannot start the local report server: %v\n", err)
			return codeEchec
		}
		return codeOK
	}

	runner := engine.New(controles(), engine.Config{
		BaselinePath:   *baseline,
		ExceptionsPath: *exceptions,
		Profile:        *profile,
		Quick:          *quick,
		VerifyPackages: *verifyPkgs,
	})
	rep := runner.Run()
	checks.Terminer()

	if err := webui.Serve(rep, os.Stdout, !*noOpen); err != nil {
		fmt.Fprintf(os.Stderr, "cannot start the local report server: %v\n", err)
		return codeEchec
	}
	return codeOK
}

func osName() string   { return runtime.GOOS }
func archName() string { return runtime.GOARCH }

func splitCSV(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func useColor(noColor bool) bool {
	if noColor || os.Getenv("NO_COLOR") != "" {
		return false
	}
	fi, err := os.Stdout.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}

func usage() {
	fmt.Print(`Argus - bulletin de posture d'un poste

Usage:
  argus [scan] [options]      Analyse la machine (par defaut). Affiche deux notes.
  argus baseline              Enregistre les empreintes SHA-256 des fichiers critiques.
  argus accept <ID> --reason  Accepte un ecart examine comme exception connue.
  argus unaccept <ID>         Annule une acceptation.
  argus exceptions            Liste ce qui est porte sciemment.
  argus diff <avant> <apres>  Compare deux rapports JSON.
  argus serve                 Analyse, puis ouvre le rapport dans le navigateur.
                              --report <fichier> sert un JSON deja enregistre.
  argus version               Affiche la version.

Options d'analyse:
  --json <chemin>             Ecrit un rapport JSON.
  --md <chemin>               Ecrit un rapport Markdown.
  --out <dossier>             Ecrit les deux rapports dans <dossier>.
  --baseline <chemin>         Fichier de reference d'integrite.
  --exceptions <chemin>       Fichier des ecarts acceptes.
  --roots <liste>             Remplace les racines a parcourir.
  --quick                     Saute les parcours de fichiers lents.
  --profile <nom>             Classe de machine: workstation, audit, container.
  --verify-packages           Compare aux empreintes de la distribution (Linux).
  --no-color                  Desactive la couleur.
  --quiet                     Masque la progression controle par controle.
  --brief                     Une ligne analysable au lieu du rapport complet.
  --fail-under <n>            Sort en 2 si la note globale est inferieure a n.
  --fail-under-integrity <n>  Sort en 3 si la note d'integrite est inferieure a n.
  --max-unevaluated <n>       Sort en 5 si plus de n controles n'ont pas pu etre evalues.

Options d'acceptation:
  --reason "..."              Pourquoi l'ecart est accepte (obligatoire).
  --by <nom>                  Qui l'a accepte.
  --days <n>                  Expire l'acceptation apres n jours.

Options de comparaison:
  --json <chemin>             Ecrit la comparaison en JSON.
  --fail-on-change            Sort en 4 si un changement merite attention.

Codes de sortie:
  0  termine                  4  changement a examiner (diff)
  1  erreur d'usage           5  trop de controles non evalues
  2  note sous le seuil       6  echec, rapport non ecrit compris
  3  integrite sous le seuil

Exemples:
  argus
  argus scan --out ./rapports --fail-under-integrity 100
  argus baseline --add /usr/local/bin/monapp
  argus accept RUN-SUSP --reason "Figma livre cet assistant non signe" --by terry --days 90
`)
}
