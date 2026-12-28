package checks

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/terrypsv/Argus/internal/engine"
	"github.com/terrypsv/Argus/internal/model"
	"github.com/terrypsv/Argus/internal/outil"
)

// runCmd executes a command with a hard timeout and returns trimmed stdout.
// stderr is ignored on purpose: these are best-effort probes.
// runCmdCombined captures stderr as well as stdout. Some tools write their
// actual answer to stderr: codesign prints the signing authority there, so
// reading only stdout silently loses it.
func runCmdCombined(timeout time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd, err := outil.Commande(ctx, name, args...)
	if err != nil {
		return "", err
	}
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func runCmd(timeout time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd, err := outil.Commande(ctx, name, args...)
	if err != nil {
		return "", err
	}
	out, err := cmd.Output()
	return strings.TrimSpace(string(out)), err
}

// runCmdSeparate rend la sortie standard et la sortie d'erreur séparément.
//
// runCmd perd la seconde: Go ne la joint qu'à l'erreur, et une commande qui
// réussit n'en produit pas. Or un programme peut très bien réussir tout en
// signalant ce qu'il n'a pas pu faire, et c'est le cas des gestionnaires de
// paquets. Jeter ce canal revient à transformer une vérification partielle en
// vérification réussie.
func runCmdSeparate(timeout time.Duration, name string, args ...string) (string, string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	cmd, err := outil.Commande(ctx, name, args...)
	if err != nil {
		return "", "", err
	}
	var sortie, erreurs bytes.Buffer
	cmd.Stdout = &sortie
	cmd.Stderr = &erreurs
	err = cmd.Run()

	return strings.TrimSpace(sortie.String()), strings.TrimSpace(erreurs.String()), err
}

// cmdAvailable reports whether the system ships this tool. PATH is not consulted.
func cmdAvailable(name string) bool {
	_, err := outil.Chemin(name)
	return err == nil
}

// readFile returns the file content as a string (empty on error).
func readFile(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return string(b)
}

// readLines returns the non-empty, trimmed lines of a file.
func readLines(path string) []string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var lines []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if l != "" {
			lines = append(lines, l)
		}
	}
	return lines
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// containsAny reports whether s contains any of the substrings.
func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

// suspiciousPathTokens are locations malware commonly executes from.
var suspiciousPathTokens = []string{"/tmp/", "/dev/shm/", "/var/tmp/", "/run/shm/"}

// suspiciousCmdTokens are download / obfuscation primitives seen in payloads.
var suspiciousCmdTokens = []string{"curl ", "wget ", "base64 ", " nc ", "ncat ",
	"/dev/tcp/", "python -c", "perl -e", "bash -i", "mkfifo", "openssl enc"}

// walkLimited walks roots up to maxFiles entries, calling fn for each regular
// file/dir. It never follows symlinks and skips permission errors so a non-root
// scan still produces useful results. What it could not cover is returned rather
// than hidden: whether the limit stopped it, and how many entries were refused.
func walkLimited(roots []string, maxFiles int, fn func(path string, d fs.DirEntry)) (truncated bool, refused int) {
	count := 0
	for _, root := range roots {
		if !fileExists(root) {
			continue
		}
		_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				// Les montages de session (/run/user) refusent même root. Les
				// compter rendrait toute analyse partielle, pour toujours.
				if errors.Is(err, fs.ErrPermission) && !strings.HasPrefix(path, "/run/user/") {
					refused++
				}
				if d != nil && d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			count++
			if count > maxFiles {
				truncated = true
				return filepath.SkipAll
			}
			// Do not descend into pseudo-filesystems.
			if d.IsDir() && containsAny(path+"/", "/proc/", "/sys/", "/dev/pts/") {
				return fs.SkipDir
			}
			fn(path, d)
			return nil
		})
	}
	return truncated, refused
}

// parcoursPartiel rend le constat d'un parcours de disque incomplet, ou rien
// quand tout a été lu.
func parcoursPartiel(id, title string, truncated bool, refused int) []model.Finding {
	var raisons []string
	if truncated {
		raisons = append(raisons, "le parcours s'est arrêté à sa limite de fichiers, --roots permet de cibler les dossiers utiles")
	}
	if refused > 0 {
		raisons = append(raisons, fmt.Sprintf("%d emplacement(s) ont refusé la lecture, relancer en root pour les couvrir", refused))
	}
	if len(raisons) == 0 {
		return nil
	}
	return []model.Finding{nonEvalue(id, "disk", title, "Parcours incomplet : "+strings.Join(raisons, ", et ")+".")}
}

// pass builds a satisfied (green) finding.
func pass(id, category, title string) model.Finding {
	return model.Finding{ID: id, Category: category, Title: title, Severity: model.SevInfo, Passed: true, State: model.StatePassed}
}

// fail builds an unsatisfied finding.
func fail(id, category, title string, sev model.Severity, detail, remediation string, evidence ...string) model.Finding {
	return model.Finding{
		ID: id, Category: category, Title: title, Severity: sev,
		Passed: false, State: model.StateFailed, Detail: detail, Remediation: remediation, Evidence: evidence,
	}
}

// info builds a neutral finding (never affects the score).
func info(id, category, title, detail string, evidence ...string) model.Finding {
	return model.Finding{
		ID: id, Category: category, Title: title, Severity: model.SevInfo,
		Passed: true, State: model.StateInfo, Detail: detail, Evidence: evidence,
	}
}

// nonEvalue déclare un contrôle qui n'a pas été mené, ou pas en entier, sans
// que rien ne soit tombé en panne: droits insuffisants, option non demandée,
// référence absente. Une panne passe par errFinding.
func nonEvalue(id, category, title, reason string, evidence ...string) model.Finding {
	return model.Finding{
		ID: id, Category: category, Title: title, Severity: model.SevInfo,
		State: model.StateUnevaluated, Detail: reason, Evidence: evidence,
	}
}

// errFinding records that a check could not run reliably.
func errFinding(id, category, title, errMsg string) model.Finding {
	return model.Finding{
		ID: id, Category: category, Title: title, Severity: model.SevInfo,
		Passed: false, State: model.StateUnevaluated, Err: errMsg,
	}
}

// check is a thin alias so OS files read cleanly.
type check = engine.Check

// maxEvidence bounds how many supporting lines a finding carries. It sits far
// above what a console can usefully display on purpose: the JSON report is what
// `argus diff` compares, so cutting the data at display length would make any
// inventory longer than a screenful undiffable. A root certificate store holds
// over a hundred entries, and truncating it hid the very additions the diff
// exists to catch. The reporters truncate for readability instead.
const maxEvidence = 500

// evidenceOverflow marks what was dropped. It is metadata about truncation
// rather than an observation, and the diff engine skips it: its counter moves
// whenever the inventory size moves, which would report a change on every scan.
const evidenceOverflow = "... (+"

func capEvidence(s []string) []string {
	if len(s) <= maxEvidence {
		return s
	}
	res := append([]string{}, s[:maxEvidence]...)
	return append(res, fmt.Sprintf("%s%d more)", evidenceOverflow, len(s)-maxEvidence))
}

// trunc shortens long lines for readable evidence.
func trunc(s string, n int) string {
	if len(s) <= n {
		return s
	}
	// Reculer jusqu'au début d'un caractère, pour ne pas en couper un en deux.
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "\u2026"
}

// hasAnyPrefix reports whether s starts with any of the given prefixes.
func hasAnyPrefix(s string, prefixes ...string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

// uniqueStrings removes duplicates while preserving order.
func uniqueStrings(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
