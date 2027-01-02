// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package checks

import (
	"fmt"
	"path"
	"sort"
	"strings"

	"github.com/terrypsv/Argus/internal/model"
)

// Ce fichier juge les éléments que macOS lance seul. Il n'a pas de contrainte de
// compilation, pour que ses règles soient vérifiées sur les trois systèmes.

// lancementMac est ce qu'un fichier de launchd fait exécuter.
type lancementMac struct {
	programme     string
	arguments     []string // sans le nom du programme
	environnement []string // noms des variables posées
}

func (n noeud) textes() []string {
	var out []string
	for _, e := range n.Enfants {
		if e.XMLName.Local == "string" {
			out = append(out, e.Texte)
		}
	}
	return out
}

func lireLancement(contenu string) (lancementMac, error) {
	racine, err := lirePlist(contenu)
	if err != nil {
		return lancementMac{}, err
	}

	var l lancementMac
	if args, ok := racine.valeur("ProgramArguments"); ok {
		if t := args.textes(); len(t) > 0 {
			l.programme, l.arguments = t[0], t[1:]
		}
	}
	// Program l'emporte: launchd lance ce fichier, quel que soit le nom donné
	// par le premier argument.
	if p, ok := racine.valeur("Program"); ok && strings.TrimSpace(p.Texte) != "" {
		l.programme = strings.TrimSpace(p.Texte)
	}
	if env, ok := racine.valeur("EnvironmentVariables"); ok {
		for _, e := range env.Enfants {
			if e.XMLName.Local == "key" {
				l.environnement = append(l.environnement, e.Texte)
			}
		}
	}
	return l, nil
}

var (
	// enveloppesMac lancent le programme donné à la suite.
	enveloppesMac = map[string]bool{
		"env": true, "nohup": true, "nice": true, "sudo": true, "caffeinate": true,
		"arch": true, "time": true, "command": true, "exec": true,
	}

	// interpretesMac exécutent ce qu'on leur donne. La lettre est l'option qui
	// introduit du code écrit dans la commande même.
	interpretesMac = map[string]string{
		"sh": "c", "bash": "c", "zsh": "c", "dash": "c", "ksh": "c", "csh": "c", "tcsh": "c",
		"python": "c", "perl": "e", "ruby": "e", "node": "e", "osascript": "e", "php": "r",
		"tclsh": "", "swift": "e", "open": "", "installer": "",
	}

	// modifiablesMac sont écrits sans droits d'administration, ou cachés.
	modifiablesMac = []string{"/users/", "/tmp/", "/var/tmp/", "/var/folders/",
		"/volumes/", "~/", "$home", "$tmpdir", "/."}
)

// classerLancement juge un élément de démarrage. motif dit pourquoi il est
// suspect, aVerifier désigne le fichier dont la signature tranche. Les deux sont
// vides quand rien n'appelle de remarque.
func classerLancement(l lancementMac) (motif, aVerifier string) {
	for _, v := range l.environnement {
		if strings.HasPrefix(strings.ToUpper(v), "DYLD_") {
			return "bibliothèque imposée au programme par " + v, ""
		}
	}

	programme, arguments := l.programme, l.arguments
	for enveloppesMac[path.Base(programme)] {
		i := 0
		for i < len(arguments) && (strings.HasPrefix(arguments[i], "-") ||
			strings.Contains(arguments[i], "=") || strings.Trim(arguments[i], "0123456789") == "") {
			i++
		}
		if i == len(arguments) {
			break
		}
		programme, arguments = arguments[i], arguments[i+1:]
	}

	modifiable := func(s string) bool { return containsAny(strings.ToLower(s), modifiablesMac...) }
	commande := strings.ToLower(programme + " " + strings.Join(arguments, " ") + " ")
	if containsAny(commande, suspiciousCmdTokens...) {
		return "commande de téléchargement ou de dissimulation", ""
	}

	nom := strings.TrimRight(strings.ToLower(path.Base(programme)), "0123456789.")
	option, interprete := interpretesMac[nom]
	if !interprete {
		if modifiable(programme) {
			return "", programme
		}
		return "", ""
	}
	if modifiable(programme) {
		return "interpréteur posé en emplacement modifiable", ""
	}
	for i, a := range arguments {
		if strings.HasPrefix(a, "-") {
			// Les options courtes se regroupent: sh -lc vaut sh -l -c.
			if option != "" && !strings.HasPrefix(a, "--") && strings.Contains(a, option) {
				if modifiable(strings.Join(arguments[i+1:], " ")) {
					return "code donné à " + nom + " sur un emplacement modifiable", ""
				}
				return "", ""
			}
			continue
		}
		if strings.Contains(a, "://") {
			return nom + " lancé sur une adresse", ""
		}
		if modifiable(a) {
			return "", a
		}
		return "", "" // les mots suivants sont les arguments du script
	}
	return "", ""
}

// elementLance est un fichier de launchd et ce qu'il contient.
type elementLance struct {
	fichier   string
	lancement lancementMac
}

// jugerLancements classe les éléments de démarrage. signataire rend l'éditeur
// d'un fichier, et dit s'il est reconnu. Il vaut nil quand la vérification
// n'est pas possible.
func jugerLancements(elements []elementLance, signataire func(string) (string, bool)) []model.Finding {
	var suspects, signes []string
	nonVerifies := 0
	for _, e := range elements {
		motif, fichier := classerLancement(e.lancement)
		switch {
		case motif != "":
			suspects = append(suspects, fmt.Sprintf("%s  [%s]", e.fichier, motif))
		case fichier == "":
		case signataire == nil:
			nonVerifies++
		default:
			editeur, reconnu := signataire(fichier)
			if reconnu {
				signes = append(signes, fmt.Sprintf("%s  [%s, signé par %s]", e.fichier, fichier, trunc(editeur, 60)))
				continue
			}
			if editeur == "" {
				editeur = "aucune signature valide"
			}
			suspects = append(suspects, fmt.Sprintf("%s  [%s, %s]", e.fichier, fichier, trunc(editeur, 90)))
		}
	}
	sort.Strings(suspects)
	sort.Strings(signes)

	var out []model.Finding
	if len(suspects) > 0 {
		out = append(out, fail("LA-SUSP", "persistence",
			fmt.Sprintf("%d élément(s) de démarrage suspect(s)", len(suspects)),
			model.SevHigh,
			"Un élément de démarrage qui télécharge, qui cache ce qu'il lance, ou qui exécute depuis un emplacement modifiable un fichier sans éditeur reconnu, est un moyen de persistance courant sur macOS.",
			"Inspecter chaque fichier plist, et retirer ce que vous n'avez pas installé.", capEvidence(suspects)...))
	}
	if len(signes) > 0 {
		out = append(out, info("LA-SIGNED", "persistence",
			fmt.Sprintf("%d élément(s) de démarrage signé(s) en emplacement modifiable", len(signes)),
			"Listés pour examen seulement. Le fichier réellement exécuté porte la signature d'un éditeur reconnu par Apple.",
			capEvidence(signes)...))
	}
	if nonVerifies > 0 {
		out = append(out, errFinding("LA-UNKNOWN", "persistence",
			"Signature des éléments de démarrage non vérifiable",
			fmt.Sprintf("%d fichier(s) lancé(s) depuis un emplacement modifiable n'ont pas pu être vérifiés, codesign étant indisponible.", nonVerifies)))
	}
	return out
}
