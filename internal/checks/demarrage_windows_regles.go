// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package checks

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/terrypsv/Argus/internal/model"
)

// Ce fichier juge ce que Windows lance seul, entrées de démarrage et tâches
// planifiées. Il n'a pas de contrainte de compilation, pour que ses règles
// soient vérifiées sur les trois systèmes.

// nomCourt reconnaît un nom abrégé à l'ancienne, PROGRA~3 pour ProgramData. Il
// désigne le même dossier sans en porter le nom.
var nomAbrege = regexp.MustCompile(`\\[^\\ ]*~[0-9]`)

func modifiableWindows(chemin string) bool {
	c := strings.ToLower(strings.ReplaceAll(chemin, "/", `\`))
	return containsAny(c, emplacementsModifiables...) || nomAbrege.MatchString(c)
}

// normaliserChemin retire les barres obliques et les retours en arrière, qui
// font passer un emplacement modifiable pour un dossier de programmes.
func normaliserChemin(chemin string) string {
	c := strings.ReplaceAll(chemin, "/", `\`)
	if !strings.Contains(c, `\..`) {
		return c
	}
	var out []string
	for i, p := range strings.Split(c, `\`) {
		if p == ".." && len(out) > 1 {
			out = out[:len(out)-1]
		} else if p != "." || i == 0 {
			out = append(out, p)
		}
	}
	return strings.Join(out, `\`)
}

// decouperCommande sépare le programme de ses arguments comme le fait Windows:
// sans guillemets, il essaie chaque coupure à une espace, la plus courte
// d'abord, et retient le premier fichier qui existe.
func decouperCommande(commande string, existe func(string) bool) (programme, arguments string) {
	c := strings.TrimSpace(commande)
	if strings.HasPrefix(c, `"`) {
		programme, arguments, _ = strings.Cut(c[1:], `"`)
		return programme, strings.TrimSpace(arguments)
	}
	couper := func(i int) (string, string) { return c[:i], strings.TrimSpace(c[i:]) }
	for i := 0; i <= len(c); i++ {
		if i < len(c) && c[i] != ' ' && c[i] != '\t' {
			continue
		}
		if p := c[:i]; strings.Contains(p, `\`) && (existe(p) || existe(p+".exe")) {
			return couper(i)
		}
	}
	// Le fichier n'existe plus, ou son nom est cherché dans le PATH.
	// Dans le second cas, l'espace le termine: un .exe plus loin est un argument.
	premier, _, _ := strings.Cut(c, " ")
	if i := strings.Index(strings.ToLower(c), ".exe"); i >= 0 && strings.Contains(premier, `\`) {
		return couper(i + len(".exe"))
	}
	if i := strings.IndexAny(c, " \t"); i >= 0 {
		return couper(i)
	}
	return c, ""
}

// motsDe découpe des arguments en respectant les guillemets, qui sont retirés.
func motsDe(arguments string) []string {
	var mots []string
	var mot strings.Builder
	entre, guillemet := false, rune(0)
	for _, r := range arguments {
		switch {
		case guillemet != 0 && r == guillemet:
			guillemet = 0
		case guillemet == 0 && (r == '"' || r == '\''):
			guillemet, entre = r, true
		case guillemet == 0 && (r == ' ' || r == '\t'):
			if entre {
				mots = append(mots, mot.String())
				mot.Reset()
				entre = false
			}
		default:
			mot.WriteRune(r)
			entre = true
		}
	}
	if entre {
		mots = append(mots, mot.String())
	}
	return mots
}

// chargeDe rend l'unique fichier en emplacement modifiable que reçoit un
// interpréteur. Dès qu'il y en a plusieurs, ou que la commande en enchaîne
// d'autres, aucune signature ne peut répondre de l'ensemble.
func chargeDe(arguments string) (string, bool) {
	// wscript /e: lit n'importe quel fichier comme un script, même un programme signé.
	if strings.ContainsAny(arguments, "&|;<>`$()^") || strings.Contains(strings.ToLower(arguments), "/e:") {
		return "", false
	}
	charge := ""
	for _, m := range motsDe(arguments) {
		if !modifiableWindows(m) {
			continue
		}
		if charge != "" {
			return "", false
		}
		charge = normaliserChemin(m)
	}
	return charge, len(charge) > 2 && charge[1:3] == `:\`
}

// signataireWindows signe les programmes livrés avec Windows. Trouver sa
// signature hors du dossier de Windows trahit une copie, par exemple cmd.exe
// renommé pour passer inaperçu.
const signataireWindows = "Microsoft Windows"

// defenderWindows est le seul programme de Windows installé sous ProgramData.
// Ce dossier est protégé en écriture.
const defenderWindows = `\programdata\microsoft\windows defender\platform\`

// lancement est une commande à juger, avec la ligne qui la montre.
type lancement struct {
	action actionTache
	ligne  string
}

// trierLancements juge des commandes. nonVerifies compte celles dont la
// signature devait trancher et n'a pas pu être lue.
func trierLancements(ls []lancement, s systemeWindows, verifier func([]string) (map[string]string, bool)) (suspects, signes []string, nonVerifies int) {
	type attente struct {
		ligne, fichier string
		charge         bool
	}
	var attentes []attente
	var fichiers []string
	for _, l := range ls {
		motif, fichier := classerAction(l.action, s)
		switch {
		case motif != "":
			suspects = append(suspects, l.ligne+" ["+motif+"]")
		case fichier != "":
			charge := nomDeFichier(fichier) != nomDeFichier(strings.Trim(strings.TrimSpace(s.developper(l.action.programme)), `"`))
			attentes = append(attentes, attente{l.ligne, fichier, charge})
			fichiers = append(fichiers, fichier)
		}
	}
	if len(attentes) == 0 {
		sort.Strings(suspects)
		return suspects, nil, 0
	}

	signataires, verifie := verifier(uniqueStrings(fichiers))
	if !verifie {
		// Une panne de vérification n'est pas une absence de signature.
		sort.Strings(suspects)
		return suspects, nil, len(attentes)
	}
	for _, a := range attentes {
		juge := ""
		if a.charge {
			juge = ", fichier jugé : " + a.fichier
		}
		bas := strings.ToLower(a.fichier)
		editeur, signe := signataires[bas]
		switch {
		case !signe:
			suspects = append(suspects, a.ligne+" [programme non signé ou introuvable, en emplacement modifiable"+juge+"]")
		case editeur == signataireWindows && !strings.Contains(bas, defenderWindows):
			suspects = append(suspects, a.ligne+" [programme de Windows copié hors de son dossier"+juge+"]")
		default:
			signes = append(signes, a.ligne+" [signé : "+editeur+juge+"]")
		}
	}
	sort.Strings(suspects)
	sort.Strings(signes)
	return suspects, signes, 0
}

// finDemarrage clôt la lecture du registre. Son absence dit que la liste est
// incomplète, ce qu'une liste vide ne dirait pas.
const finDemarrage = "FIN"

// jugerDemarrage classe les entrées de démarrage, lues sous la forme
// "nom<TAB>type<TAB>commande".
func jugerDemarrage(sortie string, s systemeWindows, verifier func([]string) (map[string]string, bool)) []model.Finding {
	illisible := func(raison string) []model.Finding {
		return []model.Finding{errFinding("RUN-UNKNOWN", "persistence", "Entrées de démarrage illisibles", raison)}
	}
	var ls []lancement
	var inventaire, suspects []string
	complet := false
	for _, l := range strings.Split(sortie, "\n") {
		l = strings.TrimRight(l, "\r")
		if strings.TrimSpace(l) == "" {
			continue
		}
		if strings.TrimSpace(l) == finDemarrage {
			complet = true
			continue
		}
		champs := strings.SplitN(l, "\t", 3)
		if len(champs) != 3 {
			return illisible("Windows a rendu une forme non reconnue.")
		}
		nom, genre, commande := champs[0], champs[1], strings.TrimSpace(champs[2])
		ligne := trunc(strings.TrimSpace(nom+"    "+genre+"    "+commande), 200)
		inventaire = append(inventaire, ligne)
		if genre == valeurCachee {
			suspects = append(suspects, ligne+" [valeur dont le nom la cache aux outils de Windows]")
			continue
		}
		if commande == "" {
			continue
		}
		programme, arguments := decouperCommande(s.developper(commande), s.existe)
		ls = append(ls, lancement{actionTache{nom, programme, arguments}, ligne})
	}
	if !complet {
		return illisible("La lecture du registre s'est arrêtée avant la fin.")
	}

	autres, signes, nonVerifies := trierLancements(ls, s, verifier)
	suspects = append(suspects, autres...)
	sort.Strings(suspects)
	sort.Strings(inventaire)

	var out []model.Finding
	if len(suspects) > 0 {
		out = append(out, fail("RUN-SUSP", "persistence",
			fmt.Sprintf("%d entrée(s) de démarrage suspecte(s)", len(suspects)), model.SevHigh,
			"Ces entrées s'exécutent à l'ouverture de session. Elles lancent un programme sans éditeur identifié depuis un emplacement modifiable, ou se servent d'un interpréteur ou d'un outil de Windows pour exécuter autre chose que lui.",
			"Vérifier chacune, retirer ce que vous n'avez pas installé.", capEvidence(suspects)...))
	}
	if len(signes) > 0 {
		out = append(out, info("RUN-SIGNED", "persistence",
			fmt.Sprintf("%d entrée(s) de démarrage signée(s) en emplacement modifiable", len(signes)),
			"Installations par utilisateur provenant d'éditeurs identifiés. La signature étant valide, elles ne sont pas comptées comme persistance. À examiner tout de même si l'une vous est inconnue.",
			capEvidence(signes)...))
	}
	if nonVerifies > 0 {
		out = append(out, errFinding("RUN-UNKNOWN", "persistence",
			"Signature des entrées de démarrage non vérifiable",
			fmt.Sprintf("%d programme(s) lancé(s) depuis un emplacement modifiable n'ont pas pu être vérifiés.", nonVerifies)))
	}
	return append(out, info("RUN-INV", "persistence",
		fmt.Sprintf("%d entrée(s) de démarrage", len(inventaire)),
		"Passer en revue l'inventaire de démarrage.", capEvidence(inventaire)...))
}

// valeurCachee marque une valeur énumérée que Windows ne sait plus relire par
// son nom. Un caractère nul dans le nom produit cet effet, et la cache aussi à
// l'éditeur du registre.
const valeurCachee = "CACHEE"
