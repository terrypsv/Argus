// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package checks

import (
	"path"
	"sort"
	"strings"

	"github.com/terrypsv/Argus/internal/model"
)

// Ce fichier lit la configuration de sshd comme sshd la lit, et la juge. Il n'a
// pas de contrainte de compilation, pour que ses règles soient vérifiées sur les
// trois systèmes.

// reglagesSSH sont les valeurs effectives de sshd.
type reglagesSSH struct {
	valeurs map[string]string // hors de tout bloc Match, clés en minuscules
	ports   []string
	// assouplis sont les valeurs qu'un bloc Match change pour une partie des
	// connexions, avec sa condition.
	assouplis []regleMatch
	// illisibles sont les fichiers inclus qui n'ont pas pu être lus. Ce qu'ils
	// règlent est inconnu.
	illisibles []string
}

type regleMatch struct{ condition, cle, valeur string }

// defautsSSH sont les valeurs d'OpenSSH quand rien n'est écrit.
var defautsSSH = map[string]string{
	"permitrootlogin": "prohibit-password", "passwordauthentication": "yes",
	"kbdinteractiveauthentication": "yes", "permitemptypasswords": "no",
	"x11forwarding": "no", "usepam": "no", "authenticationmethods": "any",
}

func (r reglagesSSH) valeur(cle string) string {
	if v, ok := r.valeurs[cle]; ok {
		return v
	}
	return defautsSSH[cle]
}

// lireSSHDT lit la sortie de sshd -T, qui donne les valeurs effectives hors des
// blocs Match. Le booléen est faux quand la sortie n'a pas cette forme.
func lireSSHDT(sortie string) (reglagesSSH, bool) {
	r := reglagesSSH{valeurs: map[string]string{}}
	for _, l := range strings.Split(sortie, "\n") {
		cle, valeur, ok := strings.Cut(strings.ToLower(strings.TrimSpace(l)), " ")
		if !ok {
			continue
		}
		if cle == "port" {
			r.ports = append(r.ports, valeur)
			continue
		}
		if _, vu := r.valeurs[cle]; !vu {
			r.valeurs[cle] = strings.TrimSpace(valeur)
		}
	}
	_, root := r.valeurs["permitrootlogin"]
	_, mdp := r.valeurs["passwordauthentication"]
	return r, root && mdp
}

// fichiersSSH donne à l'analyseur accès aux fichiers. Le passer en paramètre
// permet de tester les règles sans serveur.
type fichiersSSH struct {
	lire     func(string) (string, error)
	chercher func(motif string) []string
}

const profondeurInclude = 16 // la limite d'OpenSSH

// analyserSSHD lit sshd_config. sshd retient la première valeur rencontrée, suit
// les Include là où ils sont écrits, et n'applique un bloc Match qu'aux
// connexions qu'il vise.
func analyserSSHD(chemin string, f fichiersSSH) (reglagesSSH, error) {
	r := reglagesSSH{valeurs: map[string]string{}}
	texte, err := f.lire(chemin)
	if err != nil {
		return r, err
	}
	r.parcourir(texte, path.Dir(chemin), "", f, 0)
	return r, nil
}

func (r *reglagesSSH) parcourir(texte, dossier, condition string, f fichiersSSH, profondeur int) {
	for _, l := range strings.Split(texte, "\n") {
		cle, reste := directiveSSH(l)
		switch cle {
		case "":
		case "match":
			condition = reste
			if strings.EqualFold(reste, "all") {
				condition = "all"
			}
		case "include":
			for _, motif := range motsDe(reste) {
				if !strings.HasPrefix(motif, "/") {
					motif = dossier + "/" + motif
				}
				fichiers := f.chercher(motif)
				sort.Strings(fichiers)
				for _, inclus := range fichiers {
					contenu, err := f.lire(inclus)
					if err != nil || profondeur >= profondeurInclude {
						r.illisibles = append(r.illisibles, inclus)
						continue
					}
					// Un Match ouvert dans un fichier inclus s'arrête avec lui.
					r.parcourir(contenu, dossier, condition, f, profondeur+1)
				}
			}
		case "port":
			if condition == "" {
				r.ports = append(r.ports, reste)
			}
		default:
			valeur := strings.ToLower(strings.Join(motsDe(reste), " "))
			if cle == "challengeresponseauthentication" {
				cle = "kbdinteractiveauthentication"
			}
			if condition == "" {
				if _, vu := r.valeurs[cle]; !vu {
					r.valeurs[cle] = valeur
				}
			} else {
				r.assouplis = append(r.assouplis, regleMatch{condition, cle, valeur})
			}
		}
	}
}

// directiveSSH sépare le mot-clé de sa valeur, écrits avec une espace ou un =.
func directiveSSH(l string) (cle, reste string) {
	l = strings.TrimSpace(l)
	if l == "" || strings.HasPrefix(l, "#") {
		return "", ""
	}
	i := strings.IndexAny(l, " \t=")
	if i < 0 {
		return "", ""
	}
	reste = strings.TrimSpace(l[i:])
	reste = strings.TrimSpace(strings.TrimPrefix(reste, "="))
	if j := strings.Index(reste, " #"); j >= 0 {
		reste = strings.TrimSpace(reste[:j])
	}
	return strings.ToLower(l[:i]), reste
}

// motDePasseSuffit dit si un mot de passe seul ouvre une session. PAM en demande
// un aussi par la voie interactive, que PasswordAuthentication ne ferme pas.
func motDePasseSuffit(valeur func(string) string) bool {
	direct := valeur("passwordauthentication") == "yes"
	interactif := valeur("kbdinteractiveauthentication") == "yes" && valeur("usepam") == "yes"
	if !direct && !interactif {
		return false
	}
	methodes := valeur("authenticationmethods")
	if methodes == "any" || methodes == "" {
		return true
	}
	for _, liste := range strings.Fields(methodes) {
		seul := true
		for _, m := range strings.Split(liste, ",") {
			m, _, _ = strings.Cut(m, ":")
			seul = seul && (m == "password" && direct || m == "keyboard-interactive" && interactif)
		}
		if seul {
			return true
		}
	}
	return false
}

// jugerSSH juge les valeurs effectives. expose dit si le service est joignable:
// un réglage faible sur un service arrêté n'est pas une exposition.
func jugerSSH(r reglagesSSH, expose bool) []model.Finding {
	var out []model.Finding
	ajouter := func(id, titre string, sev model.Severity, detail, remede string) {
		if !expose {
			out = append(out, info(id, "ssh", titre+" (sshd à l'arrêt)",
				detail+" Le service n'est pas joignable actuellement, ce n'est donc pas une exposition active. "+remede))
			return
		}
		out = append(out, fail(id, "ssh", titre, sev, detail, remede))
	}

	// Les conditions des blocs Match ne s'évaluent pas sans connexion. Chacune
	// est donc jugée à part, par-dessus les valeurs générales.
	type vue struct {
		condition string
		valeur    func(string) string
	}
	vues := []vue{{"", r.valeur}}
	parCondition := map[string]map[string]string{}
	var conditions []string
	for _, a := range r.assouplis {
		if parCondition[a.condition] == nil {
			parCondition[a.condition] = map[string]string{}
			conditions = append(conditions, a.condition)
		}
		if _, vu := parCondition[a.condition][a.cle]; !vu {
			parCondition[a.condition][a.cle] = a.valeur
		}
	}
	for _, c := range conditions {
		vues = append(vues, vue{c, func(cle string) string {
			if v, ok := parCondition[c][cle]; ok {
				return v
			}
			return r.valeur(cle)
		}})
	}

	vus := map[string]bool{}
	for _, v := range vues {
		pour, detail := "", ""
		if v.condition != "" && v.condition != "all" {
			pour = " pour une partie des connexions"
			detail = " Le bloc concerné est Match " + trunc(v.condition, 120) + "."
		}
		une := func(id, titre string, sev model.Severity, texte, remede string) {
			if !vus[id] {
				vus[id] = true
				ajouter(id, titre+pour, sev, texte+detail, remede)
			}
		}
		mdp := motDePasseSuffit(v.valeur)
		if v.valeur("permitrootlogin") == "yes" {
			if mdp {
				une("SSH-ROOT", "SSH autorise la connexion root par mot de passe", model.SevHigh,
					"PermitRootLogin yes laisse attaquer root directement, sans trace de qui s'est élevé.",
					"Poser PermitRootLogin prohibit-password, ou no.")
			} else {
				une("SSH-ROOT", "SSH autorise la connexion root", model.SevLow,
					"PermitRootLogin yes. Le mot de passe est refusé, il faut donc une clé, mais rien ne dit qui s'est connecté.",
					"Poser PermitRootLogin no, et passer par un compte nominatif.")
			}
		}
		if mdp {
			texte := "PasswordAuthentication est actif, par réglage ou par défaut. Un mot de passe se devine à grande échelle, une clé non."
			if v.valeur("passwordauthentication") != "yes" {
				texte = "PasswordAuthentication est coupé, mais KbdInteractiveAuthentication reste actif avec PAM et demande lui aussi un mot de passe."
			}
			une("SSH-PWAUTH", "Authentification SSH par mot de passe activée", model.SevMedium, texte,
				"Préférer les clés, en posant PasswordAuthentication no et KbdInteractiveAuthentication no.")
			if v.valeur("permitemptypasswords") == "yes" {
				une("SSH-EMPTYPW", "SSH autorise les mots de passe vides", model.SevCritical,
					"PermitEmptyPasswords yes. Tout compte sans mot de passe devient un point d'entrée distant.",
					"Poser PermitEmptyPasswords no.")
			}
		}
		if v.valeur("x11forwarding") == "yes" {
			une("SSH-X11", "Redirection X11 activée dans SSH", model.SevLow,
				"X11Forwarding yes.", "Désactiver sauf besoin avéré.")
		}
	}

	if len(r.illisibles) > 0 {
		out = append(out, nonEvalue("SSH-PARTIEL", "ssh", "Configuration SSH lue en partie",
			"Des fichiers inclus n'ont pas pu être lus, et peuvent changer ce qui précède. Relancer avec les droits d'administration. "+
				trunc(strings.Join(r.illisibles, ", "), 200)))
	} else if len(out) == 0 {
		out = append(out, pass("SSH-OK", "ssh", "La configuration effective de sshd satisfait les contrôles de durcissement"))
	}
	return out
}
