// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package model

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Visible remplace ce qui agirait sur l'affichage par son écriture visible.
//
// Un rapport cite des noms choisis par la machine analysée, donc par celui qui
// l'a compromise. Un fichier nommé avec des séquences de terminal effaçait
// l'écran de l'administrateur, et un saut de ligne ajoutait une fausse ligne.
// Le texte reste lisible et complet: le voir écrit "\x1b[2J" est un indice.
func Visible(s string) string {
	if !strings.ContainsFunc(s, agitSurAffichage) && utf8.ValidString(s) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && n == 1:
			fmt.Fprintf(&b, `\x%02x`, s[i])
		case r == '\t':
			b.WriteByte(' ') // courant dans les lignes de configuration citées
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case agitSurAffichage(r) && r <= 0xff:
			fmt.Fprintf(&b, `\x%02x`, r)
		case agitSurAffichage(r):
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			b.WriteRune(r)
		}
		i += n
	}
	return b.String()
}

// agitSurAffichage reconnaît les caractères de contrôle, C0 et C1, les
// séparateurs de ligne Unicode, et les marques qui inversent le sens de
// lecture, dont on se sert pour déguiser une extension de fichier.
func agitSurAffichage(r rune) bool {
	switch {
	case unicode.IsControl(r):
		return true
	case r == 0x061c, r == 0x200e, r == 0x200f, r == 0x2028, r == 0x2029:
		return true
	}
	return r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069
}

// Neutraliser rend visibles tous les textes d'un rapport. Elle s'applique à la
// fin d'une analyse et à la relecture d'un rapport, qui a pu être fabriqué,
// pour qu'aucune sortie n'ait à y penser.
func (r *Report) Neutraliser() {
	for _, p := range []*string{
		&r.Tool, &r.Version, &r.Author, &r.Repository, &r.Grade, &r.Verdict, &r.Profile,
		&r.Host.Hostname, &r.Host.OS, &r.Host.Arch, &r.Host.Kernel, &r.Host.Platform,
		&r.Hardening.Grade, &r.Hardening.RawGrade, &r.Integrity.Grade, &r.Integrity.RawGrade,
	} {
		*p = Visible(*p)
	}
	for i := range r.Warnings {
		r.Warnings[i] = Visible(r.Warnings[i])
	}
	for i := range r.Findings {
		f := &r.Findings[i]
		for _, p := range []*string{
			&f.ID, &f.Category, &f.Title, &f.Detail, &f.Remediation, &f.Err, &f.Accepted, &f.Superseded,
		} {
			*p = Visible(*p)
		}
		for j := range f.Evidence {
			f.Evidence[j] = Visible(f.Evidence[j])
		}
		for j := range f.Uncovered {
			f.Uncovered[j] = Visible(f.Uncovered[j])
		}
		for j := range f.References {
			ref := &f.References[j]
			ref.Framework, ref.ID, ref.Title = Framework(Visible(string(ref.Framework))), Visible(ref.ID), Visible(ref.Title)
		}
	}
}
