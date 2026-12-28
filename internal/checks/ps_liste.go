// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package checks

import (
	"encoding/base64"
	"strings"
)

// psListe rend l'expression PowerShell d'une liste de textes.
//
// Ces textes viennent de la machine analysée. Ils sont encodés, jamais écrits
// dans le script: PowerShell accepte plusieurs apostrophes, et doubler l'une
// d'elles laissait un chemin sortir de sa chaîne. L'encodage n'emploie que des
// lettres, des chiffres et trois signes sans effet entre apostrophes. Le zéro
// sert de séparateur, aucun chemin ne peut en contenir.
func psListe(textes []string) string {
	brut := base64.StdEncoding.EncodeToString([]byte(strings.Join(textes, "\x00")))
	return "([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" + brut + "')) -split [char]0)"
}
