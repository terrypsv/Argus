// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

// Package fichier écrit les fichiers d'Argus.
//
// Une analyse tourne souvent en administrateur et écrit dans un dossier qu'un
// compte ordinaire contrôle. Un lien posé là d'avance faisait écraser n'importe
// quel fichier du système. Ici, une écriture privilégiée ne traverse que les
// liens du système, un fichier n'est jamais à moitié écrit, et un rapport n'est
// lisible que par son propriétaire.
package fichier

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Options dit comment écrire.
type Options struct {
	Mode fs.FileMode
	// CreerDossier crée les dossiers manquants, réservés à leur propriétaire.
	CreerDossier bool
	// Rendre donne le fichier au compte qui a lancé sudo, s'il écrit chez lui. À
	// réserver aux rapports: une référence d'intégrité rendue à un compte
	// ordinaire serait modifiable par lui.
	Rendre bool
}

// Rapport est le réglage d'un rapport, qui liste les faiblesses de la machine. Un
// dossier manquant y est une erreur, une faute de frappe dans un chemin doit se
// voir.
var Rapport = Options{Mode: 0o600, Rendre: true}

// RapportEnDossier crée en plus le dossier, que l'utilisateur a demandé.
var RapportEnDossier = Options{Mode: 0o600, Rendre: true, CreerDossier: true}

const liensMax = 40

// Ecrire remplace le fichier désigné par ce que rend ecrire. En cas d'échec, le
// fichier d'avant reste tel quel.
func Ecrire(chemin string, opt Options, ecrire func(io.Writer) error) error {
	if estPeripherique(chemin) {
		return versPeripherique(chemin, ecrire)
	}
	abs, err := filepath.Abs(chemin)
	if err != nil {
		return err
	}
	if !Privilegie() {
		// Un utilisateur peut avoir fait de son rapport un lien, chez lui c'est son
		// choix. Le renommage remplacerait ce lien, on écrit donc là où il mène.
		if cible, err := filepath.EvalSymlinks(abs); err == nil {
			abs = cible
		}
	}
	dossier, err := ouvrirDossier(filepath.Dir(abs), opt)
	if err != nil {
		return err
	}
	defer dossier.Close()

	nom := filepath.Base(abs)
	switch fi, err := dossier.Lstat(nom); {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return err
	case estLien(fi, abs):
		return fmt.Errorf("%s est un lien, une analyse privilégiée n'écrit pas à travers", abs)
	case !fi.Mode().IsRegular():
		return fmt.Errorf("%s existe et n'est pas un fichier", abs)
	}
	return remplacer(dossier, nom, opt, ecrire)
}

func remplacer(dossier *os.Root, nom string, opt Options, ecrire func(io.Writer) error) (err error) {
	var alea [8]byte
	if _, err := rand.Read(alea[:]); err != nil {
		return err
	}
	// O_EXCL refuse un fichier ou un lien qui aurait déjà ce nom.
	temporaire := ".argus-" + hex.EncodeToString(alea[:]) + ".tmp"
	f, err := dossier.OpenFile(temporaire, os.O_WRONLY|os.O_CREATE|os.O_EXCL, opt.Mode)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = dossier.Remove(temporaire)
		}
	}()

	tampon := bufio.NewWriter(f)
	err = errors.Join(ecrire(tampon), tampon.Flush())
	if err == nil && opt.Rendre {
		err = rendre(dossier, f)
	}
	if err == nil {
		err = f.Sync()
	}
	// Un disque plein peut ne se dire qu'à la fermeture.
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	return dossier.Rename(temporaire, nom)
}

// versPeripherique écrit directement: remplacer /dev/stdout par un rapport
// abîmerait le système.
func versPeripherique(chemin string, ecrire func(io.Writer) error) error {
	f, err := os.OpenFile(chemin, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	tampon := bufio.NewWriter(f)
	return errors.Join(ecrire(tampon), tampon.Flush(), f.Close())
}

// ouvrirDossier ouvre un dossier en le parcourant depuis la racine, composant
// par composant, quand l'écriture est privilégiée. Chaque étape vérifie que ce
// qui est ouvert est bien ce qui a été examiné, pour qu'un échange entre les deux
// ne serve à rien.
func ouvrirDossier(chemin string, opt Options) (*os.Root, error) {
	if !Privilegie() {
		if opt.CreerDossier {
			if err := os.MkdirAll(chemin, 0o700); err != nil {
				return nil, err
			}
		}
		return os.OpenRoot(chemin)
	}
	for range liensMax {
		dossier, suite, err := parcourir(chemin, opt)
		if err != nil || dossier != nil {
			return dossier, err
		}
		chemin = suite // un lien du système, on repart de sa cible
	}
	return nil, fmt.Errorf("%s traverse trop de liens", chemin)
}

func parcourir(chemin string, opt Options) (dossier *os.Root, suite string, err error) {
	racine := filepath.VolumeName(chemin) + string(filepath.Separator)
	courant, err := os.OpenRoot(racine)
	if err != nil {
		return nil, "", err
	}
	defer func() {
		if dossier == nil {
			_ = courant.Close()
		}
	}()

	ici := racine
	reste := strings.FieldsFunc(strings.TrimPrefix(chemin, racine), func(r rune) bool { return r == filepath.Separator })
	for i, nom := range reste {
		la := filepath.Join(ici, nom)
		fi, err := courant.Lstat(nom)
		if errors.Is(err, fs.ErrNotExist) && opt.CreerDossier {
			if err := courant.Mkdir(nom, 0o700); err != nil {
				return nil, "", err
			}
			if opt.Rendre {
				if err := rendreDossier(courant, nom); err != nil {
					return nil, "", err
				}
			}
			fi, err = courant.Lstat(nom)
		}
		if err != nil {
			return nil, "", err
		}
		if estLien(fi, la) {
			if !lienDuSysteme(fi) {
				return nil, "", fmt.Errorf("%s est un lien, une analyse privilégiée n'écrit pas à travers. Donnez le vrai chemin", la)
			}
			cible, err := os.Readlink(la)
			if err != nil {
				return nil, "", err
			}
			if !filepath.IsAbs(cible) {
				cible = filepath.Join(ici, cible)
			}
			return nil, filepath.Join(append([]string{cible}, reste[i+1:]...)...), nil
		}
		if !fi.IsDir() {
			return nil, "", fmt.Errorf("%s n'est pas un dossier", la)
		}
		enfant, err := courant.OpenRoot(nom)
		if err != nil {
			return nil, "", err
		}
		ouvert, err := enfant.Stat(".")
		if err != nil || !os.SameFile(fi, ouvert) {
			_ = enfant.Close()
			return nil, "", fmt.Errorf("%s a changé pendant l'écriture", la)
		}
		_ = courant.Close()
		courant, ici = enfant, la
	}
	return courant, "", nil
}

// estLien reconnaît un lien symbolique et, sous Windows, une jonction. Un dossier
// synchronisé porte aussi une marque particulière, sans mener ailleurs: la lecture
// de la cible fait la différence.
func estLien(fi fs.FileInfo, chemin string) bool {
	if fi.Mode()&fs.ModeSymlink != 0 {
		return true
	}
	if fi.Mode()&fs.ModeIrregular == 0 {
		return false
	}
	_, err := os.Readlink(chemin)
	return err == nil
}
