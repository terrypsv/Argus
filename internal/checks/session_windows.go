// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package checks

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/terrypsv/Argus/internal/outil"
)

// Une analyse pose une douzaine de questions à PowerShell. Lancer un processus
// pour chacune prenait l'essentiel du temps, puisque chacun redémarre .NET et
// recharge ses modules. Un seul processus répond désormais à toutes.
//
// Une question est une ligne en Base64 sur l'entrée, une réponse une ligne en
// Base64 sur la sortie. Rien de ce que la machine contient ne peut donc imiter
// la fin d'une réponse ni en ajouter une.

// boucleSession tourne dans PowerShell jusqu'à la fermeture de son entrée. Le
// moindre échec d'une lecture la fait répondre 1 avec le message, jamais une
// sortie partielle.
//
// Les modules sont nommés d'avance. Sinon, la première commande fait inventorier
// tous ceux du système, ce qui a pris jusqu'à trente-cinq secondes sur une
// machine dont le cache de PowerShell est vide, et la lecture passait pour
// impossible.
const boucleSession = `$ErrorActionPreference='Stop'
foreach ($m in 'Management','Utility','Security','LocalAccounts') { Import-Module "Microsoft.PowerShell.$m" -ErrorAction SilentlyContinue }
Import-Module CimCmdlets -ErrorAction SilentlyContinue
$sortie=[Console]::OpenStandardOutput()
while ($null -ne ($question=[Console]::In.ReadLine())) {
  $code='0'
  try {
    $script=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($question))
    $texte=[string]::Join([string][char]10, @(& ([scriptblock]::Create($script)) | ForEach-Object { "$_" }))
  } catch { $code='1'; $texte="$($_.Exception.Message)" }
  $ligne='ARGUS '+$code+' '+[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($texte))+[char]10
  $octets=[Text.Encoding]::ASCII.GetBytes($ligne)
  $sortie.Write($octets,0,$octets.Length); $sortie.Flush()
}`

// delaiDemarrage borne l'attente de la première réponse. Un PowerShell bridé par
// une stratégie d'entreprise refuse la boucle et rend la main aussitôt, le délai
// ne sert qu'à une machine très lente.
const delaiDemarrage = 60 * time.Second

type reponse struct {
	texte string
	err   error
}

// session est un PowerShell en attente de questions.
type session struct {
	cmd      *exec.Cmd
	arreter  context.CancelFunc
	entree   io.WriteCloser
	reponses chan reponse
}

func ouvrirSession() (*session, error) {
	ctx, arreter := context.WithCancel(context.Background())
	// InputFormat None: sans lui, PowerShell lit lui-même l'entrée.
	cmd, err := outil.Commande(ctx, "powershell",
		"-NoProfile", "-NonInteractive", "-InputFormat", "None", "-Command", boucleSession)
	if err != nil {
		arreter()
		return nil, err
	}
	entree, err := cmd.StdinPipe()
	if err != nil {
		arreter()
		return nil, err
	}
	sortie, err := cmd.StdoutPipe()
	if err != nil {
		arreter()
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		arreter()
		return nil, err
	}
	s := &session{cmd: cmd, arreter: arreter, entree: entree, reponses: make(chan reponse, 1)}
	go s.lire(sortie)

	if texte, err := s.demander(delaiDemarrage, "'pret'"); err != nil || texte != "pret" {
		s.tuer()
		return nil, fmt.Errorf("la session PowerShell n'a pas répondu: %w", errors.Join(err, errReponse))
	}
	return s, nil
}

var errReponse = errors.New("réponse inattendue")

// lire décode les réponses. Une ligne qui n'en est pas une vient d'un module
// bavard, elle est ignorée.
func (s *session) lire(sortie io.Reader) {
	defer close(s.reponses)
	r := bufio.NewReader(sortie)
	for {
		ligne, err := r.ReadString('\n')
		if err != nil {
			return
		}
		if rep, ok := decoderReponse(ligne); ok {
			s.reponses <- rep
		}
	}
}

func decoderReponse(ligne string) (reponse, bool) {
	champs := strings.Split(strings.TrimRight(ligne, "\r\n"), " ")
	if len(champs) != 3 || champs[0] != "ARGUS" {
		return reponse{}, false
	}
	brut, err := base64.StdEncoding.DecodeString(champs[2])
	if err != nil {
		return reponse{}, false
	}
	texte := strings.TrimSpace(string(brut))
	if champs[1] != "0" {
		return reponse{err: errors.New(texte)}, true
	}
	return reponse{texte: texte}, true
}

// errSession signale que la session est perdue, par opposition à une lecture
// que Windows a refusée.
var errSession = errors.New("la session PowerShell s'est arrêtée")

func (s *session) demander(delai time.Duration, script string) (string, error) {
	question := base64.StdEncoding.EncodeToString([]byte(script)) + "\n"
	if _, err := io.WriteString(s.entree, question); err != nil {
		return "", errSession
	}
	minuterie := time.NewTimer(delai)
	defer minuterie.Stop()
	select {
	case rep, ouverte := <-s.reponses:
		if !ouverte {
			return "", errSession
		}
		return rep.texte, rep.err
	case <-minuterie.C:
		return "", fmt.Errorf("%w: aucune réponse en %s", errSession, delai)
	}
}

// tuer arrête le processus sans attendre. Une réponse tardive serait prise pour
// celle de la question suivante: une session en retard ne resert jamais.
func (s *session) tuer() {
	s.arreter()
	_ = s.entree.Close()
	go func() {
		for range s.reponses {
			// Vider, pour que la lecture se termine.
		}
		_ = s.cmd.Wait()
	}()
}

// powershellPartage garde la session d'une analyse. impossible retient qu'elle
// ne s'ouvre pas sur cette machine, pour ne pas payer l'essai à chaque lecture.
var powershellPartage struct {
	sync.Mutex
	session    *session
	impossible bool
}

// interroger pose une question à la session, ouverte au premier appel. Quand
// elle ne peut pas servir, un PowerShell est lancé pour cette seule question,
// comme avant.
func interroger(delai time.Duration, script string) (string, error) {
	p := &powershellPartage
	p.Lock()
	defer p.Unlock()

	if p.session == nil && !p.impossible {
		s, err := ouvrirSession()
		p.session, p.impossible = s, err != nil
	}
	if p.session == nil {
		return psSeul(delai, script)
	}
	texte, err := p.session.demander(delai, script)
	if errors.Is(err, errSession) {
		p.session.tuer()
		p.session = nil
	}
	return texte, err
}

// Terminer ferme la session PowerShell d'une analyse. L'appeler sans session
// ouverte ne fait rien, et une lecture suivante en ouvrirait une autre.
func Terminer() {
	p := &powershellPartage
	p.Lock()
	defer p.Unlock()
	if p.session == nil {
		return
	}
	s := p.session
	p.session = nil
	// L'entrée fermée, la boucle se termine d'elle-même.
	_ = s.entree.Close()
	fini := make(chan struct{})
	go func() {
		for range s.reponses {
			// Rien à lire, mais la sortie doit être vidée.
		}
		_ = s.cmd.Wait()
		close(fini)
	}()
	select {
	case <-fini:
	case <-time.After(2 * time.Second):
	}
	s.arreter()
}

// psSeul lance un PowerShell pour une seule question. La sortie est en UTF-8,
// sans quoi un nom accentué arriverait abîmé dans le rapport.
func psSeul(delai time.Duration, script string) (string, error) {
	const entete = "$ErrorActionPreference='Stop'; try { [Console]::OutputEncoding = New-Object Text.UTF8Encoding $false } catch {}; "
	return runCmd(delai, "powershell", "-NoProfile", "-NonInteractive", "-Command", entete+script)
}
