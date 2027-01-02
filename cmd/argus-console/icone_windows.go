// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package main

import (
	"context"
	"syscall"
	"unsafe"
)

// Wails donne à la fenêtre une seule icône, en 32 pixels et au titre de la
// petite. Windows la réduit pour la barre de titre et l'étire pour la barre des
// tâches, d'où un dessin flou. Les ressources contiennent pourtant chaque taille
// dessinée au pixel, il suffit de demander les bonnes.

var (
	dllUser32        = syscall.NewLazyDLL("user32.dll")
	enumWindows      = dllUser32.NewProc("EnumWindows")
	processusDe      = dllUser32.NewProc("GetWindowThreadProcessId")
	classeDe         = dllUser32.NewProc("GetClassNameW")
	resolutionDe     = dllUser32.NewProc("GetDpiForWindow")
	chargerImage     = dllUser32.NewProc("LoadImageW")
	envoyerMessage   = dllUser32.NewProc("SendMessageW")
	dllKernel32      = syscall.NewLazyDLL("kernel32.dll")
	poigneeDuModule  = dllKernel32.NewProc("GetModuleHandleW")
	processusEnCours = dllKernel32.NewProc("GetCurrentProcessId")
)

const (
	ressourceIcone = 3 // le « #3 » de winres.json
	classeFenetre  = "wailsWindow"
	imageIcone     = 1      // IMAGE_ICON
	poserIcone     = 0x0080 // WM_SETICON

	petiteIcone = 0 // ICON_SMALL, barre de titre
	grandeIcone = 1 // ICON_BIG, barre des tâches

	coteTitre  = 16 // à 100 %
	coteTaches = 24 // à 100 %, sous Windows 11
)

// cotePourResolution traduit une taille à 100 % en pixels de l'écran.
func cotePourResolution(cote, ppp uintptr) uintptr { return (cote*ppp + 48) / 96 }

// fenetrePrincipale retrouve la fenêtre de Wails, qui n'en donne pas la poignée.
func fenetrePrincipale() uintptr {
	var trouvee uintptr
	soi, _, _ := processusEnCours.Call()
	rappel := syscall.NewCallback(func(h, _ uintptr) uintptr {
		var pid uint32
		processusDe.Call(h, uintptr(unsafe.Pointer(&pid)))
		if uintptr(pid) != soi {
			return 1
		}
		var nom [64]uint16
		classeDe.Call(h, uintptr(unsafe.Pointer(&nom[0])), uintptr(len(nom)))
		if syscall.UTF16ToString(nom[:]) != classeFenetre {
			return 1
		}
		trouvee = h
		return 0
	})
	enumWindows.Call(rappel, 0)
	return trouvee
}

// poserIcones donne à chaque usage une icône à sa taille exacte. Un échec laisse
// l'icône de Wails, ce qui n'empêche rien. Elle s'appelle quand la page est
// prête, donc quand la fenêtre existe. Une fenêtre déplacée ensuite vers un écran
// d'une autre échelle garde ces tailles, et Windows les redimensionne.
func poserIcones(context.Context) {
	fenetre := fenetrePrincipale()
	if fenetre == 0 || resolutionDe.Find() != nil {
		return
	}
	ppp, _, _ := resolutionDe.Call(fenetre)
	module, _, _ := poigneeDuModule.Call(0)
	if ppp == 0 || module == 0 {
		return
	}
	for usage, cote := range map[uintptr]uintptr{petiteIcone: coteTitre, grandeIcone: coteTaches} {
		c := cotePourResolution(cote, ppp)
		if icone, _, _ := chargerImage.Call(module, ressourceIcone, imageIcone, c, c, 0); icone != 0 {
			envoyerMessage.Call(fenetre, poserIcone, usage, icone)
		}
	}
}
