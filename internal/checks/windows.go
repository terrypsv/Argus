//go:build windows

package checks

import (
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/terrypsv/Argus/internal/engine"
	"github.com/terrypsv/Argus/internal/model"
)

func osChecks() []check {
	return []check{
		{Name: "privilege", Category: "system", Fn: winPrivilege},
		{Name: "defender", Category: "antivirus", Fn: winDefender},
		{Name: "firewall", Category: "network", Fn: winFirewall},
		{Name: "uac", Category: "hardening", Fn: winUAC},
		{Name: "smb1", Category: "hardening", Fn: winSMB1},
		{Name: "rdp", Category: "network", Fn: winRDP},
		{Name: "bitlocker", Category: "disk", Fn: winBitLocker},
		{Name: "disk-usage", Category: "disk", Fn: diskUsageCheck},
		{Name: "listening-ports", Category: "network", Fn: winPorts},
		{Name: "startup", Category: "persistence", Fn: winStartup},
		{Name: "scheduled-tasks", Category: "persistence", Fn: winTasks},
		{Name: "local-admins", Category: "accounts", Fn: winAdmins},
		{Name: "root-certificates", Category: "certificates", Fn: certStoreCheck},
	}
}

// DefaultCriticalPaths are hashed by `argus baseline` on Windows.
func DefaultCriticalPaths() []string {
	return []string{
		`C:\Windows\System32\cmd.exe`,
		`C:\Windows\System32\svchost.exe`,
		`C:\Windows\System32\lsass.exe`,
		`C:\Windows\System32\services.exe`,
		`C:\Windows\System32\winlogon.exe`,
		`C:\Windows\System32\kernel32.dll`,
		`C:\Windows\System32\drivers\etc\hosts`,
		`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
		`C:\Windows\explorer.exe`,
	}
}

// psCmd et psTypee posent une question à la session PowerShell de l'analyse.
// Toute erreur interrompt la lecture et remonte.
func psCmd(script string) (string, error) { return interroger(30*time.Second, script) }

func psTypee(delai time.Duration, script string) (string, error) { return interroger(delai, script) }

// psDirecte interroge Windows sans charger de module, ce qui prend de deux à
// cinq secondes par contrôle. La forme par module reste le repli: une lecture
// plus rapide ne vaut rien si elle répond moins souvent.
func psDirecte(delai time.Duration, l lecture) (string, error) {
	out, err := psTypee(delai, l.directe)
	if err != nil || out == "" {
		return psTypee(delai, l.module)
	}
	return out, nil
}

// lecture porte les deux formes d'une même question. Un test vérifie sur une
// machine réelle qu'elles répondent la même chose.
type lecture struct{ directe, module string }

// ligneTache rend une action par ligne, "tâche<TAB>programme<TAB>arguments".
// Seules les actions qui lancent un programme sont lues. Les autres activent un
// composant COM déjà enregistré et n'ont pas de ligne de commande.
const ligneTache = ` | ForEach-Object { $t = $_; foreach ($a in $t.Actions) { if ($a.Execute) { (@("$($t.TaskPath)$($t.TaskName)", $a.Execute, $a.Arguments) | ForEach-Object { "$_" -replace '[\x00-\x1f]', ' ' }) -join [char]9 } } }`

var (
	lectureDefender = lecture{
		directe: `Get-CimInstance -Namespace root/Microsoft/Windows/Defender -ClassName MSFT_MpComputerStatus | ForEach-Object { "$($_.RealTimeProtectionEnabled)|$($_.AntivirusEnabled)|$($_.AntivirusSignatureAge)" }`,
		module:  `Get-MpComputerStatus | ForEach-Object { "$($_.RealTimeProtectionEnabled)|$($_.AntivirusEnabled)|$($_.AntivirusSignatureAge)" }`,
	}
	// ActiveStore rend l'état appliqué, stratégies de groupe comprises. L'objet
	// COM HNetCfg.FwPolicy2, plus simple, les ignore.
	lectureParefeu = lecture{
		directe: `$o = New-Object Microsoft.Management.Infrastructure.Options.CimOperationOptions; $o.SetCustomOption('PolicyStore', 'ActiveStore', $false); (New-CimSession).EnumerateInstances('root/StandardCimv2', 'MSFT_NetFirewallProfile', $o) | ForEach-Object { "$(($_.InstanceID -split '\|')[-1])|$([int]$_.Enabled)" }`,
		module:  `Get-NetFirewallProfile -PolicyStore ActiveStore | ForEach-Object { "$($_.Name)|$([int]$_.Enabled)" }`,
	}
	lectureSMB1 = lecture{
		directe: `(Invoke-CimMethod -Namespace root/Microsoft/Windows/SMB -ClassName MSFT_SmbServerConfiguration -MethodName GetConfiguration).Output.EnableSMB1Protocol`,
		module:  `(Get-SmbServerConfiguration).EnableSMB1Protocol`,
	}
	// L'état 2 est l'écoute.
	lecturePorts = lecture{
		directe: `Get-CimInstance -Namespace root/StandardCimv2 -ClassName MSFT_NetTCPConnection -Filter 'State=2' | ForEach-Object { "$($_.LocalAddress)|$($_.LocalPort)" }`,
		module:  `Get-NetTCPConnection -State Listen | ForEach-Object { "$($_.LocalAddress)|$($_.LocalPort)" }`,
	}
	lectureTaches = lecture{
		directe: `Get-CimInstance -Namespace root/Microsoft/Windows/TaskScheduler -ClassName MSFT_ScheduledTask` + ligneTache,
		module:  `Get-ScheduledTask` + ligneTache,
	}
)

func lower(s string) string { return strings.ToLower(s) }

// eleve dit si l'analyse a les droits d'administration, d'après le niveau
// d'intégrité du processus, élevé ou système. Une tâche lancée par le système
// porte le second.
var eleve = sync.OnceValue(func() bool {
	out, _ := runCmd(10*time.Second, "whoami", "/groups")
	return containsAny(out, "S-1-16-12288", "S-1-16-16384")
})

func winPrivilege(ctx *engine.Context) []model.Finding {
	if eleve() {
		return []model.Finding{info("PRIV-ADMIN", "system", "Exécution avec privilèges élevés", "Couverture complète des contrôles.")}
	}
	return []model.Finding{info("PRIV-USER", "system", "Exécution sans privilèges administrateur",
		"Certains contrôles seront limités, dont BitLocker et une partie du registre. Relancer depuis un PowerShell élevé.")}
}

// registeredAV returns the third-party antivirus products registered with the
// Windows Security Center, excluding Defender itself. Windows automatically
// switches Defender to passive mode when another AV registers, so its
// real-time protection being off is expected, not a finding.
func registeredAV() []string {
	out, err := psCmd(`Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction SilentlyContinue | ForEach-Object { $_.displayName }`)
	if err != nil {
		return nil
	}
	var products []string
	for _, l := range strings.Split(out, "\n") {
		name := strings.TrimSpace(l)
		if name == "" || strings.Contains(lower(name), "windows defender") ||
			strings.Contains(lower(name), "microsoft defender") {
			continue
		}
		products = append(products, name)
	}
	return products
}

func winDefender(ctx *engine.Context) []model.Finding {
	thirdParty := registeredAV()

	out, err := psDirecte(30*time.Second, lectureDefender)
	if err != nil || out == "" {
		if len(thirdParty) > 0 {
			return []model.Finding{info("AV-THIRDPARTY", "antivirus",
				"Protection assurée par un antivirus tiers",
				"Microsoft Defender n'a pas pu être interrogé, ce qui est normal lorsqu'un autre produit assure la protection en temps réel.",
				thirdParty...)}
		}
		return []model.Finding{nonEvalue("AV-UNKNOWN", "antivirus",
			"Microsoft Defender n'a pas pu être interrogé",
			"La commande demande peut-être des privilèges élevés.")}
	}
	parts := strings.Split(out, "|")
	var findings []model.Finding

	rtpOff := len(parts) >= 1 && lower(strings.TrimSpace(parts[0])) == "false"
	switch {
	case rtpOff && len(thirdParty) > 0:
		findings = append(findings, info("AV-THIRDPARTY", "antivirus",
			"Defender est en veille, un antivirus tiers est actif",
			"Windows désactive la protection en temps réel de Defender dès qu'un autre antivirus s'enregistre auprès du centre de sécurité. Vérifier que le produit tiers est à jour et analyse réellement.",
			thirdParty...))
	case rtpOff:
		findings = append(findings, fail("AV-RTP", "antivirus",
			"Aucune protection antivirus en temps réel", model.SevHigh,
			"L'analyse en temps réel de Defender est désactivée et aucun antivirus tiers n'est enregistré auprès du centre de sécurité.",
			"Réactiver la protection dans Sécurité Windows, Protection contre les virus et menaces."))
	}

	if len(parts) >= 3 && !rtpOff {
		if age, ok := atoiSafe(strings.TrimSpace(parts[2])); ok && age > 7 {
			findings = append(findings, fail("AV-SIG", "antivirus",
				"Signatures de Defender périmées", model.SevMedium,
				fmt.Sprintf("Signatures vieilles de %d jours", age), "Mettre à jour les définitions."))
		}
	}
	if len(findings) == 0 {
		findings = append(findings, pass("AV-OK", "antivirus", "Protection en temps réel de Defender active"))
	}
	return findings
}

func winFirewall(ctx *engine.Context) []model.Finding {
	out, err := psDirecte(30*time.Second, lectureParefeu)
	if err != nil {
		return []model.Finding{errFinding("FW-UNKNOWN", "network", "État du pare-feu illisible",
			"Windows n'a pas répondu : "+err.Error())}
	}
	return jugerPareFeu(out)
}

func winUAC(ctx *engine.Context) []model.Finding {
	out, err := runCmd(8*time.Second, "reg", "query",
		`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`, "/v", "EnableLUA")
	if err != nil {
		return []model.Finding{errFinding("UAC-UNKNOWN", "hardening", "État du contrôle de compte d'utilisateur illisible", err.Error())}
	}
	if strings.Contains(out, "0x0") {
		return []model.Finding{fail("UAC-OFF", "hardening",
			"Contrôle de compte d'utilisateur (UAC) désactivé", model.SevHigh,
			"EnableLUA = 0", "Réactiver l'UAC. Désactivé, il laisse un programme malveillant s'élever sans un mot.")}
	}
	return []model.Finding{pass("UAC-ON", "hardening", "UAC actif")}
}

func winSMB1(ctx *engine.Context) []model.Finding {
	out, err := psDirecte(30*time.Second, lectureSMB1)
	if err != nil || out == "" {
		return []model.Finding{errFinding("SMB1-UNKNOWN", "hardening", "État de SMBv1 illisible", "Windows n'a rien rendu. Relancer avec des privilèges élevés.")}
	}
	if lower(strings.TrimSpace(out)) == "true" {
		return []model.Finding{fail("SMB1-ON", "hardening",
			"SMBv1 est actif", model.SevHigh,
			"SMBv1 est obsolète et vulnérable, notamment à EternalBlue.",
			"Le désactiver avec Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol.")}
	}
	return []model.Finding{pass("SMB1-OFF", "hardening", "SMBv1 désactivé")}
}

func winRDP(ctx *engine.Context) []model.Finding {
	out, err := runCmd(8*time.Second, "reg", "query",
		`HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server`, "/v", "fDenyTSConnections")
	if err != nil {
		return []model.Finding{errFinding("RDP-UNKNOWN", "network", "État du Bureau à distance illisible", err.Error())}
	}
	if !strings.Contains(out, "0x0") {
		return []model.Finding{pass("RDP-OFF", "network", "Bureau à distance désactivé")}
	}
	// RDP enabled - check Network Level Authentication.
	nla, _ := runCmd(8*time.Second, "reg", "query",
		`HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp`, "/v", "UserAuthentication")
	if strings.Contains(nla, "0x0") {
		return []model.Finding{fail("RDP-NONLA", "network",
			"Bureau à distance actif sans authentification au niveau réseau", model.SevHigh,
			"Un Bureau à distance sans NLA est une porte d'entrée fréquente des rançongiciels.",
			"Activer la NLA, restreindre l'accès au VPN, imposer des mots de passe forts et un second facteur.")}
	}
	return []model.Finding{fail("RDP-ON", "network",
		"Bureau à distance actif", model.SevMedium,
		"Le Bureau à distance est joignable.",
		"Le restreindre par pare-feu aux réseaux de confiance, avec NLA et second facteur.")}
}

func winBitLocker(ctx *engine.Context) []model.Finding {
	lecteur := os.Getenv("SystemDrive")
	if lecteur == "" {
		lecteur = "C:"
	}
	// Sans droits, Windows met cinq secondes à refuser. La réponse est connue.
	if !eleve() {
		return []model.Finding{nonEvalue("BL-UNKNOWN", "disk", "État de BitLocker illisible",
			"Windows réserve cette lecture aux administrateurs. Relancer avec des privilèges élevés pour vérifier le chiffrement du disque.")}
	}
	out, err := psTypee(30*time.Second, `Get-CimInstance -Namespace root/CIMV2/Security/MicrosoftVolumeEncryption -ClassName Win32_EncryptableVolume | ForEach-Object { "$($_.DriveLetter)|$($_.ProtectionStatus)|$($_.ConversionStatus)" }`)
	if err != nil {
		return []model.Finding{errFinding("BL-UNKNOWN", "disk", "État de BitLocker illisible",
			"Windows n'a pas répondu : "+err.Error())}
	}
	return jugerBitLocker(out, lecteur)
}

func winPorts(ctx *engine.Context) []model.Finding {
	out, err := psDirecte(30*time.Second, lecturePorts)
	if err != nil {
		return []model.Finding{errFinding("NET-UNKNOWN", "network", "Ports en écoute illisibles",
			"Windows n'a pas répondu : "+err.Error())}
	}
	return jugerPorts(out)
}

// lectureDemarrage lit les valeurs que Windows lance à l'ouverture de session,
// sans développer leurs variables. La vue 32 bits est à part, et l'oublier
// laissait ces programmes invisibles.
const lectureDemarrage = `
$t=[char]9; $r=[Microsoft.Win32.Registry]; $v='Microsoft\Windows\CurrentVersion'
foreach ($h in $r::LocalMachine,$r::CurrentUser) {
  foreach ($c in "Software\$v\Run","Software\$v\RunOnce","Software\$v\Policies\Explorer\Run","Software\WOW6432Node\$v\Run","Software\WOW6432Node\$v\RunOnce") {
    $k=$h.OpenSubKey($c); if (-not $k) { continue }
    foreach ($n in $k.GetValueNames()) {
      $d=$k.GetValue($n,$null,'DoNotExpandEnvironmentNames'); $p=$n -replace '[\x00-\x1f]','?'
      if ($null -eq $d) { "$p${t}CACHEE$t"; continue }
      $g=@{String='REG_SZ';ExpandString='REG_EXPAND_SZ'}[[string]$k.GetValueKind($n)]
      if ($g) { "$p$t$g$t$($d -replace '[\x00-\x1f]',' ')" }
    }
  }
}
'FIN'`

func winStartup(ctx *engine.Context) []model.Finding {
	out, err := psCmd(lectureDemarrage)
	if err != nil {
		return []model.Finding{errFinding("RUN-UNKNOWN", "persistence", "Entrées de démarrage illisibles",
			"Windows n'a pas répondu : "+err.Error())}
	}
	return jugerDemarrage(out, cetteMachine(), verifySignatures)
}

// cetteMachine décrit le Windows analysé aux règles de classement.
func cetteMachine() systemeWindows {
	racine := os.Getenv("SystemRoot")
	if racine == "" {
		racine = `C:\Windows`
	}
	return systemeWindows{racine: racine, variable: os.Getenv, existe: estFichier}
}

func estFichier(chemin string) bool {
	i, err := os.Stat(chemin)
	return err == nil && i.Mode().IsRegular()
}

func winTasks(ctx *engine.Context) []model.Finding {
	out, err := psDirecte(60*time.Second, lectureTaches)
	if err != nil {
		return []model.Finding{errFinding("TASK-UNKNOWN", "persistence", "Tâches planifiées non énumérables",
			"Windows n'a pas répondu : "+err.Error())}
	}
	return jugerTaches(out, cetteMachine(), verifySignatures)
}

func winAdmins(ctx *engine.Context) []model.Finding {
	// The group is localised (Administrateurs, Administradores, ...) but its
	// SID never changes, so resolve by SID rather than by name.
	out, err := psCmd(`Get-LocalGroupMember -SID S-1-5-32-544 -ErrorAction Stop | ForEach-Object { "$($_.Name) [$($_.ObjectClass)]" }`)
	if err != nil || strings.TrimSpace(out) == "" {
		// Fallback: resolve the localised name, then use net localgroup.
		name, nerr := psCmd(`(Get-LocalGroup -SID S-1-5-32-544).Name`)
		if nerr == nil && strings.TrimSpace(name) != "" {
			if raw, rerr := runCmd(10*time.Second, "net", "localgroup", strings.TrimSpace(name)); rerr == nil {
				out = parseNetLocalgroup(raw)
			}
		}
	}

	var members []string
	for _, l := range strings.Split(out, "\n") {
		if ll := strings.TrimSpace(l); ll != "" {
			members = append(members, ll)
		}
	}
	if len(members) == 0 {
		return []model.Finding{errFinding("ADM-UNKNOWN", "accounts",
			"Liste des administrateurs locaux indisponible",
			"Ni Get-LocalGroupMember ni net localgroup n'ont renvoyé de membres. Relancer avec des privilèges élevés.")}
	}
	return []model.Finding{info("ADM-LIST", "accounts",
		fmt.Sprintf("%d compte(s) administrateur local", len(members)),
		"Chaque compte administrateur est une cible de valeur. Garder cette liste au strict minimum.", members...)}
}

// parseNetLocalgroup extracts member names from `net localgroup <name>` output,
// which brackets the member list between a dashed rule and a trailing status line.
func parseNetLocalgroup(raw string) string {
	var members []string
	collect := false
	for _, l := range strings.Split(raw, "\n") {
		ll := strings.TrimSpace(l)
		if strings.HasPrefix(ll, "----") {
			collect = true
			continue
		}
		if strings.HasPrefix(lower(ll), "the command completed") ||
			strings.HasPrefix(lower(ll), "la commande s'est termin\u00e9e") {
			collect = false
		}
		if collect && ll != "" {
			members = append(members, ll)
		}
	}
	return strings.Join(members, "\n")
}

func atoiSafe(s string) (int, bool) {
	n := 0
	if s == "" {
		return 0, false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + int(c-'0')
	}
	return n, true
}
