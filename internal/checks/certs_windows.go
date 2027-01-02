//go:build windows

package checks

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/terrypsv/Argus/internal/engine"
	"github.com/terrypsv/Argus/internal/model"
)

// microsoftAnchors are the publishers whose roots Windows ships in the machine
// store by design. They are absent from AuthRoot because they are not third
// party, so without this they would every one read as locally installed.
//
// This is a name test, and a name test is weak. It is used only to decide
// whether a root is worth surfacing for review, never to clear one: a certificate
// claiming to be Microsoft still appears in the full inventory, and the diff
// still reports it as an addition.
// Matching is deliberately restricted to the organisation fields. Testing the
// whole subject would swallow "Symantec Enterprise Mobile Root for Microsoft",
// a Symantec root that merely names Microsoft, and hide a third-party anchor.
var microsoftAnchors = []string{
	"o=microsoft corporation",
	"ou=microsoft corporation",
	"dc=microsoft",
}

// certStoreCheck reads the machine's trusted roots, then those each account adds
// for itself.
//
// Windows has no directory reserved for administrator-added anchors the way
// Debian and macOS do, so "locally installed" has to be inferred: AuthRoot holds
// what Microsoft's Trusted Root Program delivers, Root holds what the machine
// actually trusts. A certificate present in Root but not in AuthRoot was put
// there by something on this machine.
//
// That inference is what makes the check independent of any catalogue of
// interception products: it does not need to recognise a vendor to notice that
// a root was added.
//
// Le magasin Root de la machine réunit déjà AuthRoot, les racines Enterprise et
// celles d'une stratégie. Un compte en ajoute sans aucun droit, et tous ses
// programmes les acceptent. Elles se lisent dans le registre de chaque compte
// ouvert: une analyse élevée sous un autre compte verrait sinon le sien.
const lectureRacines = `
$ci=[Globalization.CultureInfo]::InvariantCulture; $h=[Security.Cryptography.SHA256]::Create()
function Ecrire($c,$l,$q) { "$($c.Thumbprint)|$([BitConverter]::ToString($h.ComputeHash($c.RawData)).Replace('-',''))|$($c.NotAfter.ToString('yyyy-MM-dd',$ci))|$l|$q|$($c.Subject -replace '[\r\n]+',' ')" }
function Lire($n) { $s=New-Object Security.Cryptography.X509Certificates.X509Store $n,'LocalMachine'; $s.Open('ReadOnly'); $s.Certificates; $s.Close() }
$auth=@{}; Lire 'AuthRoot' | ForEach-Object { $auth[$_.Thumbprint]=1 }
$vu=@{}; Lire 'Root' | ForEach-Object { $vu[$_.Thumbprint]=1; Ecrire $_ $(if ($auth.ContainsKey($_.Thumbprint)) {'0'} else {'1'}) '' }
$noms=@{}; $lm=[Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList')
foreach ($n in $lm.GetSubKeyNames()) { $k=$lm.OpenSubKey($n); if ($k) { $noms[$n]=([string]$k.GetValue('ProfileImagePath')).Split('\')[-1] } }
$ouverts=@{}
foreach ($sid in [Microsoft.Win32.Registry]::Users.GetSubKeyNames()) {
  if ($sid.EndsWith('_Classes')) { continue }
  try {
    $u=[Microsoft.Win32.Registry]::Users.OpenSubKey($sid); if (-not $u) { continue }
    $q=if ($noms[$sid]) { $noms[$sid] } else { $sid }
    foreach ($b in 'Software\Microsoft','Software\Policies\Microsoft') {
      $k=$u.OpenSubKey("$b\SystemCertificates\Root\Certificates"); if (-not $k) { continue }
      foreach ($e in $k.GetSubKeyNames()) {
        try { $c=New-Object Security.Cryptography.X509Certificates.X509Certificate2 (,[byte[]]$k.OpenSubKey($e).GetValue('Blob')); if (-not $vu.ContainsKey($c.Thumbprint)) { Ecrire $c '1' $q } } catch {}
      }
    }
    $ouverts[$sid]=1
  } catch {}
}
"NONLUS|$(@($noms.Keys | Where-Object { $_ -match '^S-1-(5-21|12-1)-' -and -not $ouverts[$_] }).Count)"`

func certStoreCheck(ctx *engine.Context) []model.Finding {
	out, err := psCmd(lectureRacines)
	if err != nil {
		return []model.Finding{errFinding("CERT-ROOT-INV", "certificates",
			"Magasin de racines de confiance illisible",
			"PowerShell n'a rien renvoyé pour les magasins de certificats, rien n'est donc affirmé sur les ancres de confiance.")}
	}

	var all []certInfo
	nonLus := 0
	for _, line := range strings.Split(out, "\n") {
		if n, ok := strings.CutPrefix(strings.TrimSpace(line), "NONLUS|"); ok {
			nonLus, _ = strconv.Atoi(n)
		} else if c, ok := parseWinCertLine(line); ok {
			all = append(all, c)
		}
	}
	findings := rootStoreFindings(all, "magasins de la machine et des comptes ouverts")
	if nonLus > 0 {
		findings = append(findings, info("CERT-ACCOUNTS", "certificates",
			fmt.Sprintf("Racines de %d compte(s) non lues", nonLus),
			"Un compte peut ajouter ses propres racines. Celles d'un compte fermé, ou d'un autre compte sans droits d'administration, ne se lisent pas."))
	}
	return findings
}

// parseWinCertLine reads "THUMBPRINT|SHA256|yyyy-mm-dd|localFlag|Account|Subject".
// The subject is taken as the remainder rather than as a field, because a
// distinguished name can itself contain the separator.
func parseWinCertLine(line string) (certInfo, bool) {
	parts := strings.SplitN(strings.TrimSpace(line), "|", 6) // un nom vide laisse le dernier champ vide
	if len(parts) < 6 {
		return certInfo{}, false
	}
	thumb, sum := strings.ToLower(parts[0]), strings.ToLower(parts[1])
	if !empreinteValide(thumb, 40) || !empreinteValide(sum, 64) {
		return certInfo{}, false // header, blank line, or wrapped output
	}
	expires, err := time.Parse("2006-01-02", strings.TrimSpace(parts[2]))
	if err != nil {
		return certInfo{}, false
	}
	subject := strings.TrimSpace(parts[5])
	if subject == "" {
		subject = sansNom
	}
	compte := strings.TrimSpace(parts[4])
	// Outside the Trusted Root Program and not one of Windows' own anchors.
	// Windows n'en livre aucune à un compte: là, le nom de Microsoft n'excuse rien.
	local := strings.TrimSpace(parts[3]) == "1" &&
		(compte != "" || !containsAny(strings.ToLower(subject), microsoftAnchors...))

	return certInfo{subject: subject, expires: expires, sha1: thumb, sha256: sum, local: local, compte: compte}, true
}
