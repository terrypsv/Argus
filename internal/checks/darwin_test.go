//go:build darwin

package checks

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// An absent or unreadable program cannot be vouched for, so it must never be
// reported as validly signed.
func TestSignedByRejectsMissingProgram(t *testing.T) {
	if _, valid := signedBy(""); valid {
		t.Error("an empty program path must not be reported as signed")
	}
	if _, valid := signedBy("/chemin/qui/nexiste/pas"); valid {
		t.Error("a missing program must not be reported as signed")
	}
}

// Une signature ad hoc est valide pour codesign et ne désigne personne. N'importe
// quel programme compilé sur un Mac récent en porte une.
func TestSignedByRefuseUneSignatureAdHoc(t *testing.T) {
	copie := filepath.Join(t.TempDir(), "copie")
	contenu, err := os.ReadFile("/bin/ls")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(copie, contenu, 0o700); err != nil {
		t.Fatal(err)
	}
	if out, err := runCmdCombined(30*time.Second, "codesign", "--force", "--sign", "-", copie); err != nil {
		t.Skipf("signature d'essai impossible: %v, %s", err, out)
	}
	if authority, valid := signedBy(copie); valid || !strings.Contains(authority, "ad hoc") {
		t.Errorf("signature ad hoc = %q, %v", authority, valid)
	}
}

// Sanity check against the real system: Apple's own binaries verify.
func TestSignedByAcceptsASystemBinary(t *testing.T) {
	if !cmdAvailable("codesign") {
		t.Skip("codesign unavailable")
	}
	authority, valid := signedBy("/bin/ls")
	if !valid {
		t.Error("/bin/ls should carry a valid signature on macOS")
	}
	if authority == "" {
		t.Error("a valid signature should report an authority")
	}
	// Locks the bug this test failed to catch: codesign only prints the
	// certificate chain at verbosity 2, so a single -v silently produced the
	// placeholder instead of the real signer.
	if strings.Contains(authority, "not reported") {
		t.Errorf("the signing authority was not extracted, got %q", authority)
	}
}
