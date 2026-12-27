package checks

import "testing"

func TestIsReadOnlyOpts(t *testing.T) {
	readOnly := []string{
		"apfs, local, read-only, journaled", // macOS
		"ro,relatime",                       // Linux
		"ext4, ro",
	}
	for _, o := range readOnly {
		if !isReadOnlyOpts(o) {
			t.Errorf("isReadOnlyOpts(%q) = false, want true", o)
		}
	}

	writable := []string{
		"apfs, local, journaled, nobrowse",
		"rw,relatime",
		"ext4, rw, errors=remount-ro", // must not match on the substring
		"",
	}
	for _, o := range writable {
		if isReadOnlyOpts(o) {
			t.Errorf("isReadOnlyOpts(%q) = true, want false", o)
		}
	}
}
