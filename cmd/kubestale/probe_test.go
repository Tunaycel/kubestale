package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestProbeUsage checks the arguments probe refuses before it connects.
func TestProbeUsage(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "tls.key")
	if err := os.WriteFile(key, []byte("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fp := "--expect-sha256=" + strings.Repeat("ab", 32)
	for name, args := range map[string][]string{
		"no address":           {fp},
		"address without port": {"--addr=example.com", fp},
		"no expectation":       {"--addr=127.0.0.1:443"},
		"both expectations":    {"--addr=127.0.0.1:443", fp, "--expect-cert=" + key},
		"private key file":     {"--addr=127.0.0.1:443", "--expect-cert=" + key},
		"short fingerprint":    {"--addr=127.0.0.1:443", "--expect-sha256=abcd"},
		"negative wait":        {"--addr=127.0.0.1:443", fp, "--wait=-1s"},
		"stray argument":       {"--addr=127.0.0.1:443", fp, "extra"},
		"missing file":         {"--addr=127.0.0.1:443", "--expect-cert=" + filepath.Join(dir, "nope.crt")},
	} {
		if got := run(append([]string{"probe"}, args...)); got != 2 {
			t.Errorf("%s: exit %d, want 2", name, got)
		}
	}
}
