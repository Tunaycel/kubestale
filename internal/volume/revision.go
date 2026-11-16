// Package volume follows the kubelet's AtomicWriter revisions of a mounted
// Secret or ConfigMap: ..data is a link to the current ..<timestamp>
// directory, swapped with one rename.
//
// The watcher (watch_linux.go) uses inotify on <proc>/<pid>/root/<mountPath>
// and reports a queue overflow, which the check treats as unobserved.
package volume

import (
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// DataLink is the name of the link the kubelet swaps on every update.
const DataLink = "..data"

// CurrentRevision returns the directory ..data points at.
func CurrentRevision(dir string) (string, error) {
	return os.Readlink(filepath.Join(dir, DataLink))
}

// KeyDigest hashes one key's content. A ..data swap whose digest is
// unchanged did not change the key: a projected ServiceAccount token rotates
// ..data about every hour without touching other sources.
func KeyDigest(dir, key string) ([sha256.Size]byte, error) {
	var sum [sha256.Size]byte
	f, err := os.Open(filepath.Join(dir, key))
	if err != nil {
		return sum, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return sum, fmt.Errorf("hash %s: %w", key, err)
	}
	copy(sum[:], h.Sum(nil))
	return sum, nil
}
