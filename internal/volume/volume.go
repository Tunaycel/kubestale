package volume

import (
	"crypto/sha256"
	"errors"
)

// MaxKeySize bounds how much of a key is read. The API server rejects a
// Secret or ConfigMap larger than 1 MiB, so a larger file is not a key the
// kubelet wrote.
const MaxKeySize = 1 << 20

// ErrNotRegular is returned for a key that is not a regular file: a device,
// FIFO or socket in a volume the container can write to. Such a file is
// never opened for reading, since opening a device can have side effects
// and reading a FIFO can block forever.
var ErrNotRegular = errors.New("not a regular file")

// ErrTooLarge is returned for a key larger than MaxKeySize.
var ErrTooLarge = errors.New("larger than a Secret or ConfigMap can be")

// Key is one key file of a volume's current revision.
type Key struct {
	Ino    uint64
	Digest [sha256.Size]byte
}
