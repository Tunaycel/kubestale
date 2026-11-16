//go:build !linux

package volume

// NewWatcher reports that volume watching needs Linux.
func NewWatcher(dir string) (Watcher, error) { return nil, ErrUnsupported }

// MonoNow is unavailable without Linux; Check never runs there.
func MonoNow() uint64 { return 0 }

// KeyInode reports that inode lookups need Linux.
func KeyInode(dir, key string) (uint64, error) { return 0, ErrUnsupported }
