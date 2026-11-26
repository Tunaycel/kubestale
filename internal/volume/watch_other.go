//go:build !linux

package volume

// NewWatcher reports that volume watching needs Linux.
func NewWatcher(dir string) (Watcher, error) { return nil, ErrUnsupported }

// MonoNow is unavailable without Linux; Check never runs there.
func MonoNow() uint64 { return 0 }
