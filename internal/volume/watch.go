package volume

import "errors"

// EventKind says what a Watcher saw.
type EventKind int

const (
	// Swapped: ..data was renamed into place, the kubelet's last step of an
	// update. The new revision is complete when this arrives.
	Swapped EventKind = iota
	// Overflow: the inotify queue overflowed. Swaps may have been missed, so
	// the run can no longer claim it saw every rotation.
	Overflow
	// Gone: the watched directory was deleted or unmounted, which happens
	// when the container or pod exits.
	Gone
)

// Event is one notification from a Watcher.
type Event struct {
	Kind EventKind
	// MonoNs is CLOCK_MONOTONIC when the event was read, the clock of the
	// eBPF program's bpf_ktime_get_ns. The rename happened at or before it.
	MonoNs uint64
}

// Watcher reports ..data swaps on one volume directory.
type Watcher interface {
	// Events is closed when the watcher is closed or fails.
	Events() <-chan Event
	Close() error
}

// ErrUnsupported is returned by NewWatcher on systems without inotify.
var ErrUnsupported = errors.New("volume watching needs Linux inotify")
