// Package observer loads the Layer 1 eBPF program and dispatches its events.
//
// v0.2. The Linux implementation is generated from bpf/kubestale.bpf.c with
// bpf2go (make generate) and lives in observer_linux.go once it exists. Use
// the types bpf2go generates for the map key, value and event; do not mirror
// them by hand.
package observer

import "context"

// Watch selects one volume in one container.
type Watch struct {
	Dev      uint32 // kernel s_dev, from procfs.Mount.KernelDev
	MountNS  uint32
	InitTGID uint32 // host TGID of the container's init, from the CRI
}

// Event is one open that passed every kernel-side filter.
type Event struct {
	KtimeNs uint64 // CLOCK_MONOTONIC, comparable with unix.ClockGettime
	Ino     uint64
	Dev     uint32
	TGID    uint32
	MountNS uint32
	FMode   uint32
	Comm    string
}

// Observer is shared by all running checks: one ring buffer reader, events
// dispatched to every subscriber whose Watch matches.
type Observer interface {
	// Add arms a watch and returns a channel of its events. Arm before the
	// rotation; events are matched to a revision's inode afterwards.
	Add(w Watch) (<-chan Event, error)
	Remove(w Watch) error
	// Lost returns the cumulative count of events lost to a full ring
	// buffer. Read it at the start and end of a window and compare.
	Lost() (uint64, error)
	Run(ctx context.Context) error
	Close() error
}
