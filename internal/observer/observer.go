// Package observer loads the Layer 1 eBPF program and dispatches its events.
//
// The kernel side is bpf/kubestale.bpf.c, compiled by bpf2go (see gen.go).
// The map key, value and event types come from the generated code; they are
// never mirrored by hand. The Linux implementation is in observer_linux.go.
package observer

import (
	"context"
	"errors"
)

// ErrUnsupported reports a kernel that cannot run the program: no BTF, no
// BPF trampoline (fexit), or no LSM hook in BTF. A check that gets it falls
// back to Layer 0 and reports Layer 1 as UNSUPPORTED.
var ErrUnsupported = errors.New("kernel does not support the kubestale eBPF program")

// ErrWatchExists is returned when the same (device, mount namespace) is
// already watched.
var ErrWatchExists = errors.New("watch already exists")

// ErrWatchInvalid is returned when a watch could never match an open: its
// init process is not in its mount namespace, or its PID namespace is not
// the observer's own.
var ErrWatchInvalid = errors.New("watch can never match")

// Watch selects one volume in one container.
type Watch struct {
	Dev      uint32 // kernel s_dev, from procfs.Mount.KernelDev
	MountNS  uint32 // mount namespace inode, from /proc/<pid>/ns/mnt
	InitTGID uint32 // TGID of the container's init, from the CRI
	// PIDNS is the PID namespace InitTGID is numbered in: the agent's own
	// with hostPID, from /proc/self/ns/pid. The kernel's task->tgid is the
	// number in the initial namespace, which differs on a node that itself
	// runs in a PID namespace (kind, nested containers).
	PIDNS uint32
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
// dispatched to the subscriber whose Watch matches.
type Observer interface {
	// Add arms a watch and returns a channel of its events. Arm before the
	// rotation; events are matched to a revision's inode afterwards. The
	// channel is closed by Remove or Close.
	Add(w Watch) (<-chan Event, error)
	Remove(w Watch) error
	// Lost returns the cumulative count of events lost, in the kernel to a
	// full ring buffer or in user space to a subscriber that fell behind.
	// Read it at the start and end of a window; any increase makes the
	// window's verdict INCONCLUSIVE.
	Lost() (uint64, error)
	// Run reads events until ctx is done or the observer is closed.
	Run(ctx context.Context) error
	Close() error
}
