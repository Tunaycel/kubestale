// Package observer loads the Layer 1 eBPF program and dispatches its events.
//
// The kernel side is bpf/kubestale.bpf.c, compiled by bpf2go (see gen.go).
// The map key, value and event types come from the generated code; they are
// never mirrored by hand. The Linux implementation is in observer_linux.go.
package observer

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
)

// ErrUnsupported reports a kernel that cannot run the program: no BTF, no
// BPF trampoline (fexit), or no LSM hook in BTF. A check that gets it falls
// back to Layer 0 and reports Layer 1 as UNSUPPORTED.
var ErrUnsupported = errors.New("kernel does not support the kubestale eBPF program")

// ErrWatchConflict is returned when the same (device, mount namespace) is
// already watched for a different init process or sandbox: one mount
// namespace belongs to one container.
var ErrWatchConflict = errors.New("watch conflicts with an existing watch")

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
	// SandboxTGID is the pod's pause process, numbered like InitTGID, when
	// the pod shares one PID namespace (shareProcessNamespace); else 0.
	// Orphaned processes are reparented to it there, and still count.
	SandboxTGID uint32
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
// dispatched to every subscription whose Watch matches. Two checks on the
// same volume of the same container share one kernel watch and each get
// every event.
type Observer interface {
	// Add arms a watch, or joins an armed one, and returns a subscription to
	// its events. Arm before the rotation; events are matched to a
	// revision's inode afterwards.
	Add(w Watch) (*Subscription, error)
	// Lost returns the cumulative count of events the kernel lost to a full
	// ring buffer, which may have belonged to any watch. Read it at the
	// start and end of a window, with the subscription's Dropped; any
	// increase makes the window's verdict INCONCLUSIVE.
	Lost() (uint64, error)
	// Run reads events until ctx is done or the observer is closed.
	Run(ctx context.Context) error
	Close() error
}

// Subscription is one check's view of a watch.
type Subscription struct {
	// C carries the watch's events. It is closed by Close or when the
	// observer closes.
	C <-chan Event

	ch      chan Event
	dropped atomic.Uint64
	once    sync.Once
	remove  func(*Subscription)
}

// Dropped counts events this subscription missed because it fell behind.
// Another subscription's backlog never counts here.
func (s *Subscription) Dropped() uint64 { return s.dropped.Load() }

// Close leaves the watch; the kernel watch is disarmed with its last
// subscription.
func (s *Subscription) Close() { s.remove(s) }

// NewSubscription is for Observer implementations: remove is called by
// Close and must call CloseChan once the subscription is detached.
func NewSubscription(buffer int, remove func(*Subscription)) *Subscription {
	ch := make(chan Event, buffer)
	return &Subscription{C: ch, ch: ch, remove: remove}
}

// Deliver is for Observer implementations: it hands e to the subscription
// without blocking, counting it as dropped when the buffer is full.
func (s *Subscription) Deliver(e Event) {
	select {
	case s.ch <- e:
	default:
		s.dropped.Add(1)
	}
}

// CloseChan is for Observer implementations: it closes C once.
func (s *Subscription) CloseChan() { s.once.Do(func() { close(s.ch) }) }
