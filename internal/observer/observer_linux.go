//go:build linux

package observer

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"sync"
	"syscall"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/features"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"

	"github.com/Tunaycel/kubestale/internal/procfs"
)

// subscriberBuffer is how many events one subscription may have queued
// before the reader counts further events as dropped for it instead of
// blocking every watch.
const subscriberBuffer = 1024

// BPF is the Linux Observer: the loaded program, its attachment and the ring
// buffer reader.
type BPF struct {
	objs kubestaleObjects
	link link.Link
	rd   *ringbuf.Reader

	mu      sync.Mutex
	entries map[kubestaleWatchKey]*entry
}

// entry is one armed kernel watch and the subscriptions sharing it.
type entry struct {
	val  kubestaleWatchVal
	subs map[*Subscription]struct{}
}

var _ Observer = (*BPF)(nil)

// New loads the program, attaches it to fexit/security_file_open and opens
// the ring buffer. It needs CAP_BPF and CAP_PERFMON (CAP_SYS_ADMIN on older
// kernels). It returns an error wrapping ErrUnsupported when the kernel
// cannot run the program.
func New() (Observer, error) {
	if _, err := btf.LoadKernelSpec(); err != nil {
		return nil, fmt.Errorf("%w: kernel BTF: %v", ErrUnsupported, err)
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("remove memlock limit: %w", err)
	}
	if err := probe(); err != nil {
		return nil, err
	}

	o := &BPF{entries: make(map[kubestaleWatchKey]*entry)}
	if err := loadKubestaleObjects(&o.objs, nil); err != nil {
		return nil, classify("load", err)
	}
	l, err := link.AttachTracing(link.TracingOptions{
		Program:    o.objs.OnOpen,
		AttachType: ebpf.AttachTraceFExit,
	})
	if err != nil {
		o.objs.Close()
		return nil, classify("attach fexit/security_file_open", err)
	}
	o.link = l
	rd, err := ringbuf.NewReader(o.objs.Events)
	if err != nil {
		o.link.Close()
		o.objs.Close()
		return nil, fmt.Errorf("open ring buffer: %w", err)
	}
	o.rd = rd
	return o, nil
}

// probe asks the kernel for what the program needs before loading it. A
// missing feature otherwise surfaces as an unclassified EINVAL from map or
// program creation (on Linux 5.4 the ring buffer's map create fails so),
// and a check would report INCONCLUSIVE instead of UNSUPPORTED.
func probe() error {
	for _, f := range []struct {
		what string
		have func() error
	}{
		{"BPF ring buffer (Linux 5.8+)", func() error { return features.HaveMapType(ebpf.RingBuf) }},
		{"tracing programs for fexit (Linux 5.5+)", func() error { return features.HaveProgramType(ebpf.Tracing) }},
	} {
		switch err := f.have(); {
		case errors.Is(err, ebpf.ErrNotSupported):
			return fmt.Errorf("%w: no %s", ErrUnsupported, f.what)
		case err != nil:
			return fmt.Errorf("probe %s: %w", f.what, err)
		}
	}
	return nil
}

// classify marks the errors that mean "this kernel cannot do it", as opposed
// to "this process may not" (EPERM), which stays a plain error. ENOTSUPP
// (524, kernel-internal) is what attaching fexit returns without a BPF
// trampoline, for example on arm64 before 6.0.
func classify(step string, err error) error {
	if errors.Is(err, ebpf.ErrNotSupported) || errors.Is(err, errENOTSUPP) {
		return fmt.Errorf("%w: %s: %v", ErrUnsupported, step, err)
	}
	return fmt.Errorf("%s: %w", step, err)
}

// errENOTSUPP is the kernel-internal ENOTSUPP, which x/sys/unix does not define.
const errENOTSUPP = syscall.Errno(524)

// procRoot is where Add checks a watch against the live process.
const procRoot = "/proc"

// validate checks the assumptions a watch silently depends on: InitTGID is
// numbered in this process's PID namespace (so the agent must run with
// hostPID), and that process lives in the watched mount namespace. A watch
// that breaks either would match no open at all and look like an app that
// never reads the file.
func validate(w Watch) error {
	self, err := procfs.PIDNS(procfs.OS{}, procRoot, os.Getpid())
	if err != nil {
		return fmt.Errorf("read own PID namespace: %w", err)
	}
	if uint64(w.PIDNS) != self {
		return fmt.Errorf("%w: InitTGID is numbered in PID namespace %d, this process is in %d (run with hostPID)",
			ErrWatchInvalid, w.PIDNS, self)
	}
	ns, err := procfs.MountNS(procfs.OS{}, procRoot, int(w.InitTGID))
	if err != nil {
		return fmt.Errorf("%w: init process %d: %v", ErrWatchInvalid, w.InitTGID, err)
	}
	if uint64(w.MountNS) != ns {
		return fmt.Errorf("%w: init process %d is in mount namespace %d, not the watched %d",
			ErrWatchInvalid, w.InitTGID, ns, w.MountNS)
	}
	if w.SandboxTGID != 0 {
		// The sandbox counts only as the reaper of a PID namespace the
		// container shares; anything else would admit unrelated processes.
		initNS, err := procfs.PIDNS(procfs.OS{}, procRoot, int(w.InitTGID))
		if err != nil {
			return fmt.Errorf("%w: init process %d: %v", ErrWatchInvalid, w.InitTGID, err)
		}
		sbNS, err := procfs.PIDNS(procfs.OS{}, procRoot, int(w.SandboxTGID))
		if err != nil {
			return fmt.Errorf("%w: sandbox process %d: %v", ErrWatchInvalid, w.SandboxTGID, err)
		}
		if initNS != sbNS {
			return fmt.Errorf("%w: sandbox process %d does not share init %d's PID namespace",
				ErrWatchInvalid, w.SandboxTGID, w.InitTGID)
		}
	}
	return nil
}

func key(w Watch) kubestaleWatchKey {
	return kubestaleWatchKey{Dev: w.Dev, MntNs: w.MountNS}
}

// Add validates w against the live process and subscribes to it, arming the
// kernel watch if it is the first subscription.
func (o *BPF) Add(w Watch) (*Subscription, error) {
	if err := validate(w); err != nil {
		return nil, err
	}
	k := key(w)
	v := kubestaleWatchVal{InitTgid: w.InitTGID, PidnsInum: w.PIDNS, SandboxTgid: w.SandboxTGID}
	o.mu.Lock()
	defer o.mu.Unlock()
	e, ok := o.entries[k]
	switch {
	case ok && e.val != v:
		return nil, fmt.Errorf("%w: device %d in mount namespace %d is watched for init %d, sandbox %d",
			ErrWatchConflict, w.Dev, w.MountNS, e.val.InitTgid, e.val.SandboxTgid)
	case !ok:
		if err := o.objs.Watches.Update(&k, &v, ebpf.UpdateNoExist); err != nil {
			return nil, fmt.Errorf("arm watch: %w", err)
		}
		e = &entry{val: v, subs: map[*Subscription]struct{}{}}
		o.entries[k] = e
	}
	s := NewSubscription(subscriberBuffer, func(s *Subscription) { o.remove(k, s) })
	e.subs[s] = struct{}{}
	return s, nil
}

// remove ends s and disarms the kernel watch with its last subscription.
func (o *BPF) remove(k kubestaleWatchKey, s *Subscription) {
	o.mu.Lock()
	defer o.mu.Unlock()
	e, ok := o.entries[k]
	if !ok {
		return // the observer was closed
	}
	if _, ok := e.subs[s]; !ok {
		return
	}
	delete(e.subs, s)
	s.CloseChan()
	if len(e.subs) > 0 {
		return
	}
	delete(o.entries, k)
	// A failure leaves an entry that filters nothing for anyone; the
	// observer's Close frees the map.
	_ = o.objs.Watches.Delete(&k)
}

// Lost is the kernel's ring-buffer-full counter.
func (o *BPF) Lost() (uint64, error) {
	var zero uint32
	var kernel uint64
	if err := o.objs.Stats.Lookup(&zero, &kernel); err != nil {
		return 0, fmt.Errorf("read lost counter: %w", err)
	}
	return kernel, nil
}

// Run reads the ring buffer until ctx is done or the observer is closed.
func (o *BPF) Run(ctx context.Context) error {
	stop := context.AfterFunc(ctx, func() { o.rd.Close() })
	defer stop()
	for {
		rec, err := o.rd.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				return ctx.Err()
			}
			return fmt.Errorf("read ring buffer: %w", err)
		}
		var raw kubestaleOpenEvent
		if err := binary.Read(bytes.NewReader(rec.RawSample), binary.NativeEndian, &raw); err != nil {
			return fmt.Errorf("decode event: %w", err)
		}
		o.dispatch(raw)
	}
}

func (o *BPF) dispatch(raw kubestaleOpenEvent) {
	ev := Event{
		KtimeNs: raw.KtimeNs,
		Ino:     raw.Ino,
		Dev:     raw.Dev,
		TGID:    raw.Tgid,
		MountNS: raw.MntNs,
		FMode:   raw.F_mode,
		Comm:    comm(raw.Comm),
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	e, ok := o.entries[kubestaleWatchKey{Dev: raw.Dev, MntNs: raw.MntNs}]
	if !ok {
		return // disarmed after the kernel emitted it
	}
	for s := range e.subs {
		s.Deliver(ev)
	}
}

func comm(c [16]int8) string {
	b := make([]byte, 0, len(c))
	for _, v := range c {
		if v == 0 {
			break
		}
		b = append(b, byte(v))
	}
	return string(b)
}

// Close detaches the program, frees the maps and closes every subscription.
func (o *BPF) Close() error {
	o.mu.Lock()
	for k, e := range o.entries {
		for s := range e.subs {
			s.CloseChan()
		}
		delete(o.entries, k)
	}
	o.mu.Unlock()
	return errors.Join(o.rd.Close(), o.link.Close(), o.objs.Close())
}
