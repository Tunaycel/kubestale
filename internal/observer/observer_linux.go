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
	"sync/atomic"
	"syscall"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"

	"github.com/Tunaycel/kubestale/internal/procfs"
)

// subscriberBuffer is how many events one watch may have queued before the
// reader counts further events as lost instead of blocking every watch.
const subscriberBuffer = 1024

// BPF is the Linux Observer: the loaded program, its attachment and the ring
// buffer reader.
type BPF struct {
	objs kubestaleObjects
	link link.Link
	rd   *ringbuf.Reader

	mu   sync.Mutex
	subs map[kubestaleWatchKey]chan Event

	userLost atomic.Uint64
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

	o := &BPF{subs: make(map[kubestaleWatchKey]chan Event)}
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
	return nil
}

func key(w Watch) kubestaleWatchKey {
	return kubestaleWatchKey{Dev: w.Dev, MntNs: w.MountNS}
}

// Add validates w against the live process, arms it in the kernel map and
// returns its event channel.
func (o *BPF) Add(w Watch) (<-chan Event, error) {
	if err := validate(w); err != nil {
		return nil, err
	}
	k := key(w)
	o.mu.Lock()
	defer o.mu.Unlock()
	if _, ok := o.subs[k]; ok {
		return nil, ErrWatchExists
	}
	v := kubestaleWatchVal{InitTgid: w.InitTGID, PidnsInum: w.PIDNS}
	if err := o.objs.Watches.Update(&k, &v, ebpf.UpdateNoExist); err != nil {
		return nil, fmt.Errorf("arm watch: %w", err)
	}
	ch := make(chan Event, subscriberBuffer)
	o.subs[k] = ch
	return ch, nil
}

// Remove disarms w and closes its channel.
func (o *BPF) Remove(w Watch) error {
	k := key(w)
	o.mu.Lock()
	defer o.mu.Unlock()
	ch, ok := o.subs[k]
	if !ok {
		return nil
	}
	delete(o.subs, k)
	close(ch)
	if err := o.objs.Watches.Delete(&k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		return fmt.Errorf("disarm watch: %w", err)
	}
	return nil
}

// Lost is the kernel's ring-buffer-full counter plus events dropped for a
// subscriber that fell behind.
func (o *BPF) Lost() (uint64, error) {
	var zero uint32
	var kernel uint64
	if err := o.objs.Stats.Lookup(&zero, &kernel); err != nil {
		return 0, fmt.Errorf("read lost counter: %w", err)
	}
	return kernel + o.userLost.Load(), nil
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
	ch, ok := o.subs[kubestaleWatchKey{Dev: raw.Dev, MntNs: raw.MntNs}]
	if !ok {
		return // disarmed after the kernel emitted it
	}
	select {
	case ch <- ev:
	default:
		o.userLost.Add(1)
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

// Close detaches the program, frees the maps and closes every channel.
func (o *BPF) Close() error {
	o.mu.Lock()
	for k, ch := range o.subs {
		close(ch)
		delete(o.subs, k)
	}
	o.mu.Unlock()
	return errors.Join(o.rd.Close(), o.link.Close(), o.objs.Close())
}
