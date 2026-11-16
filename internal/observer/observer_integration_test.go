//go:build linux && integration

// Integration tests load the real program into the running kernel. They need
// root (or CAP_BPF, CAP_PERFMON and CAP_SYS_ADMIN for unshare) and run with
// `make test-integration`. They fail rather than skip without privileges:
// the build tag is the opt-in.

package observer

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/Tunaycel/kubestale/internal/procfs"
)

// settle is how long the test waits for events that must not arrive.
const settle = 500 * time.Millisecond

type target struct {
	path  string
	ino   uint64
	dev   uint32 // kernel encoding, as procfs.Mount.KernelDev
	ns    uint32
	pidns uint32 // the test's own PID namespace, as the agent's would be
}

func newTarget(t *testing.T) target {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Fatal("integration tests need root to load the eBPF program")
	}
	path := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(path, []byte("revision-1"), 0o600); err != nil {
		t.Fatal(err)
	}
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil {
		t.Fatal(err)
	}
	ns, err := procfs.MountNS(procfs.OS{}, "/proc", os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	pidns, err := procfs.PIDNS(procfs.OS{}, "/proc", os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	return target{
		path:  path,
		ino:   st.Ino,
		dev:   unix.Major(uint64(st.Dev))<<20 | unix.Minor(uint64(st.Dev)),
		ns:    uint32(ns),
		pidns: uint32(pidns),
	}
}

// start loads the observer, arms w and runs the reader until the test ends.
func start(t *testing.T, w Watch) (Observer, <-chan Event) {
	t.Helper()
	o, err := New()
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ch, err := o.Add(w)
	if err != nil {
		o.Close()
		t.Fatalf("Add: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- o.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil && err != context.Canceled {
			t.Errorf("Run: %v", err)
		}
		o.Close()
	})
	return o, ch
}

func run(t *testing.T, name string, args ...string) int {
	t.Helper()
	cmd := exec.Command(name, args...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%s %v: %v\n%s", name, args, err, out)
	}
	return cmd.Process.Pid
}

// opensOf collects, for settle after the last event, the events on ino.
func opensOf(ch <-chan Event, ino uint64) []Event {
	var got []Event
	timer := time.NewTimer(settle)
	defer timer.Stop()
	for {
		select {
		case ev, ok := <-ch:
			if !ok {
				return got
			}
			if ev.Ino == ino {
				got = append(got, ev)
			}
		case <-timer.C:
			return got
		}
	}
}

func assertNoLoss(t *testing.T, o Observer) {
	t.Helper()
	lost, err := o.Lost()
	if err != nil {
		t.Fatal(err)
	}
	if lost != 0 {
		t.Fatalf("%d events lost", lost)
	}
}

// A process descended from the watched init, in the watched mount namespace,
// reading the watched file: exactly one event, attributed to that process.
func TestOpenInScope(t *testing.T) {
	tg := newTarget(t)
	o, ch := start(t, Watch{Dev: tg.dev, MountNS: tg.ns, InitTGID: uint32(os.Getpid()), PIDNS: tg.pidns})

	pid := run(t, "cat", tg.path)

	got := opensOf(ch, tg.ino)
	if len(got) != 1 {
		t.Fatalf("got %d events for the file, want 1: %+v", len(got), got)
	}
	ev := got[0]
	if ev.TGID != uint32(pid) || ev.Comm != "cat" || ev.Dev != tg.dev || ev.MountNS != tg.ns {
		t.Fatalf("event %+v, want tgid %d comm cat dev %d ns %d", ev, pid, tg.dev, tg.ns)
	}
	if ev.FMode&0x1 == 0 {
		t.Fatalf("event without FMODE_READ: %#x", ev.FMode)
	}
	assertNoLoss(t, o)
}

// A process outside the watched init's lineage: like a probe started by the
// runtime shim, it shares the mount namespace but is not a descendant.
func TestOpenOutsideLineage(t *testing.T) {
	tg := newTarget(t)
	initProc := exec.Command("sleep", "30")
	if err := initProc.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { initProc.Process.Kill(); initProc.Wait() })
	o, ch := start(t, Watch{Dev: tg.dev, MountNS: tg.ns, InitTGID: uint32(initProc.Process.Pid), PIDNS: tg.pidns})

	run(t, "cat", tg.path)
	if _, err := os.ReadFile(tg.path); err != nil {
		t.Fatal(err)
	}

	if got := opensOf(ch, tg.ino); len(got) != 0 {
		t.Fatalf("got %d events from outside the lineage, want 0: %+v", len(got), got)
	}
	assertNoLoss(t, o)
}

// A descendant of the watched init in another mount namespace: same file,
// same device, but not the watched container's view of it.
func TestOpenOtherMountNamespace(t *testing.T) {
	tg := newTarget(t)
	o, ch := start(t, Watch{Dev: tg.dev, MountNS: tg.ns, InitTGID: uint32(os.Getpid()), PIDNS: tg.pidns})

	run(t, "unshare", "--mount", "cat", tg.path)

	if got := opensOf(ch, tg.ino); len(got) != 0 {
		t.Fatalf("got %d events from another mount namespace, want 0: %+v", len(got), got)
	}
	assertNoLoss(t, o)
}

// A write-only open is not a read of the revision.
func TestWriteOnlyOpenIgnored(t *testing.T) {
	tg := newTarget(t)
	o, ch := start(t, Watch{Dev: tg.dev, MountNS: tg.ns, InitTGID: uint32(os.Getpid()), PIDNS: tg.pidns})

	f, err := os.OpenFile(tg.path, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()

	if got := opensOf(ch, tg.ino); len(got) != 0 {
		t.Fatalf("got %d events for a write-only open, want 0: %+v", len(got), got)
	}
	assertNoLoss(t, o)
}

// A watch that could never match is refused at Add instead of silently
// producing no events, which would read as "the app never reopened".
func TestAddRejectsUnmatchableWatch(t *testing.T) {
	tg := newTarget(t)
	o, err := New()
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer o.Close()

	other := exec.Command("unshare", "--mount", "sleep", "30")
	if err := other.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { other.Process.Kill(); other.Wait() })
	time.Sleep(200 * time.Millisecond) // let unshare exec sleep in the new namespace

	cases := map[string]Watch{
		"PID namespace not the observer's": {Dev: tg.dev, MountNS: tg.ns, InitTGID: uint32(os.Getpid()), PIDNS: 1},
		"init in another mount namespace":  {Dev: tg.dev, MountNS: tg.ns, InitTGID: uint32(other.Process.Pid), PIDNS: tg.pidns},
		"init does not exist":              {Dev: tg.dev, MountNS: tg.ns, InitTGID: 1 << 30, PIDNS: tg.pidns},
	}
	for name, w := range cases {
		if _, err := o.Add(w); !errors.Is(err, ErrWatchInvalid) {
			t.Errorf("%s: Add = %v, want ErrWatchInvalid", name, err)
		}
	}
}

// The same watch cannot be armed twice.
func TestAddTwice(t *testing.T) {
	tg := newTarget(t)
	w := Watch{Dev: tg.dev, MountNS: tg.ns, InitTGID: uint32(os.Getpid()), PIDNS: tg.pidns}
	o, _ := start(t, w)
	if _, err := o.Add(w); err != ErrWatchExists {
		t.Fatalf("second Add: %v, want ErrWatchExists", err)
	}
}
