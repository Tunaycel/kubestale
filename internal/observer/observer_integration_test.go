//go:build linux && integration

// Integration tests load the real program into the running kernel. They need
// root (or CAP_BPF, CAP_PERFMON and CAP_SYS_ADMIN for unshare) and run with
// `make test-integration`. They fail rather than skip without privileges:
// the build tag is the opt-in.

package observer

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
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

// expectUnsupported is set by hack/kernel-matrix.sh for kernels that cannot
// run the program (no fexit or no ring buffer). Tests that need the program
// skip, and TestUnsupportedKernel checks that the failure is classified.
var expectUnsupported = os.Getenv("KUBESTALE_EXPECT_UNSUPPORTED") == "1"

func TestUnsupportedKernel(t *testing.T) {
	if !expectUnsupported {
		t.Skip("this kernel is expected to run the program")
	}
	if os.Geteuid() != 0 {
		t.Fatal("integration tests need root")
	}
	o, err := New()
	if err == nil {
		o.Close()
		t.Fatal("New succeeded on a kernel expected to lack fexit or the ring buffer")
	}
	if !errors.Is(err, ErrUnsupported) {
		t.Fatalf("New: %v; want an error wrapping ErrUnsupported, so a check reports UNSUPPORTED", err)
	}
	t.Logf("New: %v", err)
}

func newTarget(t *testing.T) target {
	t.Helper()
	if expectUnsupported {
		t.Skip("kernel without support for the program")
	}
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
	o, sub := startSub(t, w)
	return o, sub.C
}

func startSub(t *testing.T, w Watch) (Observer, *Subscription) {
	t.Helper()
	o, err := New()
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	sub, err := o.Add(w)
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
	return o, sub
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

// Two checks on the same volume share the kernel watch and each get every
// event; the watch stays armed until the last one leaves.
func TestTwoSubscriptions(t *testing.T) {
	tg := newTarget(t)
	w := Watch{Dev: tg.dev, MountNS: tg.ns, InitTGID: uint32(os.Getpid()), PIDNS: tg.pidns}
	o, first := startSub(t, w)
	second, err := o.Add(w)
	if err != nil {
		t.Fatalf("second Add: %v", err)
	}
	run(t, "cat", tg.path)
	if a, b := opensOf(first.C, tg.ino), opensOf(second.C, tg.ino); len(a) != 1 || len(b) != 1 {
		t.Fatalf("events: first %d, second %d; want 1 each", len(a), len(b))
	}

	first.Close()
	if _, ok := <-first.C; ok {
		t.Fatal("first subscription's channel still open after Close")
	}
	run(t, "cat", tg.path)
	if got := opensOf(second.C, tg.ino); len(got) != 1 {
		t.Fatalf("second subscription got %d events after the first left, want 1", len(got))
	}
	if first.Dropped()+second.Dropped() != 0 {
		t.Fatal("events dropped")
	}
	assertNoLoss(t, o)
}

// The same volume and mount namespace cannot be watched for another init.
func TestAddConflict(t *testing.T) {
	tg := newTarget(t)
	w := Watch{Dev: tg.dev, MountNS: tg.ns, InitTGID: uint32(os.Getpid()), PIDNS: tg.pidns}
	o, _ := startSub(t, w)
	other := exec.Command("sleep", "30")
	if err := other.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { other.Process.Kill(); other.Wait() })
	w.InitTGID = uint32(other.Process.Pid)
	if _, err := o.Add(w); !errors.Is(err, ErrWatchConflict) {
		t.Fatalf("Add for another init: %v, want ErrWatchConflict", err)
	}
}

// sharedPIDNamespace starts a pod-like PID namespace: its first process
// stands in for pause, a sleep for the container's init, and a daemon that
// double-forks after trigger appears and reads path once it has been
// reparented to the first process. It returns the host PIDs of the reaper
// and the init.
func sharedPIDNamespace(t *testing.T, path, trigger string) (reaper, init int) {
	t.Helper()
	script := `sleep 30 & while [ ! -e "$1" ]; do sleep 0.05; done; (sh -c "sleep 0.3; exec cat \"$2\" >/dev/null" &); wait`
	cmd := exec.Command("unshare", "--pid", "--fork", "sh", "-c", script, "sh", trigger, path)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if r := children(cmd.Process.Pid); len(r) == 1 {
			// The reaper's polling loop starts short sleeps of its own;
			// the init is the long one.
			for _, c := range children(r[0]) {
				b, _ := os.ReadFile(filepath.Join("/proc", strconv.Itoa(c), "cmdline"))
				if strings.ReplaceAll(string(b), "\x00", " ") == "sleep 30 " {
					return r[0], c
				}
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("PID namespace did not start")
	return 0, 0
}

// With shareProcessNamespace a double-forked daemon is reparented to the
// pod's pause process, not the container's init. It counts when the watch
// names the sandbox, and only then.
func TestSharedPIDNamespaceReparented(t *testing.T) {
	for _, withSandbox := range []bool{true, false} {
		t.Run(fmt.Sprintf("sandbox=%v", withSandbox), func(t *testing.T) {
			tg := newTarget(t)
			trigger := filepath.Join(t.TempDir(), "go")
			reaper, init := sharedPIDNamespace(t, tg.path, trigger)
			w := Watch{Dev: tg.dev, MountNS: tg.ns, InitTGID: uint32(init), PIDNS: tg.pidns}
			if withSandbox {
				w.SandboxTGID = uint32(reaper)
			}
			o, ch := start(t, w)
			if err := os.WriteFile(trigger, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			time.Sleep(500 * time.Millisecond)
			got := opensOf(ch, tg.ino)
			if withSandbox && len(got) != 1 {
				t.Fatalf("got %d events from the reparented daemon, want 1", len(got))
			}
			if !withSandbox && len(got) != 0 {
				t.Fatalf("got %d events without the sandbox, want 0", len(got))
			}
			assertNoLoss(t, o)
		})
	}
}

// A sandbox outside the init's PID namespace would admit unrelated
// processes, so Add refuses it.
func TestAddRejectsUnsharedSandbox(t *testing.T) {
	tg := newTarget(t)
	o, err := New()
	if err != nil {
		t.Fatal(err)
	}
	defer o.Close()
	other := exec.Command("unshare", "--pid", "--fork", "sleep", "30")
	if err := other.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { other.Process.Kill(); other.Wait() })
	time.Sleep(200 * time.Millisecond)
	w := Watch{Dev: tg.dev, MountNS: tg.ns, InitTGID: uint32(os.Getpid()), PIDNS: tg.pidns, SandboxTGID: uint32(other.Process.Pid)}
	// other is unshare itself, still in this namespace; its child is not.
	if c := children(other.Process.Pid); len(c) == 1 {
		w.SandboxTGID = uint32(c[0])
	} else {
		t.Fatalf("unshare children: %v", c)
	}
	if _, err := o.Add(w); !errors.Is(err, ErrWatchInvalid) {
		t.Fatalf("Add: %v, want ErrWatchInvalid", err)
	}
}

// children lists pid's child processes by their parent PID in
// /proc/<pid>/stat. /proc/<pid>/task/<tid>/children needs
// CONFIG_PROC_CHILDREN, which the kernel matrix's kernels lack.
func children(pid int) []int {
	entries, _ := os.ReadDir("/proc")
	var out []int
	for _, e := range entries {
		n, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		b, err := os.ReadFile(filepath.Join("/proc", e.Name(), "stat"))
		if err != nil {
			continue // exited
		}
		// Fields after comm, which ends at the last ')': state, ppid, ...
		i := strings.LastIndexByte(string(b), ')')
		f := strings.Fields(string(b[i+1:]))
		if len(f) > 1 && f[1] == strconv.Itoa(pid) {
			out = append(out, n)
		}
	}
	return out
}
