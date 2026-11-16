//go:build linux && integration

// Integration tests run Check with the real eBPF program against a real
// tmpfs volume rotated the way the kubelet's AtomicWriter does it. They need
// root and run with `make test-integration`.

package check

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/Tunaycel/kubestale/pkg/kubestale"
)

// tmpfsVolume mounts a tmpfs, its own device like a Secret volume, and
// writes the first revision of key.
func tmpfsVolume(t *testing.T) *fixture {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Fatal("integration tests need root to load the eBPF program")
	}
	dir := t.TempDir()
	if err := unix.Mount("tmpfs", dir, "tmpfs", 0, "size=1m"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unix.Unmount(dir, unix.MNT_DETACH) })
	f := &fixture{t: t, vol: dir}
	f.rotate("one")
	return f
}

// check runs Check on the real /proc with init as the container's init and
// calls during once the setup is done.
func (f *fixture) check(init int, during func()) kubestale.Report {
	f.t.Helper()
	done := make(chan kubestale.Report)
	armed := make(chan struct{})
	go func() {
		done <- Check(context.Background(), kubestale.Target{PID: init, MountPath: f.vol, Key: key},
			Options{Wait: 10 * time.Second, Window: time.Second, Armed: func() { close(armed) }})
	}()
	select {
	case <-armed:
	case rep := <-done:
		f.t.Fatalf("Check returned before arming: %s (%s)", rep.Verdict, rep.Reason)
	}
	during()
	return <-done
}

func cat(t *testing.T, p string) int {
	t.Helper()
	c := exec.Command("cat", p)
	if out, err := c.CombinedOutput(); err != nil {
		t.Fatalf("cat: %v\n%s", err, out)
	}
	return c.Process.Pid
}

// The container's own process reads the new revision after the swap.
func TestRealOpenedNewRevision(t *testing.T) {
	f := tmpfsVolume(t)
	var reader int
	rep := f.check(os.Getpid(), func() {
		f.rotate("two")
		reader = cat(t, filepath.Join(f.vol, key))
	})
	want(t, rep, kubestale.OpenedNewRevision)
	if o := rep.Evidence.Opens; len(o) != 1 || o[0].PID != uint32(reader) || o[0].Comm != "cat" {
		t.Fatalf("opens %+v, want cat pid %d", o, reader)
	}
}

// Nobody reads the file after the swap.
func TestRealNotOpened(t *testing.T) {
	f := tmpfsVolume(t)
	rep := f.check(os.Getpid(), func() { f.rotate("two") })
	want(t, rep, kubestale.NotOpenedWithinWindow)
}

// A reader outside the init's lineage, like an exec probe, does not count.
func TestRealExecProbeDoesNotCount(t *testing.T) {
	f := tmpfsVolume(t)
	init := exec.Command("sleep", "30")
	if err := init.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { init.Process.Kill(); init.Wait() })
	rep := f.check(init.Process.Pid, func() {
		f.rotate("two")
		cat(t, filepath.Join(f.vol, key))
	})
	want(t, rep, kubestale.NotOpenedWithinWindow)
}

// A process that keeps the first revision open is reported by Layer 0 at
// the end of the window.
func TestRealHoldsOldRevision(t *testing.T) {
	f := tmpfsVolume(t)
	held, err := os.Open(filepath.Join(f.vol, key))
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	rep := f.check(os.Getpid(), func() {
		f.rotate("two")
		// The kubelet deletes the old revision directory after the swap.
		if err := os.RemoveAll(filepath.Join(f.vol, "..rev1")); err != nil {
			t.Fatal(err)
		}
	})
	want(t, rep, kubestale.HoldsOldRevision)
}
