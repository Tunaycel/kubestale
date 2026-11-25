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
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/Tunaycel/kubestale/pkg/kubestale"
)

// tmpfsVolume mounts a tmpfs, its own device like a Secret volume, and
// writes the first revision of key.
// expectUnsupported is set by hack/kernel-matrix.sh for kernels that cannot
// run the program; see TestRealUnsupportedKernel.
var expectUnsupported = os.Getenv("KUBESTALE_EXPECT_UNSUPPORTED") == "1"

func tmpfsVolume(t *testing.T) *fixture {
	t.Helper()
	if expectUnsupported {
		t.Skip("kernel without support for the program")
	}
	return mountVolume(t)
}

// Matrix row 12: on a kernel without fexit or the ring buffer, Layer 1
// reports UNSUPPORTED and Layer 0 still runs: a deleted revision held open
// is still reported.
func TestRealUnsupportedKernel(t *testing.T) {
	if !expectUnsupported {
		t.Skip("this kernel is expected to run the program")
	}
	t.Run("nothing held", func(t *testing.T) {
		f := mountVolume(t)
		rep := Check(context.Background(), kubestale.Target{PID: os.Getpid(), MountPath: f.vol, Key: key},
			Options{Wait: time.Second, Window: time.Second})
		want(t, rep, kubestale.Unsupported)
		if rep.Evidence.Layer1Unsupported == "" {
			t.Fatal("no reason given for Layer 1")
		}
	})
	t.Run("old revision held", func(t *testing.T) {
		f := mountVolume(t)
		held, err := os.Open(filepath.Join(f.vol, key))
		if err != nil {
			t.Fatal(err)
		}
		defer held.Close()
		f.rotate("two")
		if err := os.RemoveAll(filepath.Join(f.vol, "..rev1")); err != nil {
			t.Fatal(err)
		}
		rep := Check(context.Background(), kubestale.Target{PID: os.Getpid(), MountPath: f.vol, Key: key},
			Options{Wait: time.Second, Window: time.Second})
		want(t, rep, kubestale.HoldsOldRevision)
	})
}

func mountVolume(t *testing.T) *fixture {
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

// Matrix row 5: a file on another volume can have the inode number of the
// watched revision (tmpfs numbers inodes per superblock, so two fresh
// volumes hand out the same numbers). Opens are matched by device and
// inode together, so reading it must not count.
func TestRealSameInodeOtherDevice(t *testing.T) {
	f := tmpfsVolume(t)
	other := t.TempDir()
	if err := unix.Mount("tmpfs", other, "tmpfs", 0, "size=1m"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unix.Unmount(other, unix.MNT_DETACH) })

	rep := f.check(os.Getpid(), func() {
		ino := f.rotate("two")
		// Create files on the other volume until one has the same number.
		var twin string
		for i := 0; i < 64 && twin == ""; i++ {
			p := filepath.Join(other, "f"+strconv.Itoa(i))
			if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
			var st unix.Stat_t
			if err := unix.Stat(p, &st); err != nil {
				t.Fatal(err)
			}
			if st.Ino == ino {
				twin = p
			}
		}
		if twin == "" {
			t.Fatalf("no file on the other tmpfs got inode %d", ino)
		}
		cat(t, twin)
	})
	want(t, rep, kubestale.NotOpenedWithinWindow)
}

// A mount made later on the volume's parent hides the volume: mountinfo
// still lists it, but the path leads elsewhere. The check would watch the
// hidden volume's device and miss the app's opens, so it must not claim one.
func TestRealHiddenVolume(t *testing.T) {
	f := tmpfsVolume(t)
	parent := t.TempDir()
	vol := filepath.Join(parent, "secret")
	mountOn := func(dir string) {
		t.Helper()
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := unix.Mount("tmpfs", dir, "tmpfs", 0, "size=1m"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { unix.Unmount(dir, unix.MNT_DETACH) })
	}
	mountOn(vol)    // the volume mountinfo finds for the path
	mountOn(parent) // hides it
	if err := os.Mkdir(vol, 0o755); err != nil {
		t.Fatal(err)
	}
	f.vol, f.rev = vol, 0
	f.rotate("one") // in the directory the path leads to

	armed := make(chan struct{}, 1)
	done := make(chan kubestale.Report, 1)
	go func() {
		done <- Check(context.Background(), kubestale.Target{PID: os.Getpid(), MountPath: vol, Key: key},
			Options{Wait: 3 * time.Second, Window: time.Second, Armed: func() { armed <- struct{}{} }})
	}()
	var rep kubestale.Report
	select {
	case <-armed:
		f.rotate("two")
		cat(t, filepath.Join(vol, key))
		rep = <-done
	case rep = <-done:
	}
	want(t, rep, kubestale.Inconclusive)
	if errs := strings.Join(rep.Evidence.Errors, ";"); !strings.Contains(errs, "another mount") {
		t.Fatalf("errors %v do not say the path leads to another mount", rep.Evidence.Errors)
	}
}
