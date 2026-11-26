//go:build linux

package volume

import (
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const pid = 4211

// procRoot builds <tmp>/4211/root/vol, the volume as /proc/<pid>/root shows
// it, with the first revision of password, and returns the proc root and
// the volume directory.
func procRoot(t *testing.T) (string, string) {
	t.Helper()
	proc := t.TempDir()
	vol := filepath.Join(proc, "4211", "root", "vol")
	if err := os.MkdirAll(vol, 0o755); err != nil {
		t.Fatal(err)
	}
	rotate(t, vol, "..rev1", "password", "one")
	return proc, vol
}

func open(t *testing.T, proc, mount string) *Volume {
	t.Helper()
	v, err := Open(proc, pid, mount, mountID(t, proc), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { v.Close() })
	return v
}

// mountID is the ID of the mount the test's directories are on.
func mountID(t *testing.T, dir string) int {
	t.Helper()
	var stx unix.Statx_t
	if err := unix.Statx(unix.AT_FDCWD, dir, 0, unix.STATX_MNT_ID, &stx); err != nil || stx.Mask&unix.STATX_MNT_ID == 0 {
		t.Fatalf("mount ID of %s: %v", dir, err)
	}
	return int(stx.Mnt_id)
}

// A directory on another mount than the one mountinfo names is refused: the
// volume is hidden, and its device is not the one the app opens files on.
func TestOpenChecksTheMount(t *testing.T) {
	proc, _ := procRoot(t)
	if _, err := Open(proc, pid, "/vol", mountID(t, proc)+1, nil); !errors.Is(err, ErrOtherMount) {
		t.Fatalf("Open on another mount: %v, want ErrOtherMount", err)
	}
}

func TestKeyFollowsData(t *testing.T) {
	proc, vol := procRoot(t)
	v := open(t, proc, "/vol")
	if rev, err := v.Revision(); err != nil || rev != "..rev1" {
		t.Fatalf("Revision = %q, %v", rev, err)
	}
	a, err := v.Key("password")
	if err != nil {
		t.Fatal(err)
	}
	if a.Digest != sha256.Sum256([]byte("one")) {
		t.Fatal("digest is not the content's")
	}
	rotate(t, vol, "..rev2", "password", "two")
	b, err := v.Key("password")
	if err != nil {
		t.Fatal(err)
	}
	if a.Ino == b.Ino || a.Digest == b.Digest {
		t.Fatal("inode or digest did not change with the revision")
	}
	if rev, _ := v.Revision(); rev != "..rev2" {
		t.Fatalf("Revision = %q after the swap", rev)
	}
}

// A container that can write to the volume must not be able to point a key
// at a file outside it: absolutely, relatively, or through /proc.
func TestKeyCannotLeaveTheVolume(t *testing.T) {
	proc, vol := procRoot(t)
	outside := filepath.Join(proc, "outside")
	if err := os.WriteFile(outside, []byte("node secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	// An absolute target, including one through /proc, is refused at its
	// first "/" by RESOLVE_BENEATH; a relative one when it climbs out.
	links := map[string]string{
		"absolute":        outside,
		"absolute-proc":   "/proc/self/root" + outside,
		"relative":        "../../../outside",
		"relative-nested": "..rev1/../../../../outside",
	}
	v := open(t, proc, "/vol")
	for name, target := range links {
		if err := os.Symlink(target, filepath.Join(vol, name)); err != nil {
			t.Fatal(err)
		}
		if _, err := v.Key(name); !errors.Is(err, unix.EXDEV) {
			t.Errorf("%s symlink to %s: %v, want EXDEV", name, target, err)
		}
	}
}

// A FIFO would block a read forever, and opening a device can act on the
// node; neither is opened for reading.
func TestKeyMustBeRegular(t *testing.T) {
	proc, vol := procRoot(t)
	if err := unix.Mkfifo(filepath.Join(vol, "fifo"), 0o600); err != nil {
		t.Fatal(err)
	}
	v := open(t, proc, "/vol")
	done := make(chan error, 1)
	go func() { _, err := v.Key("fifo"); done <- err }()
	select {
	case err := <-done:
		if !errors.Is(err, ErrNotRegular) {
			t.Fatalf("Key(fifo) = %v, want ErrNotRegular", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Key blocked on a FIFO")
	}
}

func TestKeyTooLarge(t *testing.T) {
	proc, vol := procRoot(t)
	big := strings.Repeat("x", MaxKeySize+1)
	if err := os.WriteFile(filepath.Join(vol, "big"), []byte(big), 0o600); err != nil {
		t.Fatal(err)
	}
	v := open(t, proc, "/vol")
	if _, err := v.Key("big"); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("Key(big) = %v, want ErrTooLarge", err)
	}
}

// The mount path comes from mountinfo and has no symlinks; one in the
// container's tree is refused rather than followed, so the container cannot
// move the walk elsewhere after Open.
func TestOpenFollowsNoSymlink(t *testing.T) {
	proc, _ := procRoot(t)
	root := filepath.Join(proc, "4211", "root")
	if err := os.Symlink("/vol", filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(proc, pid, "/link", mountID(t, proc), nil); !errors.Is(err, unix.ELOOP) {
		t.Fatalf("Open through a symlink: %v, want ELOOP", err)
	}
}

// The guard runs before every resolution, and its error stops it.
func TestGuardRunsBeforeEveryResolution(t *testing.T) {
	proc, _ := procRoot(t)
	calls, stop := 0, errors.New("stop")
	var fail bool
	v, err := Open(proc, pid, "/vol", mountID(t, proc), func() error {
		calls++
		if fail {
			return stop
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Revision(); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Key("password"); err != nil {
		t.Fatal(err)
	}
	if calls != 3 {
		t.Fatalf("guard ran %d times for Open, Revision and Key", calls)
	}
	fail = true
	if _, err := v.Revision(); !errors.Is(err, stop) {
		t.Fatalf("Revision with a failing guard: %v", err)
	}
}

// The watcher follows the directory Open found.
func TestWatcherOnOpenVolume(t *testing.T) {
	proc, vol := procRoot(t)
	v := open(t, proc, "/vol")
	w, err := v.Watch(NewWatcher)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	rotate(t, vol, "..rev2", "password", "two")
	if e := next(t, w); e.Kind != Swapped {
		t.Fatalf("kind = %d, want Swapped", e.Kind)
	}
}

// Volume holds no descriptor between calls, so removing the directory (the
// kubelet tearing down a pod's volume) still reaches the watcher at once.
func TestWatcherSeesVolumeGone(t *testing.T) {
	proc, vol := procRoot(t)
	v := open(t, proc, "/vol")
	w, err := v.Watch(NewWatcher)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if err := os.RemoveAll(vol); err != nil {
		t.Fatal(err)
	}
	if e := next(t, w); e.Kind != Gone {
		t.Fatalf("kind = %d, want Gone", e.Kind)
	}
}

// A mount path that names another directory than the one Open found is an
// error, not a silent switch to other files.
func TestVolumeReplaced(t *testing.T) {
	proc, vol := procRoot(t)
	v := open(t, proc, "/vol")
	if err := os.Rename(vol, vol+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(vol, 0o755); err != nil {
		t.Fatal(err)
	}
	rotate(t, vol, "..other", "password", "x")
	if _, err := v.Revision(); !errors.Is(err, ErrReplaced) {
		t.Fatalf("Revision after replace: %v, want ErrReplaced", err)
	}
}
