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
	v, err := Open(proc, pid, mount)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { v.Close() })
	return v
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

// An absolute symlink on the way to the mount path resolves inside the
// container's root, not the node's.
func TestOpenResolvesInTheContainersRoot(t *testing.T) {
	proc, _ := procRoot(t)
	root := filepath.Join(proc, "4211", "root")
	if err := os.Symlink("/vol", filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	v := open(t, proc, "/link")
	if rev, err := v.Revision(); err != nil || rev != "..rev1" {
		t.Fatalf("Revision through the symlink = %q, %v", rev, err)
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
