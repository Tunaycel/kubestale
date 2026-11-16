//go:build linux

package volume

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// rotate performs the kubelet AtomicWriter's update of key in dir: write the
// new revision directory, point ..data_tmp at it, rename it over ..data.
func rotate(t *testing.T, dir, rev, key, content string) {
	t.Helper()
	if err := os.Mkdir(filepath.Join(dir, rev), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, rev, key), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	tmp := filepath.Join(dir, DataLink+"_tmp")
	if err := os.Symlink(rev, tmp); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, filepath.Join(dir, DataLink)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(dir, key)); os.IsNotExist(err) {
		if err := os.Symlink(filepath.Join(DataLink, key), filepath.Join(dir, key)); err != nil {
			t.Fatal(err)
		}
	}
}

func next(t *testing.T, w Watcher) Event {
	t.Helper()
	select {
	case e, ok := <-w.Events():
		if !ok {
			t.Fatal("events closed")
		}
		return e
	case <-time.After(2 * time.Second):
		t.Fatal("no event")
	}
	return Event{}
}

func TestWatcherSeesSwapOnly(t *testing.T) {
	dir := t.TempDir()
	rotate(t, dir, "..rev1", "password", "one")
	w, err := NewWatcher(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()

	before := MonoNow()
	rotate(t, dir, "..rev2", "password", "two")
	e := next(t, w)
	if e.Kind != Swapped {
		t.Fatalf("kind = %d, want Swapped", e.Kind)
	}
	if e.MonoNs < before {
		t.Fatalf("MonoNs %d before the rotation started (%d)", e.MonoNs, before)
	}
	// Creating the revision directory and ..data_tmp must not count.
	select {
	case e := <-w.Events():
		t.Fatalf("extra event %+v", e)
	case <-time.After(200 * time.Millisecond):
	}
}

func TestWatcherGone(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "vol")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	w, err := NewWatcher(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	if e := next(t, w); e.Kind != Gone {
		t.Fatalf("kind = %d, want Gone", e.Kind)
	}
}

func TestWatcherCloseWithUnreadEvents(t *testing.T) {
	dir := t.TempDir()
	rotate(t, dir, "..rev1", "k", "1")
	w, err := NewWatcher(dir)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 40 { // more than the channel holds
		rotate(t, dir, "..r"+strconv.Itoa(i), "k", "x")
	}
	done := make(chan error)
	go func() { done <- w.Close() }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Close blocked on an unread event")
	}
}

func TestKeyInodeFollowsData(t *testing.T) {
	dir := t.TempDir()
	rotate(t, dir, "..rev1", "password", "one")
	a, err := KeyInode(dir, "password")
	if err != nil {
		t.Fatal(err)
	}
	rotate(t, dir, "..rev2", "password", "two")
	b, err := KeyInode(dir, "password")
	if err != nil {
		t.Fatal(err)
	}
	if a == b {
		t.Fatal("inode did not change with the revision")
	}
}
