package procfs

import (
	"errors"
	"io/fs"
	"path"
	"strings"
	"testing"
)

// fakeFS maps directories to entries and links to targets, with "/" paths.
type fakeFS struct {
	dirs  map[string][]string
	links map[string]string
	errs  map[string]error
}

func norm(p string) string { return path.Clean(strings.ReplaceAll(p, `\`, "/")) }

func (f fakeFS) ReadDir(name string) ([]string, error) {
	name = norm(name)
	if err := f.errs[name]; err != nil {
		return nil, err
	}
	d, ok := f.dirs[name]
	if !ok {
		return nil, fs.ErrNotExist
	}
	return d, nil
}

func (f fakeFS) Readlink(name string) (string, error) {
	l, ok := f.links[norm(name)]
	if !ok {
		return "", fs.ErrNotExist
	}
	return l, nil
}

func procFixture() fakeFS {
	return fakeFS{
		dirs: map[string][]string{
			"/proc":       {"1", "42", "43", "self", "99"},
			"/proc/42/fd": {"0", "3", "4", "5", "6"},
		},
		links: map[string]string{
			"/proc/1/ns/mnt":  "mnt:[4026531841]",
			"/proc/42/ns/mnt": "mnt:[4026532219]",
			"/proc/43/ns/mnt": "mnt:[4026532219]",
			"/proc/42/fd/0":   "/dev/null",
			"/proc/42/fd/3":   "/etc/secret/..2026_11_14_10_00_00.1/db-pass (deleted)",
			"/proc/42/fd/4":   "/etc/secret/..2026_11_14_11_00_00.2/db-pass",
			"/proc/42/fd/5":   "/etc/secretive/x (deleted)",
			"/proc/42/fd/6":   "/tmp/scratch (deleted)",
		},
	}
}

func TestProcessesInMountNS(t *testing.T) {
	pids, err := ProcessesInMountNS(procFixture(), "/proc", 4026532219)
	if err != nil {
		t.Fatal(err)
	}
	if len(pids) != 2 || pids[0] != 42 || pids[1] != 43 {
		t.Fatalf("got %v, want [42 43]", pids)
	}
}

func TestHeldDeleted(t *testing.T) {
	got, err := HeldDeleted(procFixture(), "/proc", 42, "/etc/secret/")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].FD != 3 {
		t.Fatalf("got %+v, want only fd 3", got)
	}
}

func TestHeldDeletedExitedProcess(t *testing.T) {
	got, err := HeldDeleted(procFixture(), "/proc", 77, "/etc/secret")
	if err != nil || got != nil {
		t.Fatalf("exited process: got %v, %v; want nothing and no error", got, err)
	}
}

func TestHeldDeletedUnreadable(t *testing.T) {
	f := procFixture()
	f.errs = map[string]error{"/proc/42/fd": errors.New("permission denied")}
	if _, err := HeldDeleted(f, "/proc", 42, "/etc/secret"); err == nil {
		t.Fatal("an unreadable fd table must be an error, not an empty result")
	}
}
