package procfs

import (
	"errors"
	"io/fs"
	"path"
	"strings"
	"syscall"
	"testing"
)

// fakeFS maps directories to entries, links to targets, files to contents and
// fd links to the device of the file they name, with "/" paths.
type fakeFS struct {
	dirs  map[string][]string
	links map[string]string
	files map[string]string
	devs  map[string]string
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
	name = norm(name)
	if err := f.errs[name]; err != nil {
		return "", err
	}
	l, ok := f.links[name]
	if !ok {
		return "", fs.ErrNotExist
	}
	return l, nil
}

func (f fakeFS) ReadFile(name string) ([]byte, error) {
	name = norm(name)
	if err := f.errs[name]; err != nil {
		return nil, err
	}
	if s, ok := f.files[name]; ok {
		return []byte(s), nil
	}
	// Every process the fixture lists has a stat; its parent defaults to 1.
	if strings.HasSuffix(name, "/stat") {
		return []byte("7 (sh) S 1 7 7 0"), nil
	}
	return nil, fs.ErrNotExist
}

func (f fakeFS) Dev(name string) (string, error) {
	name = norm(name)
	if err := f.errs["dev:"+name]; err != nil {
		return "", err
	}
	d, ok := f.devs[name]
	if !ok {
		return "", fs.ErrNotExist
	}
	return d, nil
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

func TestContainerProcesses(t *testing.T) {
	pids, err := ContainerProcesses(procFixture(), "/proc", 42, 4026532219)
	if err != nil {
		t.Fatal(err)
	}
	if len(pids) != 2 || pids[0] != 42 || pids[1] != 43 {
		t.Fatalf("got %v, want [42 43]", pids)
	}
}

// A descendant of the init that moved to a mount namespace of its own
// (unshare -m) is still the container's.
func TestContainerProcessesFollowsDescendants(t *testing.T) {
	f := procFixture()
	f.dirs["/proc"] = append(f.dirs["/proc"], "50", "51")
	f.links["/proc/50/ns/mnt"] = "mnt:[4026539999]"
	f.links["/proc/51/ns/mnt"] = "mnt:[4026539999]"
	f.files = map[string]string{
		"/proc/50/stat": "50 (unshare) S 42 50 50 0",
		"/proc/51/stat": "51 (app (x)) S 50 50 50 0",
		"/proc/42/stat": "42 (init) S 7 42 42 0",
	}
	pids, err := ContainerProcesses(f, "/proc", 42, 4026532219)
	if err != nil {
		t.Fatal(err)
	}
	if want := []int{42, 43, 50, 51}; !equal(pids, want) {
		t.Fatalf("got %v, want %v", pids, want)
	}
}

// A process whose namespace cannot be read might be the container's: the
// listing says so instead of leaving it out.
func TestContainerProcessesUnreadable(t *testing.T) {
	f := procFixture()
	f.dirs["/proc"] = append(f.dirs["/proc"], "60")
	f.errs = map[string]error{"/proc/60/ns/mnt": fs.ErrPermission}
	pids, err := ContainerProcesses(f, "/proc", 42, 4026532219)
	if err == nil {
		t.Fatal("an unreadable process must be reported, not skipped")
	}
	if !equal(pids, []int{42, 43}) {
		t.Fatalf("readable processes: got %v, want [42 43]", pids)
	}
}

// A process the scanner may not read (an LSM profile that confines ptrace to
// its peers) is skipped when its cgroups are outside the container's, and
// reported when they are inside or it descends from the init.
func TestContainerProcessesUnreadableOutside(t *testing.T) {
	f := procFixture()
	f.dirs["/proc"] = append(f.dirs["/proc"], "60", "64")
	f.errs = map[string]error{"/proc/60/ns/mnt": fs.ErrPermission, "/proc/64/ns/mnt": fs.ErrPermission}
	f.files = map[string]string{
		"/proc/42/cgroup": "0::/kubepods/pod1/ctr1\n",
		"/proc/60/cgroup": "0::/system.slice/containerd.service\n",
		"/proc/64/cgroup": "0::/kubepods/pod1/ctr1\n",
	}
	pids, err := ContainerProcesses(f, "/proc", 42, 4026532219)
	if err == nil || !strings.Contains(err.Error(), "pid 64") || strings.Contains(err.Error(), "pid 60") {
		t.Fatalf("got %v; want an error naming pid 64 only", err)
	}
	if !equal(pids, []int{42, 43}) {
		t.Fatalf("got %v, want [42 43]", pids)
	}

	delete(f.errs, "/proc/64/ns/mnt")
	f.dirs["/proc"] = append(f.dirs["/proc"], "65")
	f.errs["/proc/65/ns/mnt"] = fs.ErrPermission
	f.files["/proc/65/stat"] = "65 (worker) S 42 65 65 0"
	f.files["/proc/65/cgroup"] = "0::/elsewhere\n"
	f.links["/proc/64/ns/mnt"] = "mnt:[1]"
	if _, err := ContainerProcesses(f, "/proc", 42, 4026532219); err == nil || !strings.Contains(err.Error(), "pid 65") {
		t.Fatalf("got %v; want an error naming the init's child 65", err)
	}
}

func TestInCgroups(t *testing.T) {
	v1 := map[string]string{"4:memory": "/kubepods/pod1/ctr1", "1:name=systemd": "/kubepods/pod1/ctr1"}
	cases := []struct {
		name string
		cg   map[string]string
		want bool
	}{
		{"same", map[string]string{"4:memory": "/kubepods/pod1/ctr1"}, true},
		{"below", map[string]string{"4:memory": "/kubepods/pod1/ctr1/sub"}, true},
		{"sibling prefix", map[string]string{"4:memory": "/kubepods/pod1/ctr10"}, false},
		{"elsewhere", map[string]string{"4:memory": "/system.slice", "1:name=systemd": "/init.scope"}, false},
		{"unknown", nil, true},
	}
	for _, c := range cases {
		if got := inCgroups(c.cg, v1); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
	if !inCgroups(map[string]string{"0:": "/x"}, nil) {
		t.Error("unknown init cgroups must count as inside")
	}
}

// A process whose parent cannot be read might descend from the init.
func TestContainerProcessesUnreadableStat(t *testing.T) {
	f := procFixture()
	f.dirs["/proc"] = append(f.dirs["/proc"], "63")
	f.links["/proc/63/ns/mnt"] = "mnt:[4026539999]"
	f.errs = map[string]error{"/proc/63/stat": fs.ErrPermission}
	if _, err := ContainerProcesses(f, "/proc", 42, 4026532219); err == nil {
		t.Fatal("an unreadable stat must be reported, not skipped")
	}
}

// A process that exits, or is a zombie, during the listing is not an error.
func TestContainerProcessesExited(t *testing.T) {
	f := procFixture()
	f.dirs["/proc"] = append(f.dirs["/proc"], "61", "62")
	f.links["/proc/62/ns/mnt"] = "mnt:[4026532219]"
	f.errs = map[string]error{"/proc/62/stat": syscall.ESRCH}
	pids, err := ContainerProcesses(f, "/proc", 42, 4026532219)
	if err != nil {
		t.Fatal(err)
	}
	if !equal(pids, []int{42, 43}) {
		t.Fatalf("got %v, want [42 43]", pids)
	}
}

func TestParentPID(t *testing.T) {
	got, err := ParentPID([]byte("51 (a) b) c) S 50 50 50 0"))
	if err != nil || got != 50 {
		t.Fatalf("got %d, %v; want 50", got, err)
	}
	if _, err := ParentPID([]byte("51 (a)")); err == nil {
		t.Fatal("a stat without ppid must be an error")
	}
}

func TestHeldDeleted(t *testing.T) {
	got, err := HeldDeleted(procFixture(), "/proc", 42, "/etc/secret/", "0:69")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].FD != 3 {
		t.Fatalf("got %+v, want only fd 3", got)
	}
}

// A process whose paths differ from the init's (chrooted, or in a mount
// namespace of its own) names the revision under another path. The device
// decides, and only for a path through a revision directory.
func TestHeldDeletedOtherPath(t *testing.T) {
	f := procFixture()
	f.dirs["/proc/42/fd"] = []string{"7", "8", "9"}
	f.links["/proc/42/fd/7"] = "/jail/etc/secret/..2026_11_14_10_00_00.1/db-pass (deleted)"
	f.links["/proc/42/fd/8"] = "/other/..2026_11_14_10_00_00.1/db-pass (deleted)"
	f.links["/proc/42/fd/9"] = "/var/log/app.log (deleted)"
	f.devs = map[string]string{
		"/proc/42/fd/7": "0:69",
		"/proc/42/fd/8": "0:70",
		"/proc/42/fd/9": "0:69",
	}
	got, err := HeldDeleted(f, "/proc", 42, "/etc/secret", "0:69")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].FD != 7 {
		t.Fatalf("got %+v, want only fd 7", got)
	}
}

func TestHeldDeletedExitedProcess(t *testing.T) {
	got, err := HeldDeleted(procFixture(), "/proc", 77, "/etc/secret", "0:69")
	if err != nil || got != nil {
		t.Fatalf("exited process: got %v, %v; want nothing and no error", got, err)
	}
}

func TestHeldDeletedUnreadable(t *testing.T) {
	f := procFixture()
	f.errs = map[string]error{"/proc/42/fd": errors.New("permission denied")}
	if _, err := HeldDeleted(f, "/proc", 42, "/etc/secret", "0:69"); err == nil {
		t.Fatal("an unreadable fd table must be an error, not an empty result")
	}
}

// A descriptor link that cannot be read is not a closed descriptor.
func TestHeldDeletedUnreadableLink(t *testing.T) {
	f := procFixture()
	f.errs = map[string]error{"/proc/42/fd/5": fs.ErrPermission}
	got, err := HeldDeleted(f, "/proc", 42, "/etc/secret", "0:69")
	if err == nil {
		t.Fatal("an unreadable descriptor must be an error")
	}
	if len(got) != 1 || got[0].FD != 3 {
		t.Fatalf("descriptors read before it: got %+v, want fd 3", got)
	}
}

// A descriptor closed between the listing and the read holds nothing.
func TestHeldDeletedClosedLink(t *testing.T) {
	f := procFixture()
	f.dirs["/proc/42/fd"] = append(f.dirs["/proc/42/fd"], "10")
	got, err := HeldDeleted(f, "/proc", 42, "/etc/secret", "0:69")
	if err != nil || len(got) != 1 {
		t.Fatalf("got %+v, %v; want fd 3 and no error", got, err)
	}
}

func equal(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
