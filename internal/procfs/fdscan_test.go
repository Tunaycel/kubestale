package procfs

import (
	"errors"
	"io/fs"
	"path"
	"strings"
	"syscall"
	"testing"
)

// fakeFS maps directories to entries, links to targets and files to contents,
// with "/" paths. errs makes a path fail.
type fakeFS struct {
	dirs  map[string][]string
	links map[string]string
	files map[string]string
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

// The init's mounts: a Secret on its own tmpfs, two ConfigMaps on the node's
// disk (same device, different roots).
const initMountinfo = `1 0 0:180 / / rw - overlay overlay rw
2 1 0:69 / /etc/secret ro - tmpfs tmpfs rw
3 1 8:1 /var/lib/kubelet/pods/u/volumes/kubernetes.io~configmap/a /etc/a ro - ext4 /dev/sda1 rw
4 1 8:1 /var/lib/kubelet/pods/u/volumes/kubernetes.io~configmap/b /etc/b ro - ext4 /dev/sda1 rw
`

func mounts(t *testing.T) []Mount {
	t.Helper()
	ms, err := ParseMountinfo(strings.NewReader(initMountinfo))
	if err != nil {
		t.Fatal(err)
	}
	return ms
}

func mountByID(t *testing.T, id int) Mount {
	t.Helper()
	for _, m := range mounts(t) {
		if m.ID == id {
			return m
		}
	}
	t.Fatalf("no mount %d", id)
	return Mount{}
}

func fdinfo(mnt string) string { return "pos:\t0\nflags:\t0100000\nmnt_id:\t" + mnt + "\n" }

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
		files: map[string]string{
			"/proc/42/stat":      "42 (init) S 7 42 42 0",
			"/proc/42/mountinfo": initMountinfo,
			"/proc/42/fdinfo/3":  fdinfo("2"),
			"/proc/42/fdinfo/4":  fdinfo("2"),
			"/proc/42/fdinfo/5":  fdinfo("1"),
			"/proc/42/fdinfo/6":  fdinfo("1"),
		},
		errs: map[string]error{},
	}
}

// --- which processes --------------------------------------------------------

func TestContainerProcesses(t *testing.T) {
	pids, err := ContainerProcesses(procFixture(), "/proc", 42, 4026532219)
	if err != nil {
		t.Fatal(err)
	}
	if !equal(pids, []int{42, 43}) {
		t.Fatalf("got %v, want [42 43]", pids)
	}
}

// N3: a descendant of the init that moved to a mount namespace of its own
// (unshare -m) is still the container's.
func TestContainerProcessesFollowsDescendants(t *testing.T) {
	f := procFixture()
	f.dirs["/proc"] = append(f.dirs["/proc"], "50", "51")
	f.links["/proc/50/ns/mnt"] = "mnt:[4026539999]"
	f.links["/proc/51/ns/mnt"] = "mnt:[4026539999]"
	f.files["/proc/50/stat"] = "50 (unshare) S 42 50 50 0"
	f.files["/proc/51/stat"] = "51 (app (x)) S 50 50 50 0"
	pids, err := ContainerProcesses(f, "/proc", 42, 4026532219)
	if err != nil {
		t.Fatal(err)
	}
	if want := []int{42, 43, 50, 51}; !equal(pids, want) {
		t.Fatalf("got %v, want %v", pids, want)
	}
}

// N1: a process whose namespace cannot be read might be the container's: the
// listing says so instead of leaving it out.
func TestContainerProcessesUnreadable(t *testing.T) {
	f := procFixture()
	f.dirs["/proc"] = append(f.dirs["/proc"], "60")
	f.errs["/proc/60/ns/mnt"] = fs.ErrPermission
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
	f.dirs["/proc"] = append(f.dirs["/proc"], "7", "60", "64", "65")
	f.links["/proc/7/ns/mnt"] = "mnt:[4026531841]"
	f.files["/proc/7/cgroup"] = "0::/system.slice/containerd.service\n" // the shim
	f.files["/proc/42/cgroup"] = "0::/kubepods/pod1/ctr1\n"
	f.files["/proc/60/cgroup"] = "0::/system.slice/containerd.service\n"
	f.files["/proc/64/cgroup"] = "0::/kubepods/pod1/ctr1\n"
	f.files["/proc/65/stat"] = "65 (worker) S 42 65 65 0"
	f.files["/proc/65/cgroup"] = "0::/elsewhere\n"
	for _, p := range []string{"60", "64", "65"} {
		f.errs["/proc/"+p+"/ns/mnt"] = fs.ErrPermission
	}
	pids, err := ContainerProcesses(f, "/proc", 42, 4026532219)
	if err == nil || !strings.Contains(err.Error(), "2 process(es)") || strings.Contains(err.Error(), "pid 60") {
		t.Fatalf("got %v; want pids 64 and 65 reported, not 60", err)
	}
	if !equal(pids, []int{42, 43}) {
		t.Fatalf("got %v, want [42 43]", pids)
	}
}

// A hierarchy where the init sits where its shim sits (a cgroup inherited
// from the runtime) does not tell the container apart and is ignored; a
// systemd init's /init.scope is the container's cgroup.
func TestContainerCgroups(t *testing.T) {
	f := procFixture()
	f.files["/proc/42/cgroup"] = "0::/system.slice/containerd.service\n4:memory:/kubepods/pod1/ctr1/init.scope\n"
	f.files["/proc/7/cgroup"] = "0::/system.slice/containerd.service\n4:memory:/system.slice\n"
	got := containerCgroups(f, "/proc", 42, map[int]int{42: 7})
	if len(got) != 1 || got["4:memory"] != "/kubepods/pod1/ctr1" {
		t.Fatalf("got %v, want only 4:memory -> /kubepods/pod1/ctr1", got)
	}
	f.files["/proc/42/cgroup"] = "0::/\n"
	if got := containerCgroups(f, "/proc", 42, map[int]int{42: 7}); got != nil {
		t.Fatalf("root cgroup: got %v, want nil (unknown)", got)
	}
}

func TestInCgroups(t *testing.T) {
	ctr := map[string]string{"4:memory": "/kubepods/pod1/ctr1", "1:name=systemd": "/kubepods/pod1/ctr1"}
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
		if got := inCgroups(c.cg, ctr); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
	if !inCgroups(map[string]string{"0:": "/x"}, nil) {
		t.Error("unknown container cgroups must count as inside")
	}
}

// A process whose parent cannot be read might descend from the init.
func TestContainerProcessesUnreadableStat(t *testing.T) {
	f := procFixture()
	f.dirs["/proc"] = append(f.dirs["/proc"], "63")
	f.links["/proc/63/ns/mnt"] = "mnt:[4026539999]"
	f.errs["/proc/63/stat"] = fs.ErrPermission
	if _, err := ContainerProcesses(f, "/proc", 42, 4026532219); err == nil {
		t.Fatal("an unreadable stat must be reported, not skipped")
	}
}

// A process that exits, or is a zombie, during the listing is not an error.
func TestContainerProcessesExited(t *testing.T) {
	f := procFixture()
	f.dirs["/proc"] = append(f.dirs["/proc"], "61", "62", "66")
	f.links["/proc/62/ns/mnt"] = "mnt:[4026532219]"
	f.errs["/proc/62/stat"] = syscall.ESRCH
	f.files["/proc/66/stat"] = "66 (dead) Z 42 66 66 0"
	f.dirs["/proc/66/task"] = []string{"66"}
	pids, err := ContainerProcesses(f, "/proc", 42, 4026532219)
	if err != nil {
		t.Fatal(err)
	}
	if !equal(pids, []int{42, 43}) {
		t.Fatalf("got %v, want [42 43]", pids)
	}
}

// A leader that exited while its threads run reads as a zombie without
// namespaces; its threads may hold the file.
func TestContainerProcessesZombieLeader(t *testing.T) {
	f := procFixture()
	f.dirs["/proc"] = append(f.dirs["/proc"], "67")
	f.files["/proc/67/stat"] = "67 (app) Z 42 67 67 0"
	f.dirs["/proc/67/task"] = []string{"67", "68"}
	if _, err := ContainerProcesses(f, "/proc", 42, 4026532219); err == nil || !strings.Contains(err.Error(), "pid 67") {
		t.Fatalf("got %v; want pid 67 reported", err)
	}
}

// A listing without the init cannot be the container's whole process tree.
func TestContainerProcessesInitMissing(t *testing.T) {
	f := procFixture()
	f.dirs["/proc"] = []string{"1", "43"}
	if _, err := ContainerProcesses(f, "/proc", 42, 4026532219); err == nil {
		t.Fatal("a listing without the init must be an error")
	}
}

func TestStatState(t *testing.T) {
	st, ppid, err := StatState([]byte("51 (a) b) c) S 50 50 50 0"))
	if err != nil || st != 'S' || ppid != 50 {
		t.Fatalf("got %c %d %v; want S 50", st, ppid, err)
	}
	if _, _, err := StatState([]byte("51 (a)")); err == nil {
		t.Fatal("a stat without state and ppid must be an error")
	}
}

func TestDescendsStopsOnCycle(t *testing.T) {
	if descends(map[int]int{5: 6, 6: 5}, 5, 42) {
		t.Fatal("a cycle must not descend from the init")
	}
}

// --- which descriptors ------------------------------------------------------

func TestHeldDeleted(t *testing.T) {
	got, err := HeldDeleted(procFixture(), "/proc", 42, mountByID(t, 2), mounts(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].FD != 3 {
		t.Fatalf("got %+v, want only fd 3", got)
	}
}

// Two ConfigMaps on the node's disk share a device; only the target's root
// counts.
func TestHeldDeletedOtherVolumeSameDisk(t *testing.T) {
	f := procFixture()
	f.dirs["/proc/42/fd"] = []string{"7", "8"}
	f.links["/proc/42/fd/7"] = "/etc/b/..2026_11_14_10_00_00.1/key (deleted)"
	f.links["/proc/42/fd/8"] = "/etc/a/..2026_11_14_10_00_00.1/key (deleted)"
	f.files["/proc/42/fdinfo/7"] = fdinfo("4")
	f.files["/proc/42/fdinfo/8"] = fdinfo("3")
	got, err := HeldDeleted(f, "/proc", 42, mountByID(t, 3), mounts(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].FD != 8 {
		t.Fatalf("got %+v, want only fd 8", got)
	}
}

// N4: a chrooted holder names the revision under a path outside the mount
// path, and its own mountinfo is relative to the chroot. The mount decides.
func TestHeldDeletedChrooted(t *testing.T) {
	f := procFixture()
	f.dirs["/proc/44/fd"] = []string{"3"}
	f.links["/proc/44/fd/3"] = "/jail/etc/secret/..2026_11_14_10_00_00.1/db (deleted)"
	f.files["/proc/44/fdinfo/3"] = fdinfo("2")
	f.files["/proc/44/mountinfo"] = "2 1 0:69 / /secret ro - tmpfs tmpfs rw\n"
	got, err := HeldDeleted(f, "/proc", 44, mountByID(t, 2), mounts(t))
	if err != nil || len(got) != 1 {
		t.Fatalf("got %+v, %v; want fd 3", got, err)
	}
}

// A holder whose mountinfo no longer lists the mount (it is outside its root)
// is matched against the init's mounts.
func TestHeldDeletedMountOnlyInInitTable(t *testing.T) {
	f := procFixture()
	f.dirs["/proc/44/fd"] = []string{"3"}
	f.links["/proc/44/fd/3"] = "/etc/secret/..2026_11_14_10_00_00.1/db (deleted)"
	f.files["/proc/44/fdinfo/3"] = fdinfo("2")
	f.files["/proc/44/mountinfo"] = "9 1 0:5 / / rw - tmpfs tmpfs rw\n"
	got, err := HeldDeleted(f, "/proc", 44, mountByID(t, 2), mounts(t))
	if err != nil || len(got) != 1 {
		t.Fatalf("got %+v, %v; want fd 3", got, err)
	}
}

// A sandbox that mounts its own tmpfs at the same path is another volume.
func TestHeldDeletedSamePathOtherMount(t *testing.T) {
	f := procFixture()
	f.dirs["/proc/44/fd"] = []string{"3", "4"}
	f.links["/proc/44/fd/3"] = "/etc/secret/x (deleted)"
	f.links["/proc/44/fd/4"] = "/memfd:buf (deleted)"
	f.files["/proc/44/fdinfo/3"] = fdinfo("12")
	f.files["/proc/44/fdinfo/4"] = fdinfo("99")
	f.files["/proc/44/mountinfo"] = "12 1 0:77 / /etc/secret rw - tmpfs tmpfs rw\n"
	got, err := HeldDeleted(f, "/proc", 44, mountByID(t, 2), mounts(t))
	if err != nil || len(got) != 0 {
		t.Fatalf("got %+v, %v; want nothing and no error", got, err)
	}
}

// A subPath of the same volume is pinned to one revision: its file reads as
// deleted after every rotation, which says nothing about the whole volume.
func TestHeldDeletedSubPathOfSameVolume(t *testing.T) {
	f := procFixture()
	f.dirs["/proc/44/fd"] = []string{"3"}
	f.links["/proc/44/fd/3"] = "/etc/app/password (deleted)"
	f.files["/proc/44/fdinfo/3"] = fdinfo("13")
	f.files["/proc/44/mountinfo"] = "13 1 0:69 /..2026_11_14_10_00_00.1/password//deleted /etc/app/password ro - tmpfs tmpfs rw\n"
	got, err := HeldDeleted(f, "/proc", 44, mountByID(t, 2), mounts(t))
	if err != nil || len(got) != 0 {
		t.Fatalf("got %+v, %v; want nothing and no error", got, err)
	}
}

// A revision opened through a mount that is in neither table (detached since)
// cannot be ruled out.
func TestHeldDeletedDetachedMount(t *testing.T) {
	f := procFixture()
	f.dirs["/proc/44/fd"] = []string{"3"}
	f.links["/proc/44/fd/3"] = "/sandbox/..2026_11_14_10_00_00.1/db (deleted)"
	f.files["/proc/44/fdinfo/3"] = fdinfo("77")
	f.files["/proc/44/mountinfo"] = "9 1 0:5 / / rw - tmpfs tmpfs rw\n"
	if _, err := HeldDeleted(f, "/proc", 44, mountByID(t, 2), mounts(t)); err == nil {
		t.Fatal("a revision on an unknown mount must be an error")
	}
}

func TestHeldDeletedExitedProcess(t *testing.T) {
	got, err := HeldDeleted(procFixture(), "/proc", 77, mountByID(t, 2), mounts(t))
	if err != nil || got != nil {
		t.Fatalf("exited process: got %v, %v; want nothing and no error", got, err)
	}
}

func TestHeldDeletedUnreadable(t *testing.T) {
	f := procFixture()
	f.errs["/proc/42/fd"] = errors.New("permission denied")
	if _, err := HeldDeleted(f, "/proc", 42, mountByID(t, 2), mounts(t)); err == nil {
		t.Fatal("an unreadable fd table must be an error, not an empty result")
	}
}

// N2: a descriptor link that cannot be read is not a closed descriptor, and
// the descriptors after it are still read.
func TestHeldDeletedUnreadableLink(t *testing.T) {
	f := procFixture()
	f.dirs["/proc/42/fd"] = []string{"0", "5", "3"}
	f.errs["/proc/42/fd/5"] = fs.ErrPermission
	got, err := HeldDeleted(f, "/proc", 42, mountByID(t, 2), mounts(t))
	if err == nil {
		t.Fatal("an unreadable descriptor must be an error")
	}
	if len(got) != 1 || got[0].FD != 3 {
		t.Fatalf("descriptors after it: got %+v, want fd 3", got)
	}
}

func TestHeldDeletedUnreadableFdinfo(t *testing.T) {
	f := procFixture()
	f.errs["/proc/42/fdinfo/3"] = fs.ErrPermission
	if _, err := HeldDeleted(f, "/proc", 42, mountByID(t, 2), mounts(t)); err == nil {
		t.Fatal("an unreadable fdinfo must be an error")
	}
}

// A descriptor closed between the listing and the read holds nothing.
func TestHeldDeletedClosedLink(t *testing.T) {
	f := procFixture()
	f.dirs["/proc/42/fd"] = append(f.dirs["/proc/42/fd"], "10")
	got, err := HeldDeleted(f, "/proc", 42, mountByID(t, 2), mounts(t))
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

// --- mapped files (B2) ------------------------------------------------------

const maps = `7f0000000000-7f0000001000 r--s 00000000 00:45 12 /etc/secret/..2026_11_14_10_00_00.1/db-pass (deleted)
7f0000001000-7f0000002000 r--s 00000000 00:45 12 /etc/secret/..2026_11_14_10_00_00.1/db-pass (deleted)
7f0000002000-7f0000003000 r--s 00000000 00:45 13 /etc/secret/..2026_11_14_11_00_00.2/db-pass
7f0000003000-7f0000004000 r--s 00000000 00:45 14 /etc/app/password (deleted)
7f0000004000-7f0000005000 r--s 00000000 00:46 15 /etc/other/..2026_11_14_10_00_00.1/k (deleted)
7f0000005000-7f0000006000 r--s 00000000 00:45 16 /jail/etc/secret/..2026_11_14_10_00_00.1/my key (deleted)
7f0000006000-7f0000007000 rw-p 00000000 00:00 0 
`

// A process that mapped a revision and closed the descriptor still reads
// the old content.
func TestHeldMapped(t *testing.T) {
	f := procFixture()
	f.files["/proc/42/maps"] = maps
	other := mountByID(t, 2)
	other.Minor = 70 // maps prints 0:70 as 00:46
	got, err := HeldMapped(f, "/proc", 42, other, "/elsewhere")
	if err != nil || len(got) != 1 || got[0].Path != "/etc/other/..2026_11_14_10_00_00.1/k (deleted)" {
		t.Fatalf("device 0:70: got %+v, %v; want only /etc/other's revision", got, err)
	}
	got, err = HeldMapped(f, "/proc", 42, mountByID(t, 2), "/etc/secret") // 0:69, maps 00:45
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"/etc/secret/..2026_11_14_10_00_00.1/db-pass (deleted)",
		"/jail/etc/secret/..2026_11_14_10_00_00.1/my key (deleted)",
	}
	if len(got) != len(want) {
		t.Fatalf("got %+v, want %v", got, want)
	}
	for i := range want {
		if got[i].Path != want[i] || !got[i].Mapped || got[i].FD != -1 {
			t.Errorf("got %+v, want mapped %s", got[i], want[i])
		}
	}
}

// On a node-disk volume another volume shares the device: only paths under
// the mount path count.
func TestHeldMappedNodeDisk(t *testing.T) {
	f := procFixture()
	f.files["/proc/42/maps"] = "7f00-7f01 r--s 0 08:01 7 /etc/b/..2026_11_14_10_00_00.1/k (deleted)\n" +
		"7f01-7f02 r--s 0 08:01 8 /etc/a/..2026_11_14_10_00_00.1/k (deleted)\n"
	got, err := HeldMapped(f, "/proc", 42, mountByID(t, 3), "/etc/a")
	if err != nil || len(got) != 1 || got[0].Path != "/etc/a/..2026_11_14_10_00_00.1/k (deleted)" {
		t.Fatalf("got %+v, %v; want only /etc/a's revision", got, err)
	}
}

func TestHeldMappedUnreadable(t *testing.T) {
	f := procFixture()
	f.errs["/proc/42/maps"] = fs.ErrPermission
	if _, err := HeldMapped(f, "/proc", 42, mountByID(t, 2), "/etc/secret"); err == nil {
		t.Fatal("unreadable maps must be an error")
	}
	delete(f.errs, "/proc/42/maps")
	if got, err := HeldMapped(f, "/proc", 77, mountByID(t, 2), "/etc/secret"); err != nil || got != nil {
		t.Fatalf("exited process: got %v, %v", got, err)
	}
}

func TestMapsDev(t *testing.T) {
	for in, want := range map[string][2]uint32{"00:45": {0, 0x45}, "fd:01": {0xfd, 1}, "103:02": {0x103, 2}} {
		a, b, ok := mapsDev(in)
		if !ok || a != want[0] || b != want[1] {
			t.Errorf("%s: got %d:%d %v", in, a, b, ok)
		}
	}
	if _, _, ok := mapsDev("zz"); ok {
		t.Error("zz must not parse")
	}
}

// The kernel pads the path column, escapes a newline as \012, and a file of
// a mount nested under the volume names no revision directory.
func TestHeldMappedKernelFormat(t *testing.T) {
	f := procFixture()
	f.files["/proc/42/maps"] = `7f00-7f01 r--s 00000000 00:45 12                         /etc/secret/..2026_11_14_10_00_00.1/a\012b (deleted)` + "\n" +
		"7f01-7f02 r--s 00000000 00:45 13                         /etc/secret/cache/tmp (deleted)\n"
	got, err := HeldMapped(f, "/proc", 42, mountByID(t, 2), "/etc/secret")
	if err != nil || len(got) != 1 || !strings.Contains(got[0].Path, `a\012b`) {
		t.Fatalf("got %+v, %v; want only the escaped revision", got, err)
	}
}

// On a node-disk volume the path decides, so the escaped newline must match
// the mount path mountinfo gives.
func TestHeldMappedEscapedMountPath(t *testing.T) {
	f := procFixture()
	f.files["/proc/42/maps"] = `7f00-7f01 r--s 00000000 08:01 7 /etc/a\012b/..2026_11_14_10_00_00.1/k (deleted)` + "\n"
	got, err := HeldMapped(f, "/proc", 42, mountByID(t, 3), "/etc/a\nb")
	if err != nil || len(got) != 1 {
		t.Fatalf("got %+v, %v; want the revision under the escaped path", got, err)
	}
}
