package stale

import (
	"io/fs"
	"path"
	"strings"
	"testing"

	"github.com/Tunaycel/kubestale/pkg/kubestale"
)

type fakeFS struct {
	dirs  map[string][]string
	links map[string]string
	files map[string]string
	devs  map[string]string
	errs  map[string]error
}

func norm(p string) string { return path.Clean(strings.ReplaceAll(p, `\`, "/")) }

func (f fakeFS) ReadDir(n string) ([]string, error) {
	if d, ok := f.dirs[norm(n)]; ok {
		return d, nil
	}
	return nil, fs.ErrNotExist
}

func (f fakeFS) Readlink(n string) (string, error) {
	if err := f.errs[norm(n)]; err != nil {
		return "", err
	}
	if l, ok := f.links[norm(n)]; ok {
		return l, nil
	}
	return "", fs.ErrNotExist
}

func (f fakeFS) ReadFile(n string) ([]byte, error) {
	if s, ok := f.files[norm(n)]; ok {
		return []byte(s), nil
	}
	if strings.HasSuffix(norm(n), "/stat") {
		return []byte("1 (sh) S 1 1 1 0"), nil
	}
	return nil, fs.ErrNotExist
}

func (f fakeFS) Dev(n string) (string, error) {
	if d, ok := f.devs[norm(n)]; ok {
		return d, nil
	}
	return "", fs.ErrNotExist
}

const mountinfo = `1 0 0:180 / / rw - overlay overlay rw
2 1 0:69 / /etc/secret rw - tmpfs tmpfs rw
3 1 0:863 /..2026_11_14_15_56_18.1452380136/password//deleted /etc/app/password ro,relatime - tmpfs tmpfs rw
`

func fixture() fakeFS {
	return fakeFS{
		dirs:  map[string][]string{"/proc": {"10", "11"}, "/proc/10/fd": {}},
		links: map[string]string{"/proc/10/ns/mnt": "mnt:[7]", "/proc/11/ns/mnt": "mnt:[8]"},
		files: map[string]string{},
		devs:  map[string]string{},
		errs:  map[string]error{},
	}
}

func run(f fakeFS, mount string) kubestale.Report {
	read := func(string) ([]byte, error) { return []byte(mountinfo), nil }
	return Scan(kubestale.Target{PID: 10, MountPath: mount}, Options{ProcRoot: "/proc", FS: f, ReadFile: read})
}

func scan(t *testing.T, mount string, fds map[string]string) kubestale.Report {
	t.Helper()
	f := fixture()
	for fd, target := range fds {
		f.dirs["/proc/10/fd"] = append(f.dirs["/proc/10/fd"], fd)
		f.links["/proc/10/fd/"+fd] = target
	}
	return run(f, mount)
}

func TestScan(t *testing.T) {
	cases := []struct {
		name  string
		mount string
		fds   map[string]string
		want  kubestale.Verdict
	}{
		{"holds old revision", "/etc/secret", map[string]string{"3": "/etc/secret/..2026_11_14_10_00_00.1/db (deleted)"}, kubestale.HoldsOldRevision},
		{"holds current revision only", "/etc/secret", map[string]string{"3": "/etc/secret/..2026_11_14_11_00_00.2/db"}, kubestale.NoOldRevisionHeld},
		{"subPath pinned to a deleted revision", "/etc/app/password", nil, kubestale.NotUpdatable},
		{"not a mount", "/etc/missing", nil, kubestale.Inconclusive},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rep := scan(t, c.mount, c.fds)
			if rep.Verdict != c.want {
				t.Fatalf("verdict %s (%s), want %s", rep.Verdict, rep.Reason, c.want)
			}
		})
	}
}

// The path names the same mount however it is written: with "..", doubled
// or trailing slashes the scan must look at the volume it resolves to.
func TestScanCleansMountPath(t *testing.T) {
	held := map[string]string{"3": "/etc/secret/..2026_11_14_10_00_00.1/db (deleted)"}
	for _, p := range []string{"/etc/secret/", "/etc//secret", "/etc/app/../secret", "/etc/app/password/../../secret"} {
		rep := scan(t, p, held)
		if rep.Verdict != kubestale.HoldsOldRevision {
			t.Errorf("%s: verdict %s (%s), want %s", p, rep.Verdict, rep.Reason, kubestale.HoldsOldRevision)
		}
		if rep.Target.MountPath != "/etc/secret" {
			t.Errorf("%s: report names %s", p, rep.Target.MountPath)
		}
	}
}

// N1: a process the scanner cannot read might hold the old revision, so the
// scan is not clean.
func TestScanUnreadableProcessIsNotClean(t *testing.T) {
	f := fixture()
	f.dirs["/proc"] = append(f.dirs["/proc"], "12")
	f.errs["/proc/12/ns/mnt"] = fs.ErrPermission
	rep := run(f, "/etc/secret")
	if rep.Verdict != kubestale.Inconclusive {
		t.Fatalf("verdict %s (%s), want %s", rep.Verdict, rep.Reason, kubestale.Inconclusive)
	}
}

// N3: a child of the init that moved to a mount namespace of its own still
// belongs to the container.
func TestScanFollowsChildInOwnMountNS(t *testing.T) {
	f := fixture()
	f.dirs["/proc"] = append(f.dirs["/proc"], "12")
	f.links["/proc/12/ns/mnt"] = "mnt:[9]"
	f.files["/proc/12/stat"] = "12 (worker) S 10 12 12 0"
	f.dirs["/proc/12/fd"] = []string{"3"}
	f.links["/proc/12/fd/3"] = "/etc/secret/..2026_11_14_10_00_00.1/db (deleted)"
	rep := run(f, "/etc/secret")
	if rep.Verdict != kubestale.HoldsOldRevision {
		t.Fatalf("verdict %s (%s), want %s", rep.Verdict, rep.Reason, kubestale.HoldsOldRevision)
	}
}

// N4: a chrooted process names the revision under a path outside the mount
// path; the file's device ties it to the volume.
func TestScanChrootedHolder(t *testing.T) {
	f := fixture()
	f.dirs["/proc/10/fd"] = []string{"3"}
	f.links["/proc/10/fd/3"] = "/jail/etc/secret/..2026_11_14_10_00_00.1/db (deleted)"
	f.devs["/proc/10/fd/3"] = "0:69"
	rep := run(f, "/etc/secret")
	if rep.Verdict != kubestale.HoldsOldRevision {
		t.Fatalf("verdict %s (%s), want %s", rep.Verdict, rep.Reason, kubestale.HoldsOldRevision)
	}
	f.devs["/proc/10/fd/3"] = "0:70" // another volume's revision
	if rep := run(f, "/etc/secret"); rep.Verdict != kubestale.NoOldRevisionHeld {
		t.Fatalf("other device: verdict %s (%s), want %s", rep.Verdict, rep.Reason, kubestale.NoOldRevisionHeld)
	}
}

// N2: a descriptor that cannot be read is not a closed one.
func TestScanUnreadableDescriptorIsNotClean(t *testing.T) {
	f := fixture()
	f.dirs["/proc/10/fd"] = []string{"3"}
	f.errs["/proc/10/fd/3"] = fs.ErrPermission
	rep := run(f, "/etc/secret")
	if rep.Verdict != kubestale.Inconclusive {
		t.Fatalf("verdict %s (%s), want %s", rep.Verdict, rep.Reason, kubestale.Inconclusive)
	}
}
