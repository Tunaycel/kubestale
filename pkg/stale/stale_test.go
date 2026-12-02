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

// ReadFile serves the files the scan reads. Unless a test sets one: every
// process has a stat (parent 1) and the init's mountinfo, and a descriptor's
// fdinfo names mount 2 (the Secret) when its link is under /etc/secret, else
// mount 1 (the root filesystem).
func (f fakeFS) ReadFile(n string) ([]byte, error) {
	n = norm(n)
	if err := f.errs[n]; err != nil {
		return nil, err
	}
	if s, ok := f.files[n]; ok {
		return []byte(s), nil
	}
	switch {
	case strings.HasSuffix(n, "/stat"):
		return []byte("1 (sh) S 1 1 1 0"), nil
	case strings.HasSuffix(n, "/mountinfo"):
		return []byte(mountinfo), nil
	case strings.Contains(n, "/fdinfo/"):
		l, ok := f.links[strings.Replace(n, "/fdinfo/", "/fd/", 1)]
		if !ok {
			return nil, fs.ErrNotExist
		}
		id := "1"
		if strings.HasPrefix(l, "/etc/secret/") {
			id = "2"
		}
		return []byte("pos:\t0\nmnt_id:\t" + id + "\n"), nil
	}
	return nil, fs.ErrNotExist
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
// path; the mount it was opened through ties it to the volume.
func TestScanChrootedHolder(t *testing.T) {
	f := fixture()
	f.dirs["/proc"] = append(f.dirs["/proc"], "12")
	f.links["/proc/12/ns/mnt"] = "mnt:[7]"
	f.dirs["/proc/12/fd"] = []string{"3"}
	f.links["/proc/12/fd/3"] = "/jail/etc/secret/..2026_11_14_10_00_00.1/db (deleted)"
	f.files["/proc/12/fdinfo/3"] = "mnt_id:\t2\n"
	f.files["/proc/12/mountinfo"] = "2 1 0:69 / /secret ro - tmpfs tmpfs rw\n5 1 0:70 / /other ro - tmpfs tmpfs rw\n"
	rep := run(f, "/etc/secret")
	if rep.Verdict != kubestale.HoldsOldRevision {
		t.Fatalf("verdict %s (%s), want %s", rep.Verdict, rep.Reason, kubestale.HoldsOldRevision)
	}
	f.files["/proc/12/fdinfo/3"] = "mnt_id:\t5\n" // another volume's revision
	if rep := run(f, "/etc/secret"); rep.Verdict != kubestale.NoOldRevisionHeld {
		t.Fatalf("other volume: verdict %s (%s), want %s", rep.Verdict, rep.Reason, kubestale.NoOldRevisionHeld)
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

// B2: a process that mapped the old revision and closed the descriptor still
// reads it.
func TestScanMappedRevision(t *testing.T) {
	f := fixture()
	f.files["/proc/10/maps"] = "7f00-7f01 r--s 00000000 00:45 12 /etc/secret/..2026_11_14_10_00_00.1/db (deleted)\n"
	rep := run(f, "/etc/secret")
	if rep.Verdict != kubestale.HoldsOldRevision || len(rep.Evidence.HeldOld) != 1 || !rep.Evidence.HeldOld[0].Mapped {
		t.Fatalf("verdict %s (%s), evidence %+v; want a mapped held revision", rep.Verdict, rep.Reason, rep.Evidence.HeldOld)
	}
}
