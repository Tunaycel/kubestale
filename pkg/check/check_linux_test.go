//go:build linux

package check

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/Tunaycel/kubestale/internal/observer"
	"github.com/Tunaycel/kubestale/internal/volume"
	"github.com/Tunaycel/kubestale/pkg/kubestale"
)

// These tests use a real inotify watch and a real AtomicWriter-style swap on
// a temporary directory; only the eBPF observer is replaced, since loading it
// needs root (see internal/observer's integration tests).

const (
	initPID = 4211
	mount   = "/etc/secret"
	key     = "password"
	// 0:69 in the kernel's encoding (major<<20 | minor).
	dev = 0<<20 | 69
)

type fakeObserver struct {
	mu   sync.Mutex
	sub  *observer.Subscription
	w    observer.Watch
	lost uint64
}

func (f *fakeObserver) Add(w observer.Watch) (*observer.Subscription, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.w = w
	f.sub = observer.NewSubscription(16, func(s *observer.Subscription) { s.CloseChan() })
	return f.sub, nil
}
func (f *fakeObserver) Run(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }
func (f *fakeObserver) Close() error                  { return nil }
func (f *fakeObserver) Lost() (uint64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.lost, nil
}

func (f *fakeObserver) open(ino uint64, tgid uint32) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sub.Deliver(observer.Event{KtimeNs: volume.MonoNow(), Ino: ino, Dev: f.w.Dev, TGID: tgid, MountNS: f.w.MountNS, Comm: "app"})
}

type fixture struct {
	t    *testing.T
	proc string
	vol  string // the volume as the node sees it
	obs  *fakeObserver
	rev  int
}

func newFixture(t *testing.T, mountinfo string) *fixture {
	t.Helper()
	proc := t.TempDir()
	pid := filepath.Join(proc, strconv.Itoa(initPID))
	self := filepath.Join(proc, strconv.Itoa(os.Getpid()))
	for _, d := range []string{filepath.Join(pid, "ns"), filepath.Join(self, "ns"), filepath.Join(pid, "root", mount)} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write(t, filepath.Join(pid, "mountinfo"), withMountID(t, proc, mountinfo))
	write(t, filepath.Join(pid, "stat"), strconv.Itoa(initPID)+" (app) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 1846331 0 0\n")
	link(t, "mnt:[4026532219]", filepath.Join(pid, "ns", "mnt"))
	link(t, "pid:[4026531836]", filepath.Join(self, "ns", "pid"))
	f := &fixture{t: t, proc: proc, vol: filepath.Join(pid, "root", mount), obs: &fakeObserver{}}
	f.rotate("one")
	return f
}

// withMountID gives the volume's line, the one with ID 2, the ID of the
// mount dir is on, which is where the fixture's volume really is.
func withMountID(t *testing.T, dir, mountinfo string) string {
	t.Helper()
	var stx unix.Statx_t
	if err := unix.Statx(unix.AT_FDCWD, dir, 0, unix.STATX_MNT_ID, &stx); err != nil || stx.Mask&unix.STATX_MNT_ID == 0 {
		t.Fatalf("mount ID of %s: %v", dir, err)
	}
	lines := strings.Split(mountinfo, "\n")
	for i, l := range lines {
		if rest, ok := strings.CutPrefix(l, "2 "); ok {
			lines[i] = strconv.FormatUint(stx.Mnt_id, 10) + " " + rest
		}
	}
	return strings.Join(lines, "\n")
}

func write(t *testing.T, p, s string) {
	t.Helper()
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

func link(t *testing.T, target, p string) {
	t.Helper()
	if err := os.Symlink(target, p); err != nil {
		t.Fatal(err)
	}
}

// rotate is the kubelet AtomicWriter's update and returns the new inode.
func (f *fixture) rotate(content string) uint64 {
	f.t.Helper()
	f.rev++
	rev := "..rev" + strconv.Itoa(f.rev)
	if err := os.Mkdir(filepath.Join(f.vol, rev), 0o755); err != nil {
		f.t.Fatal(err)
	}
	write(f.t, filepath.Join(f.vol, rev, key), content)
	tmp := filepath.Join(f.vol, volume.DataLink+"_tmp")
	link(f.t, rev, tmp)
	if err := os.Rename(tmp, filepath.Join(f.vol, volume.DataLink)); err != nil {
		f.t.Fatal(err)
	}
	if f.rev == 1 {
		link(f.t, filepath.Join(volume.DataLink, key), filepath.Join(f.vol, key))
	}
	ino, err := keyInode(f.vol)
	if err != nil {
		f.t.Fatal(err)
	}
	return ino
}

// run starts Check and calls during once the observer is armed.
func (f *fixture) run(opt Options, during func()) kubestale.Report {
	f.t.Helper()
	opt.ProcRoot = f.proc
	opt.Observer = f.obs
	opt.Scan = func(kubestale.Target) kubestale.Report { return kubestale.Report{} }
	if opt.Wait == 0 {
		opt.Wait = time.Second
	}
	if opt.Window == 0 {
		opt.Window = 300 * time.Millisecond
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		// Check arms the observer before the volume watch; give the
		// watch time to be added after Add returns.
		for {
			f.obs.mu.Lock()
			armed := f.obs.sub != nil
			f.obs.mu.Unlock()
			if armed {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		time.Sleep(50 * time.Millisecond)
		during()
	}()
	rep := Check(context.Background(), kubestale.Target{PID: initPID, MountPath: mount, Key: key}, opt)
	wg.Wait()
	return rep
}

const secretMount = "1 0 0:180 / / rw - overlay overlay rw\n2 1 0:69 / /etc/secret ro - tmpfs tmpfs rw\n"

func want(t *testing.T, rep kubestale.Report, v kubestale.Verdict) {
	t.Helper()
	if rep.Verdict != v {
		t.Fatalf("verdict %s (%s), want %s; evidence %+v", rep.Verdict, rep.Reason, v, rep.Evidence)
	}
}

func TestOpenedNewRevision(t *testing.T) {
	f := newFixture(t, secretMount)
	rep := f.run(Options{}, func() {
		ino := f.rotate("two")
		time.Sleep(20 * time.Millisecond)
		f.obs.open(ino, initPID)
	})
	want(t, rep, kubestale.OpenedNewRevision)
	if f.obs.w.Dev != dev || f.obs.w.MountNS != 4026532219 || f.obs.w.InitTGID != initPID || f.obs.w.PIDNS != 4026531836 {
		t.Fatalf("watch %+v", f.obs.w)
	}
	o := rep.Evidence.Opens
	if len(o) != 1 || o[0].PID != initPID || o[0].LatencyMs < 0 {
		t.Fatalf("opens %+v", o)
	}
	if rep.Evidence.RotatedAtNs == 0 || rep.Evidence.WindowEndNs <= rep.Evidence.RotatedAtNs {
		t.Fatalf("window %d..%d", rep.Evidence.RotatedAtNs, rep.Evidence.WindowEndNs)
	}
}

func TestOldRevisionOpenDoesNotCount(t *testing.T) {
	f := newFixture(t, secretMount)
	old, _ := keyInode(f.vol)
	rep := f.run(Options{}, func() {
		f.rotate("two")
		f.obs.open(old, initPID)
	})
	want(t, rep, kubestale.NotOpenedWithinWindow)
}

func TestOwnReadDoesNotCount(t *testing.T) {
	f := newFixture(t, secretMount)
	rep := f.run(Options{}, func() {
		ino := f.rotate("two")
		f.obs.open(ino, uint32(os.Getpid()))
	})
	want(t, rep, kubestale.NotOpenedWithinWindow)
}

func TestNotOpenedWithinWindow(t *testing.T) {
	f := newFixture(t, secretMount)
	rep := f.run(Options{}, func() { f.rotate("two") })
	want(t, rep, kubestale.NotOpenedWithinWindow)
}

func TestOpenAfterWindowDoesNotCount(t *testing.T) {
	f := newFixture(t, secretMount)
	rep := f.run(Options{Window: 100 * time.Millisecond}, func() {
		ino := f.rotate("two")
		time.Sleep(150 * time.Millisecond)
		f.obs.open(ino, initPID)
	})
	want(t, rep, kubestale.NotOpenedWithinWindow)
}

func TestUnchangedKeyIsNoChange(t *testing.T) {
	// A projected volume's token rotates ..data; the watched key is the same.
	f := newFixture(t, secretMount)
	rep := f.run(Options{Wait: 300 * time.Millisecond}, func() { f.rotate("one") })
	want(t, rep, kubestale.NoChange)
}

func TestUnchangedThenChanged(t *testing.T) {
	f := newFixture(t, secretMount)
	rep := f.run(Options{}, func() {
		f.rotate("one")
		ino := f.rotate("two")
		f.obs.open(ino, initPID)
	})
	want(t, rep, kubestale.OpenedNewRevision)
}

func TestNoRotation(t *testing.T) {
	f := newFixture(t, secretMount)
	rep := f.run(Options{Wait: 200 * time.Millisecond}, func() {})
	want(t, rep, kubestale.Inconclusive)
}

func TestLostEvents(t *testing.T) {
	f := newFixture(t, secretMount)
	rep := f.run(Options{}, func() {
		f.rotate("two")
		f.obs.mu.Lock()
		f.obs.lost = 3
		f.obs.mu.Unlock()
	})
	want(t, rep, kubestale.Inconclusive)
	if rep.Evidence.DroppedEvents != 3 {
		t.Fatalf("dropped %d", rep.Evidence.DroppedEvents)
	}
}

func TestRestartDuringWindow(t *testing.T) {
	f := newFixture(t, secretMount)
	rep := f.run(Options{}, func() {
		f.rotate("two")
		write(t, filepath.Join(f.proc, strconv.Itoa(initPID), "stat"), "4211 (app) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 1999999 0 0\n")
	})
	want(t, rep, kubestale.Inconclusive)
	if !rep.Evidence.ContainerRestarted {
		t.Fatal("restart not detected")
	}
}

func TestVolumeGone(t *testing.T) {
	f := newFixture(t, secretMount)
	rep := f.run(Options{}, func() {
		if err := os.RemoveAll(f.vol); err != nil {
			t.Error(err)
		}
	})
	want(t, rep, kubestale.Inconclusive)
	// The verdict alone would also come from an expired wait; the reason
	// must be the volume going away.
	if !strings.Contains(strings.Join(rep.Evidence.Errors, ";"), "went away") {
		t.Fatalf("errors %v do not name the volume going away", rep.Evidence.Errors)
	}
}

func TestSubPathNeedsNoObserver(t *testing.T) {
	f := newFixture(t, "1 0 0:180 / / rw - overlay overlay rw\n3 1 0:69 /..2026_11_14_15_56_18.1452380136/password /etc/secret ro - tmpfs tmpfs rw\n")
	rep := Check(context.Background(), kubestale.Target{PID: initPID, MountPath: mount, Key: key},
		Options{ProcRoot: f.proc, Observer: f.obs})
	want(t, rep, kubestale.NotUpdatable)
	if f.obs.sub != nil {
		t.Fatal("observer armed for a subPath mount")
	}
}

func TestKeyOutsideVolume(t *testing.T) {
	for _, k := range []string{"", "../../etc/shadow", "/etc/shadow"} {
		rep := Check(context.Background(), kubestale.Target{PID: initPID, MountPath: mount, Key: k}, Options{ProcRoot: t.TempDir()})
		want(t, rep, kubestale.Inconclusive)
	}
}

// keyInode stats the key through ..data, as the application's open does.
func keyInode(vol string) (uint64, error) {
	var st unix.Stat_t
	if err := unix.Stat(filepath.Join(vol, key), &st); err != nil {
		return 0, err
	}
	return st.Ino, nil
}

// A container that can write to the volume replaces the key with a symlink
// out of it; Check must not read the target and must not claim a verdict.
func TestKeyOutsideVolumeIsNotRead(t *testing.T) {
	f := newFixture(t, secretMount)
	outside := filepath.Join(t.TempDir(), "node-file")
	write(t, outside, "node secret")
	keyPath := filepath.Join(f.vol, key)
	if err := os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	link(t, outside, keyPath)
	rep := Check(context.Background(), kubestale.Target{PID: initPID, MountPath: mount, Key: key},
		Options{ProcRoot: f.proc, Observer: f.obs, Wait: time.Second, Window: time.Second,
			Scan: func(kubestale.Target) kubestale.Report { return kubestale.Report{} }})
	want(t, rep, kubestale.Inconclusive)
	if !strings.Contains(strings.Join(rep.Evidence.Errors, ";"), "outside the volume") {
		t.Fatalf("errors %v do not say the key left the volume", rep.Evidence.Errors)
	}
}

// A lookup or read on a FUSE or network filesystem can block in the kernel
// past --wait (shown with a FUSE server that never answers, and with a
// stopped FUSE server and an unreachable NFS server above a tmpfs volume).
// Check must refuse such a volume,
// or one any walk to it passes through, before it opens or arms anything.
// The fixture has no volume directory: an Open would fail with another
// error, and the observer is never asked for a watch.
func TestNonLocalFilesystemIsNotRead(t *testing.T) {
	const root = "1 0 0:180 / / rw - overlay overlay rw\n"
	for name, mountinfo := range map[string]string{
		"fuse volume":         root + "2 1 0:69 / /etc/secret ro - fuse src rw\n",
		"fuse.sshfs volume":   root + "2 1 0:69 / /etc/secret ro - fuse.sshfs src rw\n",
		"nfs4 volume":         root + "2 1 0:69 / /etc/secret ro - nfs4 src rw\n",
		"cifs volume":         root + "2 1 0:69 / /etc/secret ro - cifs src rw\n",
		"9p volume":           root + "2 1 0:69 / /etc/secret ro - 9p src rw\n",
		"ceph volume":         root + "2 1 0:69 / /etc/secret ro - ceph src rw\n",
		"fuse root":           "1 0 0:180 / / rw - fuse.rootfs src rw\n2 1 0:69 / /etc/secret ro - tmpfs tmpfs rw\n",
		"nfs parent":          root + "3 1 0:90 / /etc rw - nfs4 src rw\n2 3 0:69 / /etc/secret ro - tmpfs tmpfs rw\n",
		"fuse hidden beneath": root + "3 1 0:90 / /etc/secret rw - fuse src rw\n2 3 0:69 / /etc/secret ro - tmpfs tmpfs rw\n",
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, mountinfo)
			if err := os.RemoveAll(f.vol); err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			rep := Check(context.Background(), kubestale.Target{PID: initPID, MountPath: mount, Key: key},
				Options{ProcRoot: f.proc, Observer: f.obs, Wait: time.Second, Window: time.Second,
					Scan: func(kubestale.Target) kubestale.Report { return kubestale.Report{} }})
			want(t, rep, kubestale.Inconclusive)
			if errs := strings.Join(rep.Evidence.Errors, ";"); !strings.Contains(errs, "local filesystems") {
				t.Fatalf("errors %v do not name the filesystem", rep.Evidence.Errors)
			}
			if f.obs.sub != nil || rep.Evidence.Layer1Ran {
				t.Fatal("the observer was armed or the key read")
			}
			if d := time.Since(start); d > 500*time.Millisecond {
				t.Fatalf("took %s; the refusal must come before any wait", d)
			}
		})
	}
}

// Each re-resolution checks the mount table again: a non-local filesystem
// mounted on the way, or another mount over the volume, while the check
// waits stops it before the walk.
func TestMountTableChangesDuringCheck(t *testing.T) {
	for name, tc := range map[string]struct{ mountinfo, err string }{
		"fuse parent appears": {secretMount + "3 1 0:90 / /etc rw - fuse src rw\n", "on the way"},
		"volume remounted":    {"1 0 0:180 / / rw - overlay overlay rw\n2 1 0:69 / /etc/secret ro - tmpfs tmpfs rw\n7 2 0:70 / /etc/secret ro - tmpfs tmpfs rw\n", "changed"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, secretMount)
			mountinfo := filepath.Join(f.proc, strconv.Itoa(initPID), "mountinfo")
			rep := f.run(Options{}, func() {
				write(t, mountinfo, withMountID(t, f.proc, tc.mountinfo))
				f.rotate("two")
			})
			want(t, rep, kubestale.Inconclusive)
			if errs := strings.Join(rep.Evidence.Errors, ";"); !strings.Contains(errs, tc.err) {
				t.Fatalf("errors %v, want %q", rep.Evidence.Errors, tc.err)
			}
		})
	}
}

// The mount path is cleaned before it is matched, and must be the volume's
// own mount point: a path into it, or one that leaves it with "..", names
// another directory than the one the kubelet updates.
func TestMountPathMustBeTheMountPoint(t *testing.T) {
	f := newFixture(t, secretMount)
	for _, p := range []string{"etc/secret", "/etc/secret/sub", "/etc/secret/../secret/x"} {
		rep := Check(context.Background(), kubestale.Target{PID: initPID, MountPath: p, Key: key},
			Options{ProcRoot: f.proc, Observer: f.obs, Wait: 100 * time.Millisecond, Window: 100 * time.Millisecond,
				Scan: func(kubestale.Target) kubestale.Report { return kubestale.Report{} }})
		want(t, rep, kubestale.Inconclusive)
		errs := strings.Join(rep.Evidence.Errors, ";")
		if !strings.Contains(errs, "not absolute") && !strings.Contains(errs, "is not a mount") {
			t.Fatalf("%s: errors %v, want the mount path refused", p, rep.Evidence.Errors)
		}
	}
}

func TestPIDOutOfRange(t *testing.T) {
	for _, tg := range []kubestale.Target{
		{PID: 0, MountPath: mount, Key: key},
		{PID: -1, MountPath: mount, Key: key},
		{PID: pidMaxLimit + 1, MountPath: mount, Key: key},
		{PID: initPID, SandboxPID: -5, MountPath: mount, Key: key},
	} {
		rep := Check(context.Background(), tg, Options{ProcRoot: t.TempDir()})
		want(t, rep, kubestale.Inconclusive)
		if !strings.Contains(strings.Join(rep.Evidence.Errors, ";"), "PID range") {
			t.Fatalf("%+v: errors %v", tg, rep.Evidence.Errors)
		}
	}
}

// Check and Layer 0 must look at the same volume, however its path is
// written.
func TestMountPathIsCleaned(t *testing.T) {
	for _, p := range []string{mount + "/", "/etc//secret", "/etc/x/../secret"} {
		f := newFixture(t, secretMount)
		scanned := ""
		rep := Check(context.Background(), kubestale.Target{PID: initPID, MountPath: p, Key: key},
			Options{ProcRoot: f.proc, Observer: f.obs, Wait: 100 * time.Millisecond, Window: 100 * time.Millisecond,
				Scan: func(tg kubestale.Target) kubestale.Report { scanned = tg.MountPath; return kubestale.Report{} }})
		if !rep.Evidence.Layer1Ran || len(rep.Evidence.Errors) != 0 {
			t.Fatalf("%s: not run: %v", p, rep.Evidence.Errors)
		}
		if scanned != mount || rep.Target.MountPath != mount {
			t.Errorf("%s: Layer 0 looked at %q, the report names %q; want %s", p, scanned, rep.Target.MountPath, mount)
		}
	}
}

// A process chrooted into a directory that is no mount point has no mount
// at / in its mountinfo, which lists only what its root reaches: the
// filesystem the walk starts on is unknown and may be FUSE.
func TestUnknownRootFilesystemIsNotWalked(t *testing.T) {
	f := newFixture(t, "2 1 0:69 / /etc/secret ro - tmpfs tmpfs rw\n")
	if err := os.RemoveAll(f.vol); err != nil {
		t.Fatal(err)
	}
	rep := Check(context.Background(), kubestale.Target{PID: initPID, MountPath: mount, Key: key},
		Options{ProcRoot: f.proc, Observer: f.obs, Wait: 100 * time.Millisecond, Window: 100 * time.Millisecond,
			Scan: func(kubestale.Target) kubestale.Report { return kubestale.Report{} }})
	want(t, rep, kubestale.Inconclusive)
	if errs := strings.Join(rep.Evidence.Errors, ";"); !strings.Contains(errs, "no mount at /") {
		t.Fatalf("errors %v do not name the missing root mount", rep.Evidence.Errors)
	}
	if f.obs.sub != nil {
		t.Fatal("the observer was armed")
	}
}
