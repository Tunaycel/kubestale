// Package check is Layer 1: it arms the eBPF observer on a container's
// volume, waits for the kubelet to rotate the watched key, and reports
// whether a process of the container opened the new revision within a
// window. Layer 0 runs at the end, so a process still holding the old
// revision is reported too.
//
// The order of the setup is what makes "armed before the rotation" true by
// construction: the observer is armed first, then the volume watch, and only
// then is the starting revision read. Any swap the watch reports therefore
// happened after the observer was armed.
package check

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"time"

	"github.com/Tunaycel/kubestale/internal/observer"
	"github.com/Tunaycel/kubestale/internal/procfs"
	"github.com/Tunaycel/kubestale/internal/verdict"
	"github.com/Tunaycel/kubestale/internal/volume"
	"github.com/Tunaycel/kubestale/pkg/kubestale"
	"github.com/Tunaycel/kubestale/pkg/stale"
)

// Options configures a check. Zero values take the defaults below.
type Options struct {
	// Wait is how long to wait for a rotation that changes the key.
	Wait time.Duration
	// Window is how long after that rotation an open counts.
	Window time.Duration

	// Armed, if set, is called once the observer and the volume watch are
	// armed: a rotation from then on is observed.
	Armed func()

	// The rest exists for tests and for the agent, which shares one
	// observer between checks.
	ProcRoot string
	// Observer, if set, is already running and is not closed by Check.
	Observer   observer.Observer
	NewWatcher func(dir string) (volume.Watcher, error)
	Now        func() uint64 // CLOCK_MONOTONIC ns
	Scan       func(kubestale.Target) kubestale.Report
}

const (
	DefaultWait   = 5 * time.Minute
	DefaultWindow = 60 * time.Second
	// drain is how long Check keeps reading events after the window closes,
	// for opens the kernel emitted just before it.
	drain = 200 * time.Millisecond
	// maxOpens caps the opens in a report; the first per process is kept.
	maxOpens = 32
	// pidMaxLimit is the kernel's PID_MAX_LIMIT on 64-bit: no PID is larger.
	pidMaxLimit = 1 << 22
)

// localFilesystems are the filesystem types (mountinfo's) a walk to a key
// may pass through. The kubelet writes Secret, ConfigMap and projected
// volumes to tmpfs or the node's disk, and a container's root is overlay.
// Anything else is never touched: a lookup or read on a FUSE filesystem the
// container serves itself, or on a network filesystem whose server stops
// answering, waits in the kernel past --wait. The types come from mountinfo,
// so deciding needs no call into any filesystem; what an overlay is built
// on is not listed there (see the known limits in docs/architecture.md).
var localFilesystems = map[string]bool{
	"tmpfs": true, "ramfs": true, "overlay": true,
	"ext2": true, "ext3": true, "ext4": true, "xfs": true, "btrfs": true, "f2fs": true, "zfs": true,
}

func (o *Options) defaults() {
	if o.Wait <= 0 {
		o.Wait = DefaultWait
	}
	if o.Window <= 0 {
		o.Window = DefaultWindow
	}
	if o.ProcRoot == "" {
		o.ProcRoot = "/proc"
	}
	if o.NewWatcher == nil {
		o.NewWatcher = volume.NewWatcher
	}
	if o.Now == nil {
		o.Now = volume.MonoNow
	}
	if o.Scan == nil {
		root := o.ProcRoot
		o.Scan = func(t kubestale.Target) kubestale.Report {
			return stale.Scan(t, stale.Options{ProcRoot: root})
		}
	}
}

// Check runs one check. target.PID must be the container's init process as
// the CRI reports it, in this process's PID namespace (run with hostPID);
// target.Key is the key's file name in the volume.
func Check(ctx context.Context, target kubestale.Target, opt Options) kubestale.Report {
	opt.defaults()
	// One spelling of the path for this check and for Layer 0.
	if path.IsAbs(target.MountPath) {
		target.MountPath = path.Clean(target.MountPath)
	}
	rep := kubestale.Report{Target: target}
	ev := &rep.Evidence
	finish := func() kubestale.Report {
		post := opt.Scan(target)
		ev.HeldOld = post.Evidence.HeldOld
		ev.Errors = append(ev.Errors, post.Evidence.Errors...)
		rep.Verdict, rep.Reason = verdict.Decide(*ev)
		return rep
	}
	fail := func(format string, a ...any) kubestale.Report {
		ev.Errors = append(ev.Errors, fmt.Sprintf(format, a...))
		rep.Verdict, rep.Reason = verdict.Decide(*ev)
		return rep
	}

	if !filepath.IsLocal(target.Key) {
		return fail("key %q is not a path inside the volume", target.Key)
	}
	if target.PID <= 0 || target.PID > pidMaxLimit || target.SandboxPID < 0 || target.SandboxPID > pidMaxLimit {
		return fail("pid %d or sandbox pid %d is outside the kernel's PID range", target.PID, target.SandboxPID)
	}
	pidDir := filepath.Join(opt.ProcRoot, strconv.Itoa(target.PID))

	// The volume.
	if !path.IsAbs(target.MountPath) {
		return fail("mount path %q is not absolute", target.MountPath)
	}
	mountPath := target.MountPath
	mounts, err := readMounts(pidDir)
	if err != nil {
		return fail("pid %d: %v", target.PID, err)
	}
	m, ok := procfs.MountFor(mounts, mountPath)
	if !ok || m.MountPoint == "/" || m.MountPoint != mountPath {
		return fail("%s is not a mount in pid %d's namespace", mountPath, target.PID)
	}
	ev.Device, ev.FSType = m.Device(), m.FSType
	ev.PinnedRevision, ev.PinnedRevisionDeleted, ev.SubPath = m.PinnedRevision()
	if ev.SubPath {
		// Never updated in place; there is nothing to wait for.
		rep.Verdict, rep.Reason = verdict.Decide(*ev)
		return rep
	}
	if err := walkIsLocal(mounts, m); err != nil {
		return fail("%v", err)
	}

	// The process and its namespaces.
	start0, err := startTime(pidDir)
	if err != nil {
		return fail("read start time of pid %d: %v", target.PID, err)
	}
	mntNS, err := procfs.MountNS(procfs.OS{}, opt.ProcRoot, target.PID)
	if err != nil {
		return fail("mount namespace of pid %d: %v", target.PID, err)
	}
	pidNS, err := procfs.PIDNS(procfs.OS{}, opt.ProcRoot, os.Getpid())
	if err != nil {
		return fail("own PID namespace: %v", err)
	}
	// Namespace inodes are 32-bit in the kernel (ns_common.inum).
	if mntNS > math.MaxUint32 || pidNS > math.MaxUint32 {
		return fail("namespace inode %d or %d does not fit 32 bits", mntNS, pidNS)
	}

	// 1. The observer. runErr reports a reader that failed mid-window; it is
	// nil when the observer is shared.
	obs := opt.Observer
	var runErr chan error
	if obs == nil {
		o, err := observer.New()
		if errors.Is(err, observer.ErrUnsupported) {
			ev.Layer1Unsupported = err.Error()
			return finish()
		}
		if err != nil {
			return fail("load eBPF observer: %v", err)
		}
		runCtx, stop := context.WithCancel(ctx)
		runErr = make(chan error, 1)
		go func() { runErr <- o.Run(runCtx) }()
		defer func() {
			stop()
			if runErr != nil {
				<-runErr
			}
			_ = o.Close() // teardown; the report is already decided
		}()
		obs = o
	}
	// The PIDs and namespace inodes were bounds-checked above.
	w := observer.Watch{
		Dev: m.KernelDev(), MountNS: uint32(mntNS), InitTGID: uint32(target.PID), PIDNS: uint32(pidNS),
		SandboxTGID: uint32(target.SandboxPID),
	}
	lost0, err := obs.Lost()
	if err != nil {
		return fail("%v", err)
	}
	sub, err := obs.Add(w)
	if err != nil {
		return fail("arm observer: %v", err)
	}
	defer sub.Close()
	opens := sub.C
	ev.ArmedAtNs = opt.Now()

	// 2. The volume watch, then 3. the starting revision. Reads go through
	// volume.Volume, so that nothing inside the volume can redirect them to
	// a file outside it. Every read walks the container's directories
	// again, so the mount table is checked again before each walk: the
	// volume must still be the mount found above, with nothing but local
	// filesystems on the way to it.
	vol, err := volume.Open(opt.ProcRoot, target.PID, m.MountPoint, m.ID, func() error {
		mounts, err := readMounts(pidDir)
		if err != nil {
			return err
		}
		return walkIsLocal(mounts, m)
	})
	if err != nil {
		return fail("open volume: %v", err)
	}
	defer vol.Close()
	vw, err := vol.Watch(opt.NewWatcher)
	if err != nil {
		return fail("watch volume: %v", err)
	}
	defer vw.Close()
	rev, err := vol.Revision()
	if err != nil {
		return fail("read current revision: %v", err)
	}
	k0, err := vol.Key(target.Key)
	if err != nil {
		return fail("read key: %v", err)
	}
	digest := k0.Digest
	ev.Layer1Ran = true
	if opt.Armed != nil {
		opt.Armed()
	}

	// newIno maps the inode of each revision that changed the key to when
	// that revision was swapped in.
	newIno := map[uint64]uint64{}
	var seen []observer.Event
	waitT := time.NewTimer(opt.Wait)
	defer waitT.Stop()
	var windowC <-chan time.Time
	swaps := vw.Events()

loop:
	for {
		select {
		case <-ctx.Done():
			ev.Errors = append(ev.Errors, "interrupted before the window closed")
			break loop
		case <-waitT.C:
			break loop // no key-changing rotation in time
		case <-windowC:
			break loop
		case err := <-runErr:
			runErr = nil
			ev.Errors = append(ev.Errors, fmt.Sprintf("the observer stopped during the window: %v", err))
			break loop
		case e, ok := <-opens:
			if !ok {
				ev.Errors = append(ev.Errors, "the observer stopped during the window")
				break loop
			}
			seen = append(seen, e)
		case s, ok := <-swaps:
			if !ok {
				ev.Errors = append(ev.Errors, "the volume watch ended during the window")
				break loop
			}
			switch s.Kind {
			case volume.Overflow:
				ev.Errors = append(ev.Errors, "the inotify queue overflowed; rotations may be unobserved")
				break loop
			case volume.Gone:
				ev.Errors = append(ev.Errors, "the volume directory went away; the container or pod exited")
				break loop
			}
			cur, err := vol.Revision()
			if err != nil {
				ev.Errors = append(ev.Errors, fmt.Sprintf("read revision after a swap: %v", err))
				break loop
			}
			if cur == rev {
				continue // swapped before the starting revision was read
			}
			rev = cur
			ev.RotationObserved = true
			k, err := vol.Key(target.Key)
			if err != nil {
				ev.Errors = append(ev.Errors, fmt.Sprintf("read key after a swap: %v", err))
				break loop
			}
			if k.Digest == digest {
				continue // another source of a projected volume rotated
			}
			digest = k.Digest
			newIno[k.Ino] = s.MonoNs
			if !ev.KeyChanged {
				ev.KeyChanged = true
				ev.ArmedBeforeRotation = true // by construction, see the package comment
				ev.RotatedAtNs = s.MonoNs
				waitT.Stop()
				windowC = time.After(opt.Window)
			}
		}
	}
	if ev.KeyChanged {
		ev.WindowEndNs = opt.Now()
	}
	seen = drainEvents(opens, seen)

	// The kernel's losses may have been any watch's; this subscription's
	// drops are its own.
	lost1, err := obs.Lost()
	if err != nil {
		ev.Errors = append(ev.Errors, err.Error())
	} else if lost1 > lost0 {
		ev.DroppedEvents = lost1 - lost0
	}
	ev.DroppedEvents += sub.Dropped()
	ev.Opens = matchOpens(seen, w.Dev, uint32(os.Getpid()), newIno, ev.WindowEndNs)

	if start1, err := startTime(pidDir); err != nil || start1 != start0 {
		ev.ContainerRestarted = true
	}
	return finish()
}

// matchOpens keeps the first open per process of a revision that changed
// the key. With windowEnd set, opens after it are dropped. self is this
// process: Check reads the key to hash each revision, and when it runs in
// the target's lineage (only in tests; the agent is outside the container)
// that read would otherwise count.
func matchOpens(seen []observer.Event, dev, self uint32, newIno map[uint64]uint64, windowEnd uint64) []kubestale.Open {
	var out []kubestale.Open
	byPID := map[uint32]bool{}
	for _, e := range seen {
		swapped, ok := newIno[e.Ino]
		if !ok || e.Dev != dev || e.TGID == self || byPID[e.TGID] || (windowEnd != 0 && e.KtimeNs > windowEnd) {
			continue
		}
		byPID[e.TGID] = true
		// The open followed the rename; a negative latency is the delay
		// between the rename and reading its inotify event.
		var lat int64
		if e.KtimeNs > swapped {
			// Divided first, the value is below 2^45 and fits an int64.
			lat = int64((e.KtimeNs - swapped) / uint64(time.Millisecond))
		}
		out = append(out, kubestale.Open{PID: e.TGID, Comm: e.Comm, LatencyMs: lat})
		if len(out) == maxOpens {
			break
		}
	}
	return out
}

func drainEvents(ch <-chan observer.Event, seen []observer.Event) []observer.Event {
	t := time.NewTimer(drain)
	defer t.Stop()
	for {
		select {
		case e, ok := <-ch:
			if !ok {
				return seen
			}
			seen = append(seen, e)
		case <-t.C:
			return seen
		}
	}
}

func readMounts(pidDir string) ([]procfs.Mount, error) {
	raw, err := os.ReadFile(filepath.Join(pidDir, "mountinfo"))
	if err != nil {
		return nil, fmt.Errorf("read mountinfo: %w", err)
	}
	mounts, err := procfs.ParseMountinfo(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("parse mountinfo: %w", err)
	}
	return mounts, nil
}

// walkIsLocal reports an error unless vol is still the last mount listed at
// its mount point and every mount a walk to it passes through, the volume's
// and its ancestors' up to / including any hidden under another, is a local
// filesystem. A lookup in a FUSE or network directory on the way blocks as a
// read in the volume would.
func walkIsLocal(mounts []procfs.Mount, vol procfs.Mount) error {
	if cur, ok := procfs.MountFor(mounts, vol.MountPoint); !ok || cur.ID != vol.ID {
		return fmt.Errorf("the mount at %s changed", vol.MountPoint)
	}
	rooted := false
	for _, m := range procfs.MountsAlong(mounts, vol.MountPoint) {
		rooted = rooted || m.MountPoint == "/"
		if !localFilesystems[m.FSType] {
			return fmt.Errorf("%s is a %s mount on the way to %s; keys are read only through local filesystems, since a lookup or read in another can block past --wait",
				m.MountPoint, m.FSType, vol.MountPoint)
		}
	}
	if !rooted {
		// mountinfo lists only what the process's root reaches. Chrooted
		// into a directory that is no mount point, the process has none at
		// /, and the filesystem the walk starts on is not known.
		return fmt.Errorf("no mount at / in the process's mountinfo (it runs chrooted), so the filesystem %s is reached through is unknown", vol.MountPoint)
	}
	return nil
}

func startTime(pidDir string) (uint64, error) {
	b, err := os.ReadFile(filepath.Join(pidDir, "stat"))
	if err != nil {
		return 0, err
	}
	return procfs.StartTime(b)
}
