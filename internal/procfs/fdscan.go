package procfs

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/Tunaycel/kubestale/pkg/kubestale"
)

// FS is the part of the filesystem the scan reads, so tests can fake /proc.
type FS interface {
	ReadDir(name string) ([]string, error)
	Readlink(name string) (string, error)
	ReadFile(name string) ([]byte, error)
}

// OS reads the real filesystem.
type OS struct{}

func (OS) ReadDir(name string) ([]string, error) {
	es, err := os.ReadDir(name)
	if err != nil {
		return nil, err
	}
	out := make([]string, len(es))
	for i, e := range es {
		out[i] = e.Name()
	}
	return out, nil
}

func (OS) Readlink(name string) (string, error) { return os.Readlink(name) }

func (OS) ReadFile(name string) ([]byte, error) { return os.ReadFile(name) }

const deletedSuffix = " (deleted)"

// gone reports whether err means the process or descriptor no longer exists:
// it exited, or the descriptor was closed, between the listing and the read.
func gone(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ESRCH)
}

// MountNS returns the mount namespace inode of pid, as /proc/<pid>/ns/mnt
// shows it ("mnt:[4026532219]").
func MountNS(fsys FS, procRoot string, pid int) (uint64, error) {
	return Namespace(fsys, procRoot, pid, "mnt")
}

// PIDNS returns the inode of the PID namespace pid lives in.
func PIDNS(fsys FS, procRoot string, pid int) (uint64, error) {
	return Namespace(fsys, procRoot, pid, "pid")
}

// Namespace returns the inode of pid's namespace of the given kind ("mnt",
// "pid", ...), read from the /proc/<pid>/ns/<kind> link ("kind:[inode]").
func Namespace(fsys FS, procRoot string, pid int, kind string) (uint64, error) {
	l, err := fsys.Readlink(filepath.Join(procRoot, strconv.Itoa(pid), "ns", kind))
	if err != nil {
		return 0, err
	}
	in, ok := strings.CutPrefix(l, kind+":[")
	in, ok2 := strings.CutSuffix(in, "]")
	if !ok || !ok2 {
		return 0, fmt.Errorf("unexpected ns link %q", l)
	}
	return strconv.ParseUint(in, 10, 64)
}

// StatState returns fields 3 (state) and 4 (parent PID) of /proc/<pid>/stat.
func StatState(stat []byte) (state byte, ppid int, err error) {
	i := bytes.LastIndexByte(stat, ')') // comm may contain spaces and ')'
	if i < 0 {
		return 0, 0, fmt.Errorf("stat: no comm field")
	}
	f := bytes.Fields(stat[i+1:]) // f[0] is field 3 (state)
	if len(f) < 2 || len(f[0]) != 1 {
		return 0, 0, fmt.Errorf("stat: no state and ppid fields")
	}
	ppid, err = strconv.Atoi(string(f[1]))
	return f[0][0], ppid, err
}

// ContainerProcesses lists the processes that belong to the container whose
// init process is initPID and whose mount namespace is ns: every process in
// that mount namespace (the init's descendants and processes exec'd into the
// container), and every descendant of the init that moved to a mount
// namespace of its own.
//
// Processes that exit during the listing are skipped. A process whose mount
// namespace or parent cannot be read for any other reason is skipped only
// when it cannot be the container's: it does not descend from the init and
// its cgroups (/proc/<pid>/cgroup, readable without ptrace access) are
// outside the container's. Otherwise it might hold the file, so the returned
// error names it; the PIDs that could be read are still returned. This keeps
// a scanner that may not read the node's other processes (an LSM profile that
// confines ptrace to its peers) from failing on them.
//
// A thread-group leader that exited while its other threads still run reads
// as a zombie whose namespace is gone; it is treated as unreadable, since its
// threads may hold the file.
func ContainerProcesses(fsys FS, procRoot string, initPID int, ns uint64) ([]int, error) {
	names, err := fsys.ReadDir(procRoot)
	if err != nil {
		return nil, err
	}
	type proc struct {
		pid       int
		nsKnown   bool // mount namespace read
		inNS      bool
		parentErr error // why the parent is unknown
		nsErr     error // why the mount namespace is unknown
	}
	parent := map[int]int{}
	var procs []proc
	for _, n := range names {
		pid, err := strconv.Atoi(n)
		if err != nil {
			continue
		}
		p := proc{pid: pid}
		var state byte
		stat, err := fsys.ReadFile(filepath.Join(procRoot, n, "stat"))
		if err == nil {
			var ppid int
			if state, ppid, err = StatState(stat); err == nil {
				parent[pid] = ppid
			}
		}
		if err != nil {
			if gone(err) {
				continue
			}
			p.parentErr = err
		}
		got, err := MountNS(fsys, procRoot, pid)
		switch {
		case err == nil:
			p.nsKnown, p.inNS = true, got == ns
		case gone(err):
			if state != 'Z' || !liveThreads(fsys, procRoot, n) {
				continue
			}
			p.nsErr = errors.New("thread-group leader exited while other threads still run")
		default:
			p.nsErr = err
		}
		procs = append(procs, p)
	}

	initCG := containerCgroups(fsys, procRoot, initPID, parent)
	var pids []int
	var unread []string
	sawInit := false
	for _, p := range procs {
		if p.nsKnown && (p.inNS || (p.parentErr == nil && descends(parent, p.pid, initPID))) {
			pids = append(pids, p.pid)
			sawInit = sawInit || p.pid == initPID
			continue
		}
		if p.nsKnown && p.parentErr == nil {
			continue // read in full: not the container's
		}
		// Something is unknown. Rule the process out only if it cannot be the
		// container's.
		if descends(parent, p.pid, initPID) || inCgroups(cgroups(fsys, procRoot, p.pid), initCG) {
			err := p.nsErr
			if err == nil {
				err = p.parentErr
			}
			unread = append(unread, fmt.Sprintf("pid %d: %v", p.pid, err))
		}
	}
	if !sawInit {
		unread = append([]string{fmt.Sprintf("pid %d: the init process is not in the listing; it exited or was replaced", initPID)}, unread...)
	}
	if len(unread) > 0 {
		return pids, fmt.Errorf("%d process(es) that may belong to the container could not be read (first: %s)", len(unread), unread[0])
	}
	return pids, nil
}

// liveThreads reports whether /proc/<pid>/task lists a thread other than the
// leader, or cannot be read (so that may be the case).
func liveThreads(fsys FS, procRoot, pid string) bool {
	tasks, err := fsys.ReadDir(filepath.Join(procRoot, pid, "task"))
	if err != nil {
		return !gone(err)
	}
	for _, t := range tasks {
		if t != pid {
			return true
		}
	}
	return false
}

// cgroups returns pid's cgroup paths keyed by hierarchy ("0:" for v2,
// "4:memory" for a v1 controller), from /proc/<pid>/cgroup. It returns nil
// when the file cannot be read or parsed.
func cgroups(fsys FS, procRoot string, pid int) map[string]string {
	raw, err := fsys.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "cgroup"))
	if err != nil {
		return nil
	}
	out := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		id, rest, ok := strings.Cut(line, ":")
		if !ok {
			return nil
		}
		ctl, p, ok := strings.Cut(rest, ":")
		if !ok {
			return nil
		}
		out[id+":"+ctl] = p
	}
	return out
}

// containerCgroups returns the container's cgroup in each hierarchy where the
// init's cgroup tells the container apart: the init's path, without a
// trailing /init.scope (a systemd init puts itself there, while processes
// exec'd into the container stay in the container's cgroup). A hierarchy in
// which the init sits where its parent (the runtime's shim) sits, or at the
// root, does not tell the container apart and is left out. It returns nil
// when nothing is known, which inCgroups treats as "may be inside".
func containerCgroups(fsys FS, procRoot string, initPID int, parent map[int]int) map[string]string {
	cg := cgroups(fsys, procRoot, initPID)
	if cg == nil {
		return nil
	}
	var shim map[string]string
	if pp, ok := parent[initPID]; ok && pp > 0 {
		shim = cgroups(fsys, procRoot, pp)
	}
	out := map[string]string{}
	for k, p := range cg {
		p = strings.TrimSuffix(p, "/init.scope")
		if p == "" || p == "/" || (shim != nil && shim[k] == cg[k]) {
			continue
		}
		out[k] = p
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// inCgroups reports whether a process with cgroups cg might be in the
// container whose cgroups are containerCG: in some hierarchy both share, its
// path is the container's or below it. Unknown cgroups on either side count
// as inside, so an unreadable process is never ruled out on missing data.
func inCgroups(cg, containerCG map[string]string) bool {
	if cg == nil || containerCG == nil {
		return true
	}
	for k, cp := range containerCG {
		p, ok := cg[k]
		if !ok {
			continue
		}
		if p == cp || strings.HasPrefix(p, cp+"/") {
			return true
		}
	}
	return false
}

// descends reports whether pid is initPID or one of its descendants.
func descends(parent map[int]int, pid, initPID int) bool {
	for steps := 0; steps <= len(parent); steps++ {
		if pid == initPID {
			return true
		}
		p, ok := parent[pid]
		if !ok || p == 0 || p == pid {
			return false
		}
		pid = p
	}
	return false
}

// HeldDeleted returns the descriptors of pid that hold a deleted file of the
// volume mount target, one of the init's mounts in initMounts.
//
// A descriptor counts when its link ends in " (deleted)" and the mount it was
// opened through (mnt_id in /proc/<pid>/fdinfo/<fd>, looked up in the
// holder's mountinfo, then the init's) is on target's device with a root at
// or below target's root. That ties the file to the volume however the holder
// names it: chrooted, or in a mount namespace of its own. Another volume on
// the same node disk has another root, so its revisions do not count. A
// deleted file whose mount is in neither table is not the volume's (memfd, a
// pipe), unless its path runs through a revision directory: then it may be,
// through a mount detached since, and that is an error.
//
// A process that exited, or a descriptor closed, between the listing and the
// read is skipped. Any other read error is returned, joined with the rest,
// after every descriptor has been read: a descriptor we could not read is not
// one that holds nothing.
func HeldDeleted(fsys FS, procRoot string, pid int, target Mount, initMounts []Mount) ([]kubestale.HeldFile, error) {
	base := filepath.Join(procRoot, strconv.Itoa(pid))
	dir := filepath.Join(base, "fd")
	fds, err := fsys.ReadDir(dir)
	if err != nil {
		if gone(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("read %s: %w", dir, err)
	}
	var (
		out    []kubestale.HeldFile
		errs   []error
		mounts map[int]Mount // the holder's, read on first need
	)
	for _, name := range fds {
		fd, err := strconv.Atoi(name)
		if err != nil {
			continue
		}
		link := filepath.Join(dir, name)
		l, err := fsys.Readlink(link)
		if err != nil {
			if !gone(err) {
				errs = append(errs, fmt.Errorf("read %s: %w", link, err))
			}
			continue
		}
		if !strings.HasSuffix(l, deletedSuffix) {
			continue
		}
		info := filepath.Join(base, "fdinfo", name)
		raw, err := fsys.ReadFile(info)
		if err != nil {
			if !gone(err) {
				errs = append(errs, fmt.Errorf("read %s: %w", info, err))
			}
			continue
		}
		id, err := mountID(raw)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", info, err))
			continue
		}
		if mounts == nil {
			mounts, err = mountTable(fsys, base)
			if err != nil {
				if gone(err) {
					return out, errors.Join(errs...)
				}
				errs = append(errs, err)
				mounts = map[int]Mount{}
			}
			for _, m := range initMounts {
				if _, ok := mounts[m.ID]; !ok {
					mounts[m.ID] = m
				}
			}
		}
		m, ok := mounts[id]
		if !ok {
			// A detached mount (umount -l after the open) or one in another
			// namespace. Only a path through a revision directory can be the
			// volume's; that one cannot be ruled out.
			if throughRevision(strings.TrimSuffix(l, deletedSuffix)) {
				errs = append(errs, fmt.Errorf("%s: mount %d of %s is in neither the holder's nor the init's mountinfo", info, id, l))
			}
			continue
		}
		if sameVolume(m, target) {
			out = append(out, kubestale.HeldFile{PID: pid, FD: fd, Path: l})
		}
	}
	return out, errors.Join(errs...)
}

// HeldMapped returns the deleted files of the volume mount target that pid
// maps into memory, from /proc/<pid>/maps. A process that mapped a revision
// and closed the descriptor holds no descriptor for it, but still reads the
// old content.
//
// maps gives the file's device and path, not the mount. A mapping counts when
// its path ends in " (deleted)", it is on target's device, its path runs
// through a revision directory, and either lies under mountPath or the volume
// is a tmpfs or ramfs of its own (a chrooted holder names it otherwise). A
// subPath of the volume names its mount point, not a revision directory, and
// does not count. On a node-disk volume (ConfigMap) a mapping under another
// path is not matched, since other volumes share that device.
func HeldMapped(fsys FS, procRoot string, pid int, target Mount, mountPath string) ([]kubestale.HeldFile, error) {
	name := filepath.Join(procRoot, strconv.Itoa(pid), "maps")
	raw, err := fsys.ReadFile(name)
	if err != nil {
		if gone(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("read %s: %w", name, err)
	}
	mountPath = strings.TrimSuffix(mountPath, "/")
	ownFS := target.FSType == "tmpfs" || target.FSType == "ramfs"
	seen := map[string]bool{}
	var out []kubestale.HeldFile
	for _, line := range strings.Split(string(raw), "\n") {
		// address perms offset dev inode path; the path may hold spaces.
		f := strings.Fields(line)
		if len(f) < 6 {
			continue
		}
		major, minor, ok := mapsDev(f[3])
		if !ok || major != target.Major || minor != target.Minor {
			continue
		}
		path := afterFields(line, 5)
		p, deleted := strings.CutSuffix(path, deletedSuffix)
		if !deleted || seen[path] {
			continue
		}
		p = strings.ReplaceAll(p, `\012`, "\n") // maps escapes only the newline
		// The kernel names the file it resolved, so a revision of the volume
		// always runs through its ..<timestamp> directory; a file of a mount
		// nested under the volume, or a subPath (its mount point), does not.
		if throughRevision(p) && (strings.HasPrefix(p, mountPath+"/") || ownFS) {
			seen[path] = true
			out = append(out, kubestale.HeldFile{PID: pid, FD: -1, Mapped: true, Path: path})
		}
	}
	return out, nil
}

// afterFields returns line from its (n+1)th space-separated field on, with
// the spaces inside that rest kept.
func afterFields(line string, n int) string {
	s := line
	for i := 0; i < n; i++ {
		s = strings.TrimLeft(s, " ")
		j := strings.IndexByte(s, ' ')
		if j < 0 {
			return ""
		}
		s = s[j:]
	}
	return strings.TrimLeft(s, " ")
}

// mapsDev parses the "major:minor" field of /proc/<pid>/maps, in hex.
func mapsDev(s string) (major, minor uint32, ok bool) {
	a, b, ok := strings.Cut(s, ":")
	if !ok {
		return 0, 0, false
	}
	x, err1 := strconv.ParseUint(a, 16, 32)
	y, err2 := strconv.ParseUint(b, 16, 32)
	if err1 != nil || err2 != nil {
		return 0, 0, false
	}
	return uint32(x), uint32(y), true
}

// throughRevision reports whether path runs through a kubelet revision
// directory (..<timestamp>).
func throughRevision(path string) bool {
	for _, seg := range strings.Split(path, "/") {
		if revisionDir.MatchString(seg) {
			return true
		}
	}
	return false
}

// mountID returns the mnt_id line of an fdinfo file.
func mountID(fdinfo []byte) (int, error) {
	sc := bufio.NewScanner(bytes.NewReader(fdinfo))
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), "mnt_id:"); ok {
			return strconv.Atoi(strings.TrimSpace(v))
		}
	}
	return 0, errors.New("no mnt_id")
}

// mountTable reads <base>/mountinfo, keyed by mount ID.
func mountTable(fsys FS, base string) (map[int]Mount, error) {
	raw, err := fsys.ReadFile(filepath.Join(base, "mountinfo"))
	if err != nil {
		return nil, err
	}
	ms, err := ParseMountinfo(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", filepath.Join(base, "mountinfo"), err)
	}
	out := make(map[int]Mount, len(ms))
	for _, m := range ms {
		out[m.ID] = m
	}
	return out, nil
}

// sameVolume reports whether mount m shows the volume target shows: the same
// device, with a root at or below target's root. A subPath of the volume
// (another mount, pinned to one revision) does not count: the kubelet never
// updates it, so its file reads as deleted after every rotation however
// recently it was opened. The scan reports a subPath only when it is the
// target, as NOT_UPDATABLE.
func sameVolume(m, target Mount) bool {
	if m.Major != target.Major || m.Minor != target.Minor {
		return false
	}
	if m.ID != target.ID && m.IsSubPath() {
		return false
	}
	root := strings.TrimSuffix(m.Root, deletedRoot)
	troot := strings.TrimSuffix(target.Root, deletedRoot)
	return within(root, troot)
}
