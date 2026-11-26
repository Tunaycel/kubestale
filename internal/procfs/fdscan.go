package procfs

import (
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
	// Dev returns the device, as mountinfo prints it ("major:minor"), of the
	// file name refers to, following a /proc/<pid>/fd/<n> link to the open
	// file itself.
	Dev(name string) (string, error)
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
// A zombie's namespace links also read as gone.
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

// ParentPID returns field 4 of /proc/<pid>/stat, the parent's PID.
func ParentPID(stat []byte) (int, error) {
	i := bytes.LastIndexByte(stat, ')') // comm may contain spaces and ')'
	if i < 0 {
		return 0, fmt.Errorf("stat: no comm field")
	}
	f := bytes.Fields(stat[i+1:]) // f[0] is field 3 (state)
	if len(f) < 2 {
		return 0, fmt.Errorf("stat: no ppid field")
	}
	return strconv.Atoi(string(f[1]))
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
// outside the init's. Otherwise it might hold the file, so the returned error
// names it; the PIDs that could be read are still returned. This keeps a
// scanner that may not read the node's other processes (an LSM profile that
// confines ptrace to its peers) from failing on them.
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
		stat, err := fsys.ReadFile(filepath.Join(procRoot, n, "stat"))
		if err == nil {
			var ppid int
			if ppid, err = ParentPID(stat); err == nil {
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
			continue
		default:
			p.nsErr = err
		}
		procs = append(procs, p)
	}

	initCG := cgroups(fsys, procRoot, initPID)
	var pids []int
	var unread []string
	for _, p := range procs {
		if p.nsKnown && (p.inNS || (p.parentErr == nil && descends(parent, p.pid, initPID))) {
			pids = append(pids, p.pid)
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
	if len(unread) > 0 {
		return pids, fmt.Errorf("%d process(es) that may belong to the container could not be read (first: %s)", len(unread), unread[0])
	}
	return pids, nil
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

// inCgroups reports whether a process with cgroups cg might be in the
// container whose init has cgroups initCG: in some hierarchy both share, its
// path is the init's or below it. Unknown cgroups on either side count as
// inside, so an unreadable process is never ruled out on missing data.
func inCgroups(cg, initCG map[string]string) bool {
	if cg == nil || initCG == nil {
		return true
	}
	for k, ip := range initCG {
		p, ok := cg[k]
		if !ok {
			continue
		}
		if p == ip || ip == "/" || strings.HasPrefix(p, strings.TrimSuffix(ip, "/")+"/") {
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

// HeldDeleted returns the descriptors of pid that point at a deleted file of
// the volume mounted at mountPath on device dev ("major:minor").
//
// A descriptor counts when its link ends in " (deleted)" and either names a
// path under mountPath, or names a path through a kubelet revision directory
// (..<timestamp>) and the open file is on dev. The second form finds a
// revision held by a process whose paths differ from the init's: one that
// chrooted, or moved to a mount namespace of its own.
//
// A process that exited, or a descriptor closed, between the listing and the
// read returns no error. Any other read error is returned, because a
// descriptor we could not read is not one that holds nothing.
func HeldDeleted(fsys FS, procRoot string, pid int, mountPath, dev string) ([]kubestale.HeldFile, error) {
	dir := filepath.Join(procRoot, strconv.Itoa(pid), "fd")
	fds, err := fsys.ReadDir(dir)
	if err != nil {
		if gone(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("read %s: %w", dir, err)
	}
	mountPath = strings.TrimSuffix(mountPath, "/")
	var out []kubestale.HeldFile
	for _, name := range fds {
		fd, err := strconv.Atoi(name)
		if err != nil {
			continue
		}
		link := filepath.Join(dir, name)
		target, err := fsys.Readlink(link)
		if err != nil {
			if gone(err) {
				continue // closed since the listing
			}
			return out, fmt.Errorf("read %s: %w", link, err)
		}
		path, deleted := strings.CutSuffix(target, deletedSuffix)
		if !deleted {
			continue
		}
		if strings.HasPrefix(path, mountPath+"/") {
			out = append(out, kubestale.HeldFile{PID: pid, FD: fd, Path: target})
			continue
		}
		if dev == "" || !throughRevision(path) {
			continue
		}
		got, err := fsys.Dev(link)
		if err != nil {
			if gone(err) {
				continue
			}
			return out, fmt.Errorf("stat %s: %w", link, err)
		}
		if got == dev {
			out = append(out, kubestale.HeldFile{PID: pid, FD: fd, Path: target})
		}
	}
	return out, nil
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
