package procfs

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/Tunaycel/kubestale/pkg/kubestale"
)

// FS is the part of the filesystem the scan reads, so tests can fake /proc.
type FS interface {
	ReadDir(name string) ([]string, error)
	Readlink(name string) (string, error)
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

const deletedSuffix = " (deleted)"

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

// ProcessesInMountNS lists the PIDs whose mount namespace is ns. Processes
// that exit during the listing are skipped.
func ProcessesInMountNS(fsys FS, procRoot string, ns uint64) ([]int, error) {
	names, err := fsys.ReadDir(procRoot)
	if err != nil {
		return nil, err
	}
	var pids []int
	for _, n := range names {
		pid, err := strconv.Atoi(n)
		if err != nil {
			continue
		}
		got, err := MountNS(fsys, procRoot, pid)
		if err != nil {
			continue // exited, or another user's process we may not read
		}
		if got == ns {
			pids = append(pids, pid)
		}
	}
	return pids, nil
}

// HeldDeleted returns the descriptors of pid that point at a deleted file
// under mountPath. Paths are as the process sees them, so mountPath is the
// path inside the container.
//
// A process that exited between the listing and the scan returns no error:
// it holds nothing. Any other read error is returned, because a descriptor
// table we could not read is not an empty one.
func HeldDeleted(fsys FS, procRoot string, pid int, mountPath string) ([]kubestale.HeldFile, error) {
	dir := filepath.Join(procRoot, strconv.Itoa(pid), "fd")
	fds, err := fsys.ReadDir(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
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
		target, err := fsys.Readlink(filepath.Join(dir, name))
		if err != nil {
			continue // closed since the listing
		}
		path, deleted := strings.CutSuffix(target, deletedSuffix)
		if deleted && strings.HasPrefix(path, mountPath+"/") {
			out = append(out, kubestale.HeldFile{PID: pid, FD: fd, Path: target})
		}
	}
	return out, nil
}
