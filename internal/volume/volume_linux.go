//go:build linux

package volume

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"

	"golang.org/x/sys/unix"
)

// Volume is a mounted volume's root directory as one container sees it,
// resolved so that nothing in the volume can redirect kubestale elsewhere.
//
// kubestale runs as root on the node and reaches the volume through
// /proc/<pid>/root. Plain path resolution there follows an absolute symlink
// from the node's root, not the container's, so a container that can write
// to the volume could otherwise point a key at any file on the node. The
// directory is therefore resolved with openat2 RESOLVE_IN_ROOT relative to
// /proc/<pid>/root, and keys with RESOLVE_BENEATH and RESOLVE_NO_XDEV
// relative to the directory: a key can only name a file inside the volume.
//
// The directory is not kept open between calls. An open descriptor pins the
// directory, which holds back the inotify events that tell a check the
// container or pod went away (IN_DELETE_SELF, IN_UNMOUNT). Each call
// resolves it again and checks that it is still the directory Open found.
//
// Resolving walks the container's own directories, so before each walk
// guard (when set) checks that the walk cannot reach a filesystem whose
// lookups can block; see check.Check.
type Volume struct {
	rootPath  string // <procRoot>/<pid>/root
	mountPath string
	mountID   int
	guard     func() error
	dev, ino  uint64
}

// ErrReplaced is returned when the mount path no longer names the
// directory Open found.
var ErrReplaced = errors.New("the volume directory was replaced")

// ErrOtherMount is returned when the mount path leads to another mount than
// the one mountinfo lists for it: a mount made later on the path hides it.
var ErrOtherMount = errors.New("the path leads to another mount than the volume's")

// Open resolves the volume mounted at mountPath in pid's root. mountPath is
// the mount point as mountinfo prints it, which has no symlinks, so none is
// followed on the way, and mountID its mount ID there. guard, if not nil,
// runs before every resolution and stops it with its error. Linux 5.8+
// (statx's mount ID).
func Open(procRoot string, pid int, mountPath string, mountID int, guard func() error) (*Volume, error) {
	v := &Volume{rootPath: filepath.Join(procRoot, strconv.Itoa(pid), "root"), mountPath: mountPath, mountID: mountID, guard: guard}
	fd, st, err := v.openDir()
	if err != nil {
		return nil, err
	}
	unix.Close(fd)
	v.dev, v.ino = st.Dev, st.Ino
	return v, nil
}

// openDir resolves the directory and returns an O_PATH descriptor for it,
// with the device and inode it has.
func (v *Volume) openDir() (int, unix.Stat_t, error) {
	var st unix.Stat_t
	if v.guard != nil {
		if err := v.guard(); err != nil {
			return -1, st, err
		}
	}
	root, err := unix.Open(v.rootPath, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, st, fmt.Errorf("open %s: %w", v.rootPath, err)
	}
	defer unix.Close(root)
	fd, err := openat2(root, v.mountPath, &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_IN_ROOT | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return -1, st, fmt.Errorf("open volume %s: %w", v.mountPath, err)
	}
	// AT_STATX_DONT_SYNC: answered from the inode the kernel holds, never
	// by asking the filesystem, in case this is not the directory Open
	// found and its filesystem does not answer.
	var stx unix.Statx_t
	if err := unix.Statx(fd, "", unix.AT_EMPTY_PATH|unix.AT_STATX_DONT_SYNC, unix.STATX_TYPE|unix.STATX_INO|unix.STATX_MNT_ID, &stx); err != nil {
		unix.Close(fd)
		return -1, st, fmt.Errorf("stat volume %s: %w", v.mountPath, err)
	}
	// mountinfo lists hidden mounts too and does not say which one a path
	// reaches; the directory opened does.
	if stx.Mask&unix.STATX_MNT_ID == 0 || stx.Mnt_id != uint64(v.mountID) {
		unix.Close(fd)
		return -1, st, fmt.Errorf("%s: %w", v.mountPath, ErrOtherMount)
	}
	st.Dev, st.Ino, st.Mode = unix.Mkdev(stx.Dev_major, stx.Dev_minor), stx.Ino, uint32(stx.Mode)
	return fd, st, nil
}

// withDir runs f on a fresh descriptor of the directory Open found.
func (v *Volume) withDir(f func(dir int) error) error {
	fd, st, err := v.openDir()
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if st.Dev != v.dev || st.Ino != v.ino {
		return fmt.Errorf("%s: %w", v.mountPath, ErrReplaced)
	}
	return f(fd)
}

// openat2 retries EAGAIN, which openat2(2) returns when it cannot rule out
// a ".." race during RESOLVE_IN_ROOT or RESOLVE_BENEATH resolution.
func openat2(dir int, path string, how *unix.OpenHow) (int, error) {
	for i := 0; ; i++ {
		fd, err := unix.Openat2(dir, path, how)
		if !errors.Is(err, unix.EAGAIN) || i == 2 {
			return fd, err
		}
	}
}

// Watch starts newWatcher on the directory itself, through a descriptor
// that is closed again once the watch exists: the watch follows the
// directory's inode, not mountPath.
func (v *Volume) Watch(newWatcher func(dir string) (Watcher, error)) (Watcher, error) {
	var w Watcher
	err := v.withDir(func(dir int) error {
		var err error
		w, err = newWatcher("/proc/self/fd/" + strconv.Itoa(dir))
		return err
	})
	return w, err
}

// Close releases nothing; Volume holds no descriptor between calls.
func (v *Volume) Close() error { return nil }

// Revision returns the directory ..data points at.
func (v *Volume) Revision() (string, error) {
	var rev string
	err := v.withDir(func(dir int) error {
		buf := make([]byte, unix.PathMax)
		n, err := unix.Readlinkat(dir, DataLink, buf)
		if err != nil {
			return fmt.Errorf("readlink %s: %w", DataLink, err)
		}
		rev = string(buf[:n])
		return nil
	})
	return rev, err
}

// Key returns the inode and content digest of key, after following ..data
// the way the application's own open does. A key that resolves outside the
// volume, or to anything but a regular file of at most MaxKeySize bytes, is
// an error. A ..data swap whose digest is unchanged did not change the key:
// a projected ServiceAccount token rotates ..data without touching other
// sources.
func (v *Volume) Key(key string) (Key, error) {
	var k Key
	err := v.withDir(func(dir int) error {
		var err error
		k, err = readKey(dir, key)
		return err
	})
	return k, err
}

func readKey(dir int, key string) (Key, error) {
	var k Key
	// O_PATH does not open the file itself, so a device or FIFO is
	// recognised before anything acts on it.
	pfd, err := openat2(dir, key, &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_XDEV | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		if errors.Is(err, unix.EXDEV) {
			return k, fmt.Errorf("key %s resolves outside the volume: %w", key, err)
		}
		return k, fmt.Errorf("open key %s: %w", key, err)
	}
	defer unix.Close(pfd)
	var st unix.Stat_t
	if err := unix.Fstat(pfd, &st); err != nil {
		return k, fmt.Errorf("stat key %s: %w", key, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return k, fmt.Errorf("key %s: %w", key, ErrNotRegular)
	}
	if st.Size > MaxKeySize {
		return k, fmt.Errorf("key %s: %d bytes, %w", key, st.Size, ErrTooLarge)
	}
	// Reopen, for reading, the very file the O_PATH descriptor names; a
	// rename or replace in between does not change which file that is.
	f, err := os.OpenFile("/proc/self/fd/"+strconv.Itoa(pfd), os.O_RDONLY|unix.O_NONBLOCK|unix.O_NOCTTY, 0)
	if err != nil {
		return k, fmt.Errorf("read key %s: %w", key, err)
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, MaxKeySize+1))
	if err != nil {
		return k, fmt.Errorf("hash key %s: %w", key, err)
	}
	if n > MaxKeySize {
		return k, fmt.Errorf("key %s: %w", key, ErrTooLarge)
	}
	k.Ino = st.Ino
	copy(k.Digest[:], h.Sum(nil))
	return k, nil
}
