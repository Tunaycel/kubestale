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
type Volume struct {
	rootPath  string // <procRoot>/<pid>/root
	mountPath string
	dev, ino  uint64
}

// ErrReplaced is returned when the mount path no longer names the
// directory Open found.
var ErrReplaced = errors.New("the volume directory was replaced")

// Open resolves the volume mounted at mountPath in pid's root. Linux 5.6+
// (openat2).
func Open(procRoot string, pid int, mountPath string) (*Volume, error) {
	v := &Volume{rootPath: filepath.Join(procRoot, strconv.Itoa(pid), "root"), mountPath: mountPath}
	fd, st, err := v.openDir()
	if err != nil {
		return nil, err
	}
	unix.Close(fd)
	v.dev, v.ino = st.Dev, st.Ino
	return v, nil
}

// openDir resolves the directory and returns an O_PATH descriptor for it.
func (v *Volume) openDir() (int, unix.Stat_t, error) {
	var st unix.Stat_t
	root, err := unix.Open(v.rootPath, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, st, fmt.Errorf("open %s: %w", v.rootPath, err)
	}
	defer unix.Close(root)
	fd, err := openat2(root, v.mountPath, &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_IN_ROOT | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return -1, st, fmt.Errorf("open volume %s: %w", v.mountPath, err)
	}
	if err := unix.Fstat(fd, &st); err != nil {
		unix.Close(fd)
		return -1, st, fmt.Errorf("stat volume %s: %w", v.mountPath, err)
	}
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
