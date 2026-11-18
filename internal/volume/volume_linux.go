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
// opened so that nothing in the volume can redirect kubestale elsewhere.
//
// kubestale runs as root on the node and reaches the volume through
// /proc/<pid>/root. Plain path resolution there follows an absolute symlink
// from the node's root, not the container's, so a container that can write
// to the volume could otherwise point a key at any file on the node. The
// directory is therefore resolved with openat2 RESOLVE_IN_ROOT relative to
// /proc/<pid>/root, and keys with RESOLVE_BENEATH and RESOLVE_NO_XDEV
// relative to the directory: a key can only name a file inside the volume.
type Volume struct {
	dir *os.File // O_PATH
}

// Open opens the volume mounted at mountPath in pid's root. Linux 5.6+
// (openat2).
func Open(procRoot string, pid int, mountPath string) (*Volume, error) {
	rootPath := filepath.Join(procRoot, strconv.Itoa(pid), "root")
	root, err := unix.Open(rootPath, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", rootPath, err)
	}
	defer unix.Close(root)
	fd, err := unix.Openat2(root, mountPath, &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_IN_ROOT | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return nil, fmt.Errorf("open volume %s in pid %d's root: %w", mountPath, pid, err)
	}
	return &Volume{dir: os.NewFile(uintptr(fd), mountPath)}, nil
}

// Path names the open directory for calls that take a path, such as an
// inotify watch: /proc/self/fd/<fd> resolves to this directory, not to
// whatever mountPath names by then.
func (v *Volume) Path() string { return "/proc/self/fd/" + strconv.Itoa(int(v.dir.Fd())) }

// Close releases the directory.
func (v *Volume) Close() error { return v.dir.Close() }

// Revision returns the directory ..data points at.
func (v *Volume) Revision() (string, error) {
	buf := make([]byte, unix.PathMax)
	n, err := unix.Readlinkat(int(v.dir.Fd()), DataLink, buf)
	if err != nil {
		return "", fmt.Errorf("readlink %s: %w", DataLink, err)
	}
	return string(buf[:n]), nil
}

// Key returns the inode and content digest of key, after following ..data
// the way the application's own open does. A key that resolves outside the
// volume, or to anything but a regular file of at most MaxKeySize bytes, is
// an error. A ..data swap whose digest is unchanged did not change the key:
// a projected ServiceAccount token rotates ..data without touching other
// sources.
func (v *Volume) Key(key string) (Key, error) {
	var k Key
	// O_PATH does not open the file itself, so a device or FIFO is
	// recognised before anything acts on it.
	pfd, err := unix.Openat2(int(v.dir.Fd()), key, &unix.OpenHow{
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
	// Reopen the very file the O_PATH descriptor names for reading.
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
