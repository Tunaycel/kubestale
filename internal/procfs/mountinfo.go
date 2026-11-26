// Package procfs reads what the tool needs from /proc: a process's mounts,
// namespaces and open descriptors (Layer 0).
package procfs

import (
	"bufio"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
)

// Mount is one line of /proc/<pid>/mountinfo.
type Mount struct {
	ID, ParentID int
	Major, Minor uint32 // the superblock's s_dev, as the kernel sees it
	Root         string // path within the source filesystem
	MountPoint   string // path in the process's mount namespace
	FSType       string
	Source       string
}

// KernelDev is the device in the kernel's internal encoding, the value of
// inode->i_sb->s_dev that the eBPF program compares against.
func (m Mount) KernelDev() uint32 { return m.Major<<20 | m.Minor }

// Device is the device as mountinfo prints it.
func (m Mount) Device() string { return fmt.Sprintf("%d:%d", m.Major, m.Minor) }

// revisionDir matches the directory name the kubelet's AtomicWriter gives each
// revision of a Secret, ConfigMap, projected or downward API volume, for
// example ..2026_11_14_15_56_18.1452380136.
var revisionDir = regexp.MustCompile(`^\.\.\d{4}(_\d{2}){5}\.\d+$`)

// deletedRoot is what the kernel appends to a mount's root when the dentry
// the mount was bound to has been unlinked.
const deletedRoot = "//deleted"

// PinnedRevision reports the AtomicWriter revision a mount is bound to, and
// whether that revision has since been deleted.
//
// A whole volume is mounted at its root, so its root names no revision. For a
// subPath the kubelet resolves the key's symlinks (key -> ..data/key ->
// ..<timestamp>/key) and bind-mounts the resolved file, so the mount's root
// runs through one revision directory and stays there: the kubelet never
// updates a subPath. Observed on kubelet 1.37 for both tmpfs (Secret) and
// node-disk (ConfigMap) volumes.
func (m Mount) PinnedRevision() (rev string, deleted, ok bool) {
	root, deleted := strings.CutSuffix(m.Root, deletedRoot)
	for _, seg := range strings.Split(root, "/") {
		if revisionDir.MatchString(seg) {
			return seg, deleted, true
		}
	}
	return "", false, false
}

// IsSubPath reports whether the mount is a kubelet subPath of an
// AtomicWriter volume, which the kubelet never updates.
func (m Mount) IsSubPath() bool {
	_, _, ok := m.PinnedRevision()
	return ok
}

// ParseMountinfo parses the contents of /proc/<pid>/mountinfo.
func ParseMountinfo(r io.Reader) ([]Mount, error) {
	var out []Mount
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		if line == "" {
			continue
		}
		m, err := parseLine(line)
		if err != nil {
			return nil, fmt.Errorf("mountinfo line %d: %w", n, err)
		}
		out = append(out, m)
	}
	return out, sc.Err()
}

func parseLine(line string) (Mount, error) {
	// One space separates fields, and the kernel escapes every space, tab,
	// newline and backslash inside one. Nothing else may split a line: a
	// container picks the names in a mount's root, and a vertical tab in one
	// stays raw.
	f := strings.Split(line, " ")
	sep := -1
	for i := 6; i < len(f); i++ {
		if f[i] == "-" {
			sep = i
			break
		}
	}
	if sep < 0 || len(f) < sep+3 {
		return Mount{}, fmt.Errorf("malformed: %q", line)
	}
	var m Mount
	var err error
	if m.ID, err = strconv.Atoi(f[0]); err != nil {
		return Mount{}, fmt.Errorf("mount id: %w", err)
	}
	if m.ParentID, err = strconv.Atoi(f[1]); err != nil {
		return Mount{}, fmt.Errorf("parent id: %w", err)
	}
	maj, min, ok := strings.Cut(f[2], ":")
	if !ok {
		return Mount{}, fmt.Errorf("device %q", f[2])
	}
	ma, err1 := strconv.ParseUint(maj, 10, 32)
	mi, err2 := strconv.ParseUint(min, 10, 32)
	if err1 != nil || err2 != nil {
		return Mount{}, fmt.Errorf("device %q", f[2])
	}
	m.Major, m.Minor = uint32(ma), uint32(mi)
	m.Root = unescape(f[3])
	m.MountPoint = unescape(f[4])
	m.FSType = f[sep+1]
	m.Source = unescape(f[sep+2])
	return m, nil
}

// unescape decodes the octal escapes mountinfo uses for space, tab, newline
// and backslash.
func unescape(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+4 <= len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(v))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// MountFor returns the mount that contains path: the one with the longest
// mount point that is path or a parent of it. With stacked mounts on the same
// point, the last one wins, as in the kernel.
func MountFor(mounts []Mount, path string) (Mount, bool) {
	best, found := Mount{}, false
	for _, m := range mounts {
		if !within(path, m.MountPoint) {
			continue
		}
		if !found || len(m.MountPoint) >= len(best.MountPoint) {
			best, found = m, true
		}
	}
	return best, found
}

// MountsAlong returns every mount a walk to path passes through: the one at
// path and those at each of its ancestors, including mounts hidden under
// another at the same place.
func MountsAlong(mounts []Mount, path string) []Mount {
	var out []Mount
	for _, m := range mounts {
		if within(path, m.MountPoint) {
			out = append(out, m)
		}
	}
	return out
}

func within(path, dir string) bool {
	if dir == "/" || path == dir {
		return true
	}
	return strings.HasPrefix(path, dir+"/")
}
