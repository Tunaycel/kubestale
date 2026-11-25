package procfs

import (
	"strings"
	"testing"
)

// Lines captured from containers on a kind v0.33 node (kubelet v1.37.0,
// containerd 2.3.4, kernel 6.6): the rootfs, a Secret volume (tmpfs), the
// projected ServiceAccount token (tmpfs), a Secret key mounted by subPath
// after a rotation deleted its revision, a ConfigMap volume (node disk) and a
// ConfigMap key mounted by subPath (volume and pod IDs shortened). The last
// line is synthetic and covers the
// octal escapes the kernel writes for spaces.
const sample = `4798 4535 0:603 / / rw,relatime shared:599 - overlay overlay rw,lowerdir=/l
5848 5840 0:856 / /etc/secret ro,relatime - tmpfs tmpfs rw,size=16233636k,noswap
5964 5950 0:885 / /var/run/secrets/kubernetes.io/serviceaccount ro,relatime - tmpfs tmpfs rw,size=16233636k,noswap
5963 5950 0:863 /..2026_11_14_15_56_18.1452380136/password//deleted /etc/app/password ro,relatime - tmpfs tmpfs rw,size=16233636k,noswap
6054 6046 8:80 /data/docker/volumes/4a83/_data/lib/kubelet/pods/bc04/volumes/kubernetes.io~configmap/cfg /etc/cfg ro,relatime - ext4 /dev/sdf rw
6061 6046 8:80 /data/docker/volumes/4a83/_data/lib/kubelet/pods/bc04/volumes/kubernetes.io~configmap/cfg/..2026_11_14_15_58_39.2322309457/app.yaml /etc/one/app.yaml ro,relatime - ext4 /dev/sdf rw
6070 6046 0:71 / /mnt/with\040space rw - tmpfs tmpfs rw
`

func TestParseMountinfo(t *testing.T) {
	ms, err := ParseMountinfo(strings.NewReader(sample))
	if err != nil {
		t.Fatal(err)
	}
	if len(ms) != 7 {
		t.Fatalf("got %d mounts, want 7", len(ms))
	}
	s := ms[1]
	if s.MountPoint != "/etc/secret" || s.FSType != "tmpfs" || s.Device() != "0:856" {
		t.Fatalf("secret mount parsed as %+v", s)
	}
	if s.KernelDev() != 856 {
		t.Fatalf("KernelDev = %d, want 856", s.KernelDev())
	}
	if ms[4].KernelDev() != 8<<20|80 {
		t.Fatalf("KernelDev of 8:80 = %d", ms[4].KernelDev())
	}
	if ms[6].MountPoint != "/mnt/with space" {
		t.Fatalf("escape not decoded: %q", ms[6].MountPoint)
	}
}

func TestPinnedRevision(t *testing.T) {
	ms, _ := ParseMountinfo(strings.NewReader(sample))
	cases := []struct {
		i       int
		rev     string
		deleted bool
		subPath bool
	}{
		{0, "", false, false}, // rootfs
		{1, "", false, false}, // Secret volume
		{2, "", false, false}, // projected token
		{3, "..2026_11_14_15_56_18.1452380136", true, true},
		{4, "", false, false}, // ConfigMap volume: root is the volume directory
		{5, "..2026_11_14_15_58_39.2322309457", false, true},
	}
	for _, c := range cases {
		m := ms[c.i]
		rev, deleted, ok := m.PinnedRevision()
		if rev != c.rev || deleted != c.deleted || ok != c.subPath || m.IsSubPath() != c.subPath {
			t.Errorf("%s: PinnedRevision = (%q, %v, %v), want (%q, %v, %v)", m.MountPoint, rev, deleted, ok, c.rev, c.deleted, c.subPath)
		}
	}
	// Names that only look like a revision are not one.
	for _, root := range []string{"/..data/key", "/..2026_11_14/key", "/x..2026_11_14_15_56_18.1/key"} {
		if (Mount{Root: root}).IsSubPath() {
			t.Errorf("%q detected as a revision", root)
		}
	}
}

func TestParseMountinfoMalformed(t *testing.T) {
	for _, line := range []string{"1 2 0:1 / /x rw", "x 2 0:1 / /x rw - tmpfs t rw", "1 2 01 / /x rw - tmpfs t rw"} {
		if _, err := ParseMountinfo(strings.NewReader(line)); err == nil {
			t.Errorf("no error for %q", line)
		}
	}
}

func TestMountFor(t *testing.T) {
	ms, _ := ParseMountinfo(strings.NewReader(sample))
	cases := map[string]string{
		"/etc/secret":         "/etc/secret",
		"/etc/secret/db-pass": "/etc/secret",
		"/etc/secretive":      "/",
		"/etc/app/password":   "/etc/app/password",
		"/etc/cfg/app.yaml":   "/etc/cfg",
		"/var/run/secrets/kubernetes.io/serviceaccount/token": "/var/run/secrets/kubernetes.io/serviceaccount",
	}
	for path, want := range cases {
		m, ok := MountFor(ms, path)
		if !ok || m.MountPoint != want {
			t.Errorf("MountFor(%q) = %q, want %q", path, m.MountPoint, want)
		}
	}
}

func TestUnescape(t *testing.T) {
	cases := map[string]string{`a\040b`: "a b", `a\134b`: `a\b`, `tail\04`: `tail\04`, `x\`: `x\`, "plain": "plain"}
	for in, want := range cases {
		if got := unescape(in); got != want {
			t.Errorf("unescape(%q) = %q, want %q", in, got, want)
		}
	}
}

// The kernel separates fields with one space and escapes space, tab, newline
// and backslash only. Other white space stays raw, and a container chooses
// the names in a mount's root by renaming a subPath's source directory, so it
// must not be able to move the fields: here the emptyDir mounted at /sub
// would be taken for the volume at /etc/secret.
func TestParseMountinfoOtherWhiteSpace(t *testing.T) {
	for _, sp := range []string{"\v", "\f", "\r", "\u0085", " ", " "} {
		line := "3 1 8:48 /pods/e/x" + sp + "/etc/secret" + sp + " /sub rw - ext4 /dev/sdd rw\n"
		ms, err := ParseMountinfo(strings.NewReader("2 1 0:69 / /etc/secret ro - tmpfs tmpfs rw\n" + line))
		if err != nil {
			t.Fatalf("%q: %v", sp, err)
		}
		if got := ms[1].MountPoint; got != "/sub" {
			t.Errorf("%q: mount point %q, want /sub", sp, got)
		}
		if m, _ := MountFor(ms, "/etc/secret"); m.Device() != "0:69" {
			t.Errorf("%q: /etc/secret is on device %s, want 0:69", sp, m.Device())
		}
	}
}

// A source can be empty: the field is still there.
func TestParseMountinfoEmptySource(t *testing.T) {
	ms, err := ParseMountinfo(strings.NewReader("2 1 0:69 / /etc/secret ro - tmpfs  rw\n"))
	if err != nil || len(ms) != 1 || ms[0].FSType != "tmpfs" || ms[0].Source != "" {
		t.Fatalf("%+v, %v", ms, err)
	}
}

func TestMountsAlong(t *testing.T) {
	ms, err := ParseMountinfo(strings.NewReader(`1 0 0:180 / / rw - overlay overlay rw
3 1 0:90 / /etc rw - fuse src rw
4 1 0:91 / /etcetera rw - nfs4 src rw
5 3 0:92 / /etc/secret rw - ext4 src rw
2 5 0:69 / /etc/secret ro - tmpfs tmpfs rw
6 2 0:93 / /etc/secret/sub rw - cifs src rw
`))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, m := range MountsAlong(ms, "/etc/secret") {
		got = append(got, m.FSType)
	}
	if s := strings.Join(got, " "); s != "overlay fuse ext4 tmpfs" {
		t.Fatalf("mounts along /etc/secret: %s", s)
	}
}
