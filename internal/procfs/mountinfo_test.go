package procfs

import (
	"strings"
	"testing"
)

// Lines shaped like a container on a kind node: rootfs, a Secret volume
// (tmpfs), a projected token volume (tmpfs) and a subPath file mount.
const sample = `1270 1105 0:180 / / rw,relatime master:400 - overlay overlay rw,lowerdir=/l
1271 1270 0:183 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw
1290 1270 0:69 / /etc/secret rw,relatime - tmpfs tmpfs rw,size=8000k
1291 1270 0:70 / /var/run/secrets/kubernetes.io/serviceaccount ro,relatime - tmpfs tmpfs rw
1292 1270 254:1 /var/lib/kubelet/pods/u1/volume-subpaths/cfg/app/0 /etc/app/app.yaml ro,relatime - ext4 /dev/vda1 rw
1293 1270 0:71 / /mnt/with\040space rw - tmpfs tmpfs rw
`

func TestParseMountinfo(t *testing.T) {
	ms, err := ParseMountinfo(strings.NewReader(sample))
	if err != nil {
		t.Fatal(err)
	}
	if len(ms) != 6 {
		t.Fatalf("got %d mounts, want 6", len(ms))
	}
	s := ms[2]
	if s.MountPoint != "/etc/secret" || s.FSType != "tmpfs" || s.Device() != "0:69" {
		t.Fatalf("secret mount parsed as %+v", s)
	}
	if s.KernelDev() != 69 {
		t.Fatalf("KernelDev = %d, want 69", s.KernelDev())
	}
	if ms[4].KernelDev() != 254<<20|1 {
		t.Fatalf("KernelDev of 254:1 = %d", ms[4].KernelDev())
	}
	if ms[5].MountPoint != "/mnt/with space" {
		t.Fatalf("escape not decoded: %q", ms[5].MountPoint)
	}
	if s.IsSubPath() || !ms[4].IsSubPath() {
		t.Fatal("subPath detection wrong")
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
		"/etc/app/app.yaml":   "/etc/app/app.yaml",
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
