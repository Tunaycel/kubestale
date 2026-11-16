package resolve

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	runtimeapi "k8s.io/cri-api/pkg/apis/runtime/v1"
)

// The fixture is containerd's verbose ContainerStatus for the e2e workloads,
// captured with crictl on a kind node; "info" is trimmed to the fields
// kubestale reads plus a few neighbours.
const fixture = "testdata/kind-v1.37-containerd-2.3.4.json"

type captured struct {
	ID       string `json:"id"`
	Metadata struct {
		Name    string `json:"name"`
		Attempt uint32 `json:"attempt"`
	} `json:"metadata"`
	Labels map[string]string `json:"labels"`
	Mounts []struct {
		ContainerPath string `json:"containerPath"`
		HostPath      string `json:"hostPath"`
	} `json:"mounts"`
	Info string `json:"info"`
}

func load(t *testing.T) map[string]*runtimeapi.ContainerStatusResponse {
	t.Helper()
	b, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]captured
	if err := json.Unmarshal(b, &raw); err != nil {
		t.Fatal(err)
	}
	out := map[string]*runtimeapi.ContainerStatusResponse{}
	for pod, c := range raw {
		st := &runtimeapi.ContainerStatus{
			Id:       c.ID,
			Metadata: &runtimeapi.ContainerMetadata{Name: c.Metadata.Name, Attempt: c.Metadata.Attempt},
			State:    runtimeapi.ContainerState_CONTAINER_RUNNING,
			Labels:   c.Labels,
		}
		for _, m := range c.Mounts {
			st.Mounts = append(st.Mounts, &runtimeapi.Mount{ContainerPath: m.ContainerPath, HostPath: m.HostPath})
		}
		out[pod] = &runtimeapi.ContainerStatusResponse{Status: st, Info: map[string]string{"info": c.Info}}
	}
	return out
}

func TestFromStatus(t *testing.T) {
	sts := load(t)
	c, err := fromStatus(sts["holder"], "kubestale-e2e", "holder")
	if err != nil {
		t.Fatal(err)
	}
	if c.InitPID != 2743 || c.Name != "app" || c.RestartCount != 0 || c.ContainerID == "" || c.PodUID != "3d506813-fd4a-470f-b2c5-f3b865ac69b7" {
		t.Fatalf("container %+v", c)
	}
	m, ok := c.MountAt("/etc/secret/")
	if !ok || m.Kind() != Secret || m.VolumeName() != "secret" {
		t.Fatalf("mount %+v ok=%v kind=%q name=%q", m, ok, m.Kind(), m.VolumeName())
	}
	if _, ok := c.MountAt("/etc"); ok {
		t.Fatal("MountAt matched a parent directory")
	}
}

func TestMountKinds(t *testing.T) {
	sts := load(t)
	cases := []struct {
		pod, path string
		kind      VolumeKind
		volume    string
	}{
		{"holder", "/etc/secret", Secret, "secret"},
		{"holder", "/var/run/secrets/kubernetes.io/serviceaccount", Projected, ""},
		{"holder", "/etc/hosts", "", ""},
		{"holder", "/dev/termination-log", "", ""},
		{"subpath", "/etc/app/password", SubPath, ""},
		{"projected-holder", "/etc/bundle", Projected, "bundle"},
		{"cfg-holder", "/etc/cfg", ConfigMap, "cfg"},
		{"cfg-holder", "/etc/one/app.yaml", SubPath, ""},
	}
	for _, tc := range cases {
		c, err := fromStatus(sts[tc.pod], "kubestale-e2e", tc.pod)
		if err != nil {
			t.Fatal(err)
		}
		m, ok := c.MountAt(tc.path)
		if !ok {
			t.Fatalf("%s: no mount at %s", tc.pod, tc.path)
		}
		if m.Kind() != tc.kind {
			t.Errorf("%s %s: kind %q, want %q", tc.pod, tc.path, m.Kind(), tc.kind)
		}
		// The ServiceAccount volume's name is generated; only check it is set.
		if tc.volume != "" && m.VolumeName() != tc.volume {
			t.Errorf("%s %s: volume %q, want %q", tc.pod, tc.path, m.VolumeName(), tc.volume)
		}
	}
}

func TestKindOtherKubeletRoot(t *testing.T) {
	// k3s and MicroK8s keep the kubelet root elsewhere.
	m := Mount{HostPath: "/var/snap/microk8s/common/var/lib/kubelet/pods/3d50/volumes/kubernetes.io~secret/tls"}
	if m.Kind() != Secret || m.VolumeName() != "tls" {
		t.Fatalf("kind %q volume %q", m.Kind(), m.VolumeName())
	}
	if (Mount{HostPath: "/var/lib/kubelet/pods/3d50/volumes/kubernetes.io~empty-dir/cache"}).Kind() != Other {
		t.Fatal("emptyDir is not Other")
	}
}

func TestInitPIDErrors(t *testing.T) {
	for name, info := range map[string]map[string]string{
		"not verbose":   {},
		"bad json":      {"info": "{"},
		"no pid":        {"info": `{"runtimeType":"io.containerd.runc.v2"}`},
		"exited, pid 0": {"info": `{"pid":0}`},
	} {
		if _, err := initPID(info); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestPick(t *testing.T) {
	ctr := func(id, name string) *runtimeapi.Container {
		return &runtimeapi.Container{Id: id, Metadata: &runtimeapi.ContainerMetadata{Name: name}}
	}
	if _, err := pick(nil, "ns", "p", ""); err == nil || !strings.Contains(err.Error(), "no running container") {
		t.Fatalf("none: %v", err)
	}
	if id, err := pick([]*runtimeapi.Container{ctr("a", "app")}, "ns", "p", ""); err != nil || id != "a" {
		t.Fatalf("one: %q %v", id, err)
	}
	_, err := pick([]*runtimeapi.Container{ctr("a", "app"), ctr("b", "sidecar")}, "ns", "p", "")
	if err == nil || !strings.Contains(err.Error(), "app, sidecar") || !strings.Contains(err.Error(), "--container") {
		t.Fatalf("two: %v", err)
	}
}

// Sandbox statuses captured with crictl inspectp for a pod with its own PID
// namespaces and one with shareProcessNamespace.
const sandboxFixture = "testdata/sandboxes-kind-v1.37-containerd-2.3.4.json"

func TestWithSandbox(t *testing.T) {
	b, err := os.ReadFile(sandboxFixture)
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]struct {
		Sandbox struct {
			ID             string `json:"id"`
			RuntimeHandler string `json:"runtimeHandler"`
			PIDMode        string `json:"pidMode"`
			Info           string `json:"info"`
		} `json:"sandbox"`
		ContainerInfo string `json:"containerInfo"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		t.Fatal(err)
	}
	want := map[string]int{"holder": 0, "shared-pidns": 3394}
	for pod, r := range raw {
		sb := &runtimeapi.PodSandboxStatusResponse{
			Status: &runtimeapi.PodSandboxStatus{
				Id:             r.Sandbox.ID,
				RuntimeHandler: r.Sandbox.RuntimeHandler,
				Linux: &runtimeapi.LinuxPodSandboxStatus{Namespaces: &runtimeapi.Namespace{Options: &runtimeapi.NamespaceOption{
					Pid: runtimeapi.NamespaceMode(runtimeapi.NamespaceMode_value[r.Sandbox.PIDMode]),
				}}},
			},
			Info: map[string]string{"info": r.Sandbox.Info},
		}
		var c Container
		if err := withSandbox(&c, sb); err != nil {
			t.Fatalf("%s: %v", pod, err)
		}
		if c.SandboxPID != want[pod] {
			t.Errorf("%s: SandboxPID %d, want %d", pod, c.SandboxPID, want[pod])
		}
		v, err := verboseInfo(map[string]string{"info": r.ContainerInfo})
		if err != nil || v.RuntimeType != "io.containerd.runc.v2" {
			t.Errorf("%s: runtime type %q, %v", pod, v.RuntimeType, err)
		}
	}
}

func TestSandboxed(t *testing.T) {
	cases := []struct {
		typ, handler, want string
	}{
		{"io.containerd.runc.v2", "", ""},
		{"io.containerd.runsc.v1", "", "io.containerd.runsc.v1"},
		{"io.containerd.kata.v2", "", "io.containerd.kata.v2"},
		{"io.containerd.runc.v2", "gvisor", "gvisor"},
		{"", "kata-qemu", "kata-qemu"},
	}
	for _, c := range cases {
		got := Container{RuntimeType: c.typ, RuntimeHandler: c.handler}.Sandboxed()
		if got != c.want {
			t.Errorf("type %q handler %q: Sandboxed() = %q, want %q", c.typ, c.handler, got, c.want)
		}
	}
}
