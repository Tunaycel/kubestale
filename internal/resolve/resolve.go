// Package resolve turns a pod and container name into what the observers
// need: the container's init PID on the node, its restart count and the
// volumes it mounts.
//
// The init PID comes from the CRI (ContainerStatus, verbose: info.pid),
// never from "PID 1 of the namespace": with shareProcessNamespace the pod's
// PID 1 is the pause process. The PID is numbered in the node's PID
// namespace, so the caller must run with hostPID.
package resolve

import (
	"context"
	"path"
	"strings"
)

// Container identifies a running container on this node.
type Container struct {
	Namespace, Pod, Name string
	PodUID               string // the kubelet's io.kubernetes.pod.uid label
	ContainerID          string
	InitPID              int // in the node's PID namespace
	RestartCount         int // CRI metadata.attempt
	Mounts               []Mount
	// SandboxPID is the pod's pause process when the pod shares one PID
	// namespace (shareProcessNamespace), else 0.
	SandboxPID int
	// RuntimeType (containerd's info.runtimeType, e.g.
	// io.containerd.runc.v2) and RuntimeHandler (the RuntimeClass handler)
	// name the OCI runtime.
	RuntimeType, RuntimeHandler string
}

// sandboxedMarkers are substrings of runtime types and handlers of runtimes
// that run the container in their own kernel (gVisor's Sentry, a Kata VM).
// Its opens never reach the host's security_file_open, and the init PID the
// CRI reports is a host-side process, not the application.
var sandboxedMarkers = []string{"runsc", "gvisor", "kata"}

// Sandboxed names the sandboxed runtime the container runs under, or "".
func (c Container) Sandboxed() string {
	for _, v := range []string{c.RuntimeType, c.RuntimeHandler} {
		lv := strings.ToLower(v)
		for _, m := range sandboxedMarkers {
			if strings.Contains(lv, m) {
				return v
			}
		}
	}
	return ""
}

// Mount is one of the container's mounts as the CRI reports it.
type Mount struct {
	ContainerPath string
	HostPath      string
}

// VolumeKind is the kubelet volume plugin behind a mount, read from its
// host path, or "" when the mount is not a pod volume.
type VolumeKind string

const (
	Secret      VolumeKind = "secret"
	ConfigMap   VolumeKind = "configmap"
	Projected   VolumeKind = "projected"
	DownwardAPI VolumeKind = "downward-api"
	// SubPath: the kubelet bind-mounts one file of a volume, and the CRI
	// path does not say which plugin it came from.
	SubPath VolumeKind = "subpath"
	Other   VolumeKind = "other"
)

// Kind classifies the mount by the kubelet's layout of its host path:
// /var/lib/kubelet/pods/<uid>/volumes/kubernetes.io~<plugin>/<volume> and
// /var/lib/kubelet/pods/<uid>/volume-subpaths/<volume>/<container>/<index>.
// The kubelet root can differ (k3s, MicroK8s), so only the part after the
// pod UID is matched.
func (m Mount) Kind() VolumeKind {
	parts := strings.Split(path.Clean(m.HostPath), "/")
	for i := 0; i+1 < len(parts); i++ {
		switch parts[i] {
		case "volume-subpaths":
			return SubPath
		case "volumes":
			switch strings.TrimPrefix(parts[i+1], "kubernetes.io~") {
			case "secret":
				return Secret
			case "configmap":
				return ConfigMap
			case "projected":
				return Projected
			case "downward-api":
				return DownwardAPI
			}
			return Other
		}
	}
	return ""
}

// VolumeName is the pod volume's name, the last element of a whole-volume
// mount's host path, or "" for anything else.
func (m Mount) VolumeName() string {
	switch m.Kind() {
	case "", SubPath, Other:
		return ""
	}
	return path.Base(path.Clean(m.HostPath))
}

// MountAt returns the container's mount at containerPath.
func (c Container) MountAt(containerPath string) (Mount, bool) {
	want := path.Clean(containerPath)
	for _, m := range c.Mounts {
		if path.Clean(m.ContainerPath) == want {
			return m, true
		}
	}
	return Mount{}, false
}

// Resolver finds containers on this node.
type Resolver interface {
	// Container finds the running container. An empty name selects the
	// pod's only running container.
	Container(ctx context.Context, namespace, pod, name string) (Container, error)
	Close() error
}
