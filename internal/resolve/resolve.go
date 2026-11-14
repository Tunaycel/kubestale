// Package resolve turns a pod and container name into what the observers
// need: the container's init PID on the host and the volume's mount path.
//
// v0.2. The init PID comes from the CRI (containerd ContainerStatus, verbose
// info.pid), never from "PID 1 of the namespace": with shareProcessNamespace
// the pod's PID 1 is the pause process.
package resolve

import "context"

// Container identifies a running container on this node.
type Container struct {
	Namespace, Pod, Name string
	ContainerID          string
	InitPID              int // host PID
	RestartCount         int
}

// Volume maps a Secret or ConfigMap to where the container sees it.
type Volume struct {
	Source    string // Secret or ConfigMap name
	Key       string
	MountPath string // inside the container
	Immutable bool
}

// Resolver finds containers and their volumes.
type Resolver interface {
	Container(ctx context.Context, namespace, pod, name string) (Container, error)
	Volume(ctx context.Context, c Container, source, key string) (Volume, error)
}
