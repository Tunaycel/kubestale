package resolve

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	runtimeapi "k8s.io/cri-api/pkg/apis/runtime/v1"
)

// DefaultEndpoints are tried in order when no endpoint is given: containerd,
// CRI-O, k3s's embedded containerd.
var DefaultEndpoints = []string{
	"/run/containerd/containerd.sock",
	"/var/run/crio/crio.sock",
	"/run/k3s/containerd/containerd.sock",
}

// Labels the kubelet sets on every container it creates.
const (
	labelNamespace = "io.kubernetes.pod.namespace"
	labelPod       = "io.kubernetes.pod.name"
	labelContainer = "io.kubernetes.container.name"
	labelPodUID    = "io.kubernetes.pod.uid"
)

// ErrNotFound: no running container matched.
var ErrNotFound = errors.New("no running container matched")

// CRI resolves containers through the container runtime's CRI socket.
type CRI struct {
	conn *grpc.ClientConn
	rt   runtimeapi.RuntimeServiceClient
}

var _ Resolver = (*CRI)(nil)

// DialCRI connects to the runtime's socket. An empty endpoint picks the
// first of DefaultEndpoints that exists. The connection is lazy; the first
// call reports an unreachable runtime.
func DialCRI(endpoint string) (*CRI, error) {
	if endpoint == "" {
		for _, e := range DefaultEndpoints {
			if _, err := os.Stat(e); err == nil {
				endpoint = e
				break
			}
		}
		if endpoint == "" {
			return nil, fmt.Errorf("no CRI socket found (tried %s); pass --cri-endpoint", strings.Join(DefaultEndpoints, ", "))
		}
	}
	conn, err := grpc.NewClient("unix://"+strings.TrimPrefix(endpoint, "unix://"),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return nil, fmt.Errorf("CRI %s: %w", endpoint, err)
	}
	return &CRI{conn: conn, rt: runtimeapi.NewRuntimeServiceClient(conn)}, nil
}

func (c *CRI) Close() error { return c.conn.Close() }

// Container finds the running container by the kubelet's labels and reads
// its verbose status.
func (c *CRI) Container(ctx context.Context, namespace, pod, name string) (Container, error) {
	sel := map[string]string{labelNamespace: namespace, labelPod: pod}
	if name != "" {
		sel[labelContainer] = name
	}
	list, err := c.rt.ListContainers(ctx, &runtimeapi.ListContainersRequest{Filter: &runtimeapi.ContainerFilter{
		State:         &runtimeapi.ContainerStateValue{State: runtimeapi.ContainerState_CONTAINER_RUNNING},
		LabelSelector: sel,
	}})
	if err != nil {
		return Container{}, fmt.Errorf("CRI ListContainers: %w", err)
	}
	id, err := pick(list.Containers, namespace, pod, name)
	if err != nil {
		return Container{}, err
	}
	st, err := c.rt.ContainerStatus(ctx, &runtimeapi.ContainerStatusRequest{ContainerId: id, Verbose: true})
	if err != nil {
		return Container{}, fmt.Errorf("CRI ContainerStatus %s: %w", id, err)
	}
	ctr, err := fromStatus(st, namespace, pod)
	if err != nil {
		return Container{}, err
	}
	sandboxID := list.Containers[0].GetPodSandboxId()
	sb, err := c.rt.PodSandboxStatus(ctx, &runtimeapi.PodSandboxStatusRequest{PodSandboxId: sandboxID, Verbose: true})
	if err != nil {
		return Container{}, fmt.Errorf("CRI PodSandboxStatus %s: %w", sandboxID, err)
	}
	if err := withSandbox(&ctr, sb); err != nil {
		return Container{}, err
	}
	return ctr, nil
}

// withSandbox adds what the pod's sandbox says: the runtime handler, and
// the pause process when the pod shares its PID namespace. The pause PID is
// in the sandbox's verbose info like a container's.
func withSandbox(c *Container, sb *runtimeapi.PodSandboxStatusResponse) error {
	s := sb.GetStatus()
	c.RuntimeHandler = s.GetRuntimeHandler()
	if s.GetLinux().GetNamespaces().GetOptions().GetPid() != runtimeapi.NamespaceMode_POD {
		return nil
	}
	v, err := verboseInfo(sb.GetInfo())
	if err != nil {
		return fmt.Errorf("sandbox %s: %w", s.GetId(), err)
	}
	if v.PID <= 0 {
		return fmt.Errorf("sandbox %s shares its PID namespace but reports no pause PID", s.GetId())
	}
	c.SandboxPID = v.PID
	return nil
}

// pick selects the one running container, or says why there is none.
func pick(cs []*runtimeapi.Container, namespace, pod, name string) (string, error) {
	who := namespace + "/" + pod
	if name != "" {
		who += " container " + name
	}
	switch len(cs) {
	case 0:
		return "", fmt.Errorf("%w on this node: %s", ErrNotFound, who)
	case 1:
		return cs[0].Id, nil
	}
	if name != "" {
		return "", fmt.Errorf("%d running containers for %s", len(cs), who)
	}
	names := make([]string, len(cs))
	for i, c := range cs {
		names[i] = c.GetMetadata().GetName()
	}
	sort.Strings(names)
	return "", fmt.Errorf("pod %s has %d running containers (%s); pass --container", who, len(cs), strings.Join(names, ", "))
}

// fromStatus reads the fields kubestale needs from a verbose status. The
// init PID is in the runtime-specific info map, under "info" as JSON, in
// both containerd and CRI-O.
func fromStatus(st *runtimeapi.ContainerStatusResponse, namespace, pod string) (Container, error) {
	s := st.GetStatus()
	if s == nil {
		return Container{}, errors.New("CRI ContainerStatus: empty status")
	}
	pid, err := initPID(st.GetInfo())
	if err != nil {
		return Container{}, fmt.Errorf("container %s: %w", s.GetId(), err)
	}
	v, _ := verboseInfo(st.GetInfo()) // initPID has parsed it already
	c := Container{
		Namespace:    namespace,
		Pod:          pod,
		Name:         s.GetMetadata().GetName(),
		PodUID:       s.GetLabels()[labelPodUID],
		ContainerID:  s.GetId(),
		InitPID:      pid,
		RestartCount: int(s.GetMetadata().GetAttempt()),
		RuntimeType:  v.RuntimeType,
	}
	for _, m := range s.GetMounts() {
		c.Mounts = append(c.Mounts, Mount{ContainerPath: m.GetContainerPath(), HostPath: m.GetHostPath()})
	}
	return c, nil
}

// verbose is the part of a verbose status's info JSON kubestale reads.
type verbose struct {
	PID         int    `json:"pid"`
	RuntimeType string `json:"runtimeType"`
}

func verboseInfo(info map[string]string) (verbose, error) {
	var v verbose
	raw, ok := info["info"]
	if !ok {
		return v, errors.New("verbose status has no info; the runtime does not report the init PID")
	}
	if err := json.Unmarshal([]byte(raw), &v); err != nil {
		return v, fmt.Errorf("parse verbose info: %w", err)
	}
	return v, nil
}

func initPID(info map[string]string) (int, error) {
	v, err := verboseInfo(info)
	if err != nil {
		return 0, err
	}
	if v.PID <= 0 {
		return 0, errors.New("verbose info has no init PID; the container is not running")
	}
	return v.PID, nil
}
