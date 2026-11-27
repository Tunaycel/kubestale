package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path"
	"strings"
	"time"

	"github.com/Tunaycel/kubestale/internal/resolve"
	"github.com/Tunaycel/kubestale/pkg/kubestale"
)

// lookupTimeout bounds each call to the runtime or the API server.
const lookupTimeout = 10 * time.Second

// targetFlags are the flags scan and check share.
type targetFlags struct {
	pid                       int
	namespace, pod, container string
	criEndpoint               string
	mount                     string
	secret, configMap, key    string
	kubeconfig, kubeContext   string
}

func (t *targetFlags) register(fs *flag.FlagSet) {
	fs.IntVar(&t.pid, "pid", 0, "host PID of the container's init process, as the CRI reports it")
	fs.StringVar(&t.namespace, "n", "", "the pod's namespace")
	fs.StringVar(&t.namespace, "namespace", "", "the pod's namespace")
	fs.StringVar(&t.pod, "pod", "", "the pod's name")
	fs.StringVar(&t.container, "container", "", "the container's name; may be omitted when the pod runs one")
	fs.StringVar(&t.criEndpoint, "cri-endpoint", "", "the runtime's CRI socket (default: the first of "+strings.Join(resolve.DefaultEndpoints, ", ")+")")
	fs.StringVar(&t.mount, "mount", "", "the volume's mount path inside the container")
	fs.StringVar(&t.secret, "secret", "", "the Secret whose volume to use, found in the pod spec")
	fs.StringVar(&t.configMap, "configmap", "", "the ConfigMap whose volume to use, found in the pod spec")
	fs.StringVar(&t.key, "key", "", "the key in the Secret or ConfigMap (with --mount: the file name in the volume)")
	fs.StringVar(&t.kubeconfig, "kubeconfig", "", "kubeconfig for --secret/--configmap outside a pod (default: KUBECONFIG, ~/.kube/config)")
	fs.StringVar(&t.kubeContext, "context", "", "kubeconfig context")
}

// target is a resolved target. cri and before are set when the container
// came from the runtime, for a second lookup after a check.
type target struct {
	kubestale.Target
	cri          *resolve.CRI
	before       resolve.Container
	immutability resolve.Immutability
	sandboxed    string // the sandboxed runtime, if any
	// envVars take the key from the environment; envOnly: nothing else does.
	envVars []string
	envOnly bool
}

// notUpdatable reports a target whose key can never change in the
// container: it reaches it only through environment variables.
func (t *target) notUpdatable() (kubestale.Report, bool) {
	if !t.envOnly {
		return kubestale.Report{}, false
	}
	rep := kubestale.Report{Target: t.Target, Evidence: kubestale.Evidence{EnvVars: t.envVars, EnvOnly: true}}
	applyImmutability(t, &rep.Evidence)
	return rep, true
}

// applyEnv records environment variables that take the key next to the
// volume a run observed: the app may read either.
func applyEnv(t *target, ev *kubestale.Evidence) {
	if len(t.envVars) > 0 {
		ev.EnvVars = t.envVars
		fmt.Fprintf(os.Stderr, "kubestale: %s also reaches the container as environment variable(s) %s, which never update\n",
			t.Source, strings.Join(t.envVars, ", "))
	}
}

// unsupported reports a target no layer can observe.
func (t *target) unsupported() (kubestale.Report, bool) {
	if t.sandboxed == "" {
		return kubestale.Report{}, false
	}
	rep := kubestale.Report{Target: t.Target, Evidence: kubestale.Evidence{SandboxedRuntime: t.sandboxed}}
	return rep, true
}

func (t *target) close() {
	if t.cri != nil {
		_ = t.cri.Close() // a socket client; nothing to report on close
	}
}

func (t *targetFlags) source() (resolve.Source, bool, error) {
	switch {
	case t.secret != "" && t.configMap != "":
		return resolve.Source{}, false, errors.New("pass either --secret or --configmap, not both")
	case t.secret != "":
		return resolve.Source{Kind: resolve.SecretSource, Name: t.secret}, true, nil
	case t.configMap != "":
		return resolve.Source{Kind: resolve.ConfigMapSource, Name: t.configMap}, true, nil
	}
	return resolve.Source{}, false, nil
}

// resolve fills the target from --pid, or from the CRI and, for a named
// Secret or ConfigMap, the pod spec. needKey says whether the command needs
// a key (check does, scan does not).
func (t *targetFlags) resolve(ctx context.Context, cmd string, needKey bool) (*target, error) {
	src, bySource, err := t.source()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", cmd, err)
	}
	byPod := t.namespace != "" || t.pod != "" || t.container != ""
	switch {
	case byPod && t.pid != 0:
		return nil, fmt.Errorf("%s: pass either --pid or -n/--pod, not both", cmd)
	case bySource && !byPod:
		return nil, fmt.Errorf("%s: --secret and --configmap need -n and --pod", cmd)
	case !bySource && t.mount == "":
		return nil, fmt.Errorf("%s: pass --mount, or --secret or --configmap", cmd)
	case needKey && t.key == "":
		return nil, fmt.Errorf("%s: --key is required", cmd)
	case t.pid > 0:
		return &target{Target: kubestale.Target{PID: t.pid, MountPath: t.mount, Key: t.key}}, nil
	case t.namespace == "" || t.pod == "":
		return nil, fmt.Errorf("%s: pass --pid, or -n and --pod", cmd)
	}

	cri, err := resolve.DialCRI(t.criEndpoint)
	if err != nil {
		return nil, err
	}
	out := &target{cri: cri}
	fail := func(err error) (*target, error) { out.close(); return nil, err }
	c, err := lookup(ctx, cri, t)
	if err != nil {
		return fail(err)
	}
	out.before = c
	out.Target = kubestale.Target{
		Namespace: c.Namespace, Pod: c.Pod, Container: c.Name,
		PID: c.InitPID, SandboxPID: c.SandboxPID, MountPath: t.mount, Key: t.key,
	}
	if out.sandboxed = c.Sandboxed(); out.sandboxed != "" {
		// Nothing on the host shows this container's files; the pod
		// spec and mounts would only be resolved to be ignored.
		return out, nil
	}

	if bySource {
		if err := t.fromSpec(ctx, out, src); err != nil {
			return fail(fmt.Errorf("%s: %w", cmd, err))
		}
		if out.envOnly {
			return out, nil // no mount to check: the key is in the environment only
		}
	}
	if _, ok := c.MountAt(out.MountPath); !ok {
		return fail(fmt.Errorf("%s: %s is not a mount of %s/%s container %s; its volume mounts: %s",
			cmd, out.MountPath, c.Namespace, c.Pod, c.Name, volumeMounts(c)))
	}
	return out, nil
}

// fromSpec finds the mount and the key's file for src in the pod spec, and
// reads the source's immutable flag.
func (t *targetFlags) fromSpec(ctx context.Context, out *target, src resolve.Source) error {
	api, err := resolve.NewAPI(t.kubeconfig, t.kubeContext)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	pod, err := api.Pod(ctx, out.Namespace, out.Pod)
	if err != nil {
		return err
	}
	// The name may have been reused by a new pod since the runtime was asked.
	if string(pod.UID) != out.before.PodUID {
		return fmt.Errorf("pod %s/%s in the API server (uid %s) is not the one running on this node (uid %s)",
			out.Namespace, out.Pod, pod.UID, out.before.PodUID)
	}
	out.envVars = resolve.EnvUses(pod, out.Container, src, t.key)
	out.Source = src.String()
	locs, err := resolve.Locate(pod, out.Container, src, t.key)
	if errors.Is(err, resolve.ErrNotProjected) && len(out.envVars) > 0 {
		if t.mount != "" {
			return fmt.Errorf("%w; it reaches the container as environment variable(s) %s: drop --mount",
				err, strings.Join(out.envVars, ", "))
		}
		out.envOnly = true
		out.immutability, err = api.Immutable(ctx, out.Namespace, src)
		return err
	}
	if err != nil {
		return err
	}
	loc, err := choose(locs, t.mount)
	if err != nil {
		return fmt.Errorf("%s: %w", src, err)
	}
	out.MountPath, out.Source = loc.MountPath, src.String()
	if t.key != "" && !loc.SubPath {
		out.Key = loc.File
	}
	out.immutability, err = api.Immutable(ctx, out.Namespace, src)
	return err
}

// choose picks one location: the one at --mount if given, else the only
// whole-volume mount, else the only subPath mount.
func choose(locs []resolve.Location, mount string) (resolve.Location, error) {
	if mount != "" {
		for _, l := range locs {
			if path.Clean(l.MountPath) == path.Clean(mount) {
				return l, nil
			}
		}
		return resolve.Location{}, fmt.Errorf("not mounted at %s; it is mounted at %s", mount, describe(locs))
	}
	var whole, sub []resolve.Location
	for _, l := range locs {
		if l.SubPath {
			sub = append(sub, l)
		} else {
			whole = append(whole, l)
		}
	}
	switch {
	case len(whole) == 1:
		return whole[0], nil
	case len(whole) == 0 && len(sub) == 1:
		return sub[0], nil
	}
	return resolve.Location{}, fmt.Errorf("mounted in several places (%s); pass --mount", describe(locs))
}

func describe(locs []resolve.Location) string {
	out := make([]string, len(locs))
	for i, l := range locs {
		out[i] = l.MountPath
		if l.SubPath {
			out[i] += " (subPath)"
		}
	}
	return strings.Join(out, ", ")
}

func lookup(ctx context.Context, cri *resolve.CRI, t *targetFlags) (resolve.Container, error) {
	ctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	return cri.Container(ctx, t.namespace, t.pod, t.container)
}

func volumeMounts(c resolve.Container) string {
	var out []string
	for _, m := range c.Mounts {
		if k := m.Kind(); k != "" {
			out = append(out, fmt.Sprintf("%s (%s)", m.ContainerPath, k))
		}
	}
	if len(out) == 0 {
		return "none"
	}
	return strings.Join(out, ", ")
}

// applyImmutability records the source's immutable flag in the report.
func applyImmutability(t *target, ev *kubestale.Evidence) {
	switch t.immutability {
	case resolve.Immutable:
		ev.Immutable = true
	case resolve.ImmutabilityUnknown:
		if t.Source != "" {
			ev.ImmutableUnknown = true
			fmt.Fprintf(os.Stderr, "kubestale: cannot read %s (no get permission); immutability not reported\n", t.Source)
		}
	}
}
