// Command kubestale reports whether processes in a container picked up a
// rotated Secret or ConfigMap file.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/Tunaycel/kubestale/internal/resolve"
	"github.com/Tunaycel/kubestale/internal/verdict"
	"github.com/Tunaycel/kubestale/pkg/check"
	"github.com/Tunaycel/kubestale/pkg/kubestale"
	"github.com/Tunaycel/kubestale/pkg/stale"
)

var version = "dev"

const usage = `kubestale: did the container pick up the rotated file?

Usage:
  kubestale scan  <target> --mount <path>                         Layer 0: deleted revisions held open
  kubestale check <target> --mount <path> --key <key> [--wait 5m] [--window 60s]
                                                                  Layer 1: was the new revision opened?
  kubestale agent ...                                             DaemonSet mode, v0.3
  kubestale version

Target, on the node with hostPID:
  -n <namespace> --pod <pod> [--container <name>] [--cri-endpoint <socket>]
      resolved through the container runtime (containerd, CRI-O)
  --pid <host pid of the container's init process>

Exit codes: 0 nothing stale found, 1 stale or non-updatable file,
2 usage or setup error, 3 inconclusive or unsupported.
`

// criTimeout bounds each call to the runtime.
const criTimeout = 10 * time.Second

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, usage)
		return 2
	}
	switch args[0] {
	case "scan":
		return runScan(args[1:])
	case "check":
		return runCheck(args[1:])
	case "version":
		fmt.Println(version)
		return 0
	case "agent":
		fmt.Fprintf(os.Stderr, "kubestale %s: not implemented yet\n", args[0])
		return 2
	case "-h", "--help", "help":
		fmt.Print(usage)
		return 0
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", args[0], usage)
		return 2
	}
}

// targetFlags are the flags scan and check share.
type targetFlags struct {
	pid                       int
	namespace, pod, container string
	criEndpoint               string
	mount                     string
}

func (t *targetFlags) register(fs *flag.FlagSet) {
	fs.IntVar(&t.pid, "pid", 0, "host PID of the container's init process, as the CRI reports it")
	fs.StringVar(&t.namespace, "n", "", "the pod's namespace")
	fs.StringVar(&t.namespace, "namespace", "", "the pod's namespace")
	fs.StringVar(&t.pod, "pod", "", "the pod's name")
	fs.StringVar(&t.container, "container", "", "the container's name; may be omitted when the pod runs one")
	fs.StringVar(&t.criEndpoint, "cri-endpoint", "", "the runtime's CRI socket (default: the first of "+strings.Join(resolve.DefaultEndpoints, ", ")+")")
	fs.StringVar(&t.mount, "mount", "", "the volume's mount path inside the container")
}

// resolve fills the target from --pid or from the CRI. The returned
// resolver, if any, is kept for a second lookup after a check.
func (t *targetFlags) resolve(ctx context.Context, cmd string) (kubestale.Target, *resolve.CRI, resolve.Container, error) {
	byPod := t.namespace != "" || t.pod != "" || t.container != ""
	switch {
	case t.mount == "":
		return kubestale.Target{}, nil, resolve.Container{}, fmt.Errorf("%s: --mount is required", cmd)
	case byPod && t.pid != 0:
		return kubestale.Target{}, nil, resolve.Container{}, fmt.Errorf("%s: pass either --pid or -n/--pod, not both", cmd)
	case t.pid > 0:
		return kubestale.Target{PID: t.pid, MountPath: t.mount}, nil, resolve.Container{}, nil
	case t.namespace == "" || t.pod == "":
		return kubestale.Target{}, nil, resolve.Container{}, fmt.Errorf("%s: pass --pid, or -n and --pod", cmd)
	}
	cri, err := resolve.DialCRI(t.criEndpoint)
	if err != nil {
		return kubestale.Target{}, nil, resolve.Container{}, err
	}
	c, err := lookup(ctx, cri, t)
	if err != nil {
		cri.Close()
		return kubestale.Target{}, nil, resolve.Container{}, err
	}
	if _, ok := c.MountAt(t.mount); !ok {
		cri.Close()
		return kubestale.Target{}, nil, resolve.Container{}, fmt.Errorf("%s: %s is not a mount of %s/%s container %s; its volume mounts: %s",
			cmd, t.mount, c.Namespace, c.Pod, c.Name, volumeMounts(c))
	}
	return kubestale.Target{
		Namespace: c.Namespace, Pod: c.Pod, Container: c.Name,
		PID: c.InitPID, MountPath: t.mount,
	}, cri, c, nil
}

func lookup(ctx context.Context, cri *resolve.CRI, t *targetFlags) (resolve.Container, error) {
	ctx, cancel := context.WithTimeout(ctx, criTimeout)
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

func runScan(args []string) int {
	var tf targetFlags
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	tf.register(fs)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	t, cri, _, err := tf.resolve(context.Background(), "scan")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	if cri != nil {
		cri.Close()
	}
	return report(stale.Scan(t, stale.Options{}))
}

func runCheck(args []string) int {
	var tf targetFlags
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	tf.register(fs)
	key := fs.String("key", "", "the key's file name in the volume")
	wait := fs.Duration("wait", check.DefaultWait, "how long to wait for a rotation that changes the key")
	window := fs.Duration("window", check.DefaultWindow, "how long after the rotation an open counts")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *key == "" {
		fmt.Fprintln(os.Stderr, "check: --key is required")
		return 2
	}
	if *wait <= 0 || *window <= 0 {
		fmt.Fprintln(os.Stderr, "check: --wait and --window must be positive")
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	t, cri, before, err := tf.resolve(ctx, "check")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	t.Key = *key
	armed := func() {
		fmt.Fprintf(os.Stderr, "kubestale: armed on %s; waiting up to %s for a rotation of %s\n", t.MountPath, *wait, *key)
	}
	rep := check.Check(ctx, t, check.Options{Wait: *wait, Window: *window, Armed: armed})
	if cri != nil {
		restarted(context.Background(), cri, &tf, before, &rep)
		cri.Close()
	}
	return report(rep)
}

// restarted asks the runtime again after the window. A different container
// ID or restart count means the container was replaced, whatever the init
// PID's start time says.
func restarted(ctx context.Context, cri *resolve.CRI, tf *targetFlags, before resolve.Container, rep *kubestale.Report) {
	after, err := lookup(ctx, cri, tf)
	switch {
	case errors.Is(err, resolve.ErrNotFound):
		rep.Evidence.ContainerRestarted = true
	case err != nil:
		rep.Evidence.Errors = append(rep.Evidence.Errors, "CRI lookup after the window: "+err.Error())
	case after.ContainerID != before.ContainerID || after.RestartCount != before.RestartCount:
		rep.Evidence.ContainerRestarted = true
	default:
		return
	}
	rep.Verdict, rep.Reason = verdict.Decide(rep.Evidence)
}

func report(rep kubestale.Report) int {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(rep); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	return rep.Verdict.ExitCode()
}
