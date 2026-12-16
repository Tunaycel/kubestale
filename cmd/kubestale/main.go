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
	"syscall"

	"github.com/Tunaycel/kubestale/internal/resolve"
	"github.com/Tunaycel/kubestale/internal/verdict"
	"github.com/Tunaycel/kubestale/pkg/check"
	"github.com/Tunaycel/kubestale/pkg/kubestale"
	"github.com/Tunaycel/kubestale/pkg/probe"
	"github.com/Tunaycel/kubestale/pkg/stale"
)

var version = "dev"

const usage = `kubestale: did the container pick up the rotated file?

Usage:
  kubestale scan  <target> <volume>                               Layer 0: deleted revisions held open
  kubestale check <target> <volume> --key <key> [--wait 5m] [--window 60s]
                                                                  Layer 1: was the new revision opened?
  kubestale probe --addr <host:port> (--expect-cert <file> | --expect-sha256 <hex>)
                  [--server-name <sni>] [--wait 0] [--interval 2s] [--timeout 10s]
                                                                  Layer 2: is the expected certificate served?
  kubestale agent ...                                             DaemonSet mode, v0.3
  kubestale version

Target, on the node with hostPID:
  -n <namespace> --pod <pod> [--container <name>] [--cri-endpoint <socket>]
      resolved through the container runtime (containerd, CRI-O)
  --pid <host pid of the container's init process>

Volume:
  --secret <name> | --configmap <name>
      found in the pod spec (needs -n/--pod and get on pods); --key is the
      key in the object, mapped through the volume's items
  --mount <path in the container>
      --key is the file name in the volume

Probe:
  compares the SHA-256 of the leaf certificate a new TLS connection is
  served with the expected one; reads certificates only, never a private
  key or a Secret, and does not verify the server's identity. With --wait
  it retries every --interval and stops at the first match; the last
  attempt runs when the wait ends, so a run lasts at most --wait plus one
  --timeout. Point --addr at one pod: behind a Service each connection can
  reach another pod, and one updated pod is enough for a match.

Exit codes: 0 nothing stale found (probe: expected certificate served),
1 stale or non-updatable file (probe: another certificate served),
2 usage or setup error, 3 inconclusive or unsupported.
`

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
	case "probe":
		return runProbe(args[1:])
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

func runScan(args []string) int {
	var tf targetFlags
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	tf.register(fs)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	t, err := tf.resolve(context.Background(), "scan", false)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	t.close()
	if rep, ok := t.unsupported(); ok {
		rep.Verdict, rep.Reason = verdict.Decide(rep.Evidence)
		return report(rep)
	}
	if rep, ok := t.notUpdatable(); ok {
		rep.Verdict, rep.Reason = verdict.Decide(rep.Evidence)
		return report(rep)
	}
	rep := stale.Scan(t.Target, stale.Options{})
	applyImmutability(t, &rep.Evidence)
	applyEnv(t, &rep.Evidence)
	rep.Verdict, rep.Reason = verdict.Decide(rep.Evidence)
	return report(rep)
}

func runCheck(args []string) int {
	var tf targetFlags
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	tf.register(fs)
	wait := fs.Duration("wait", check.DefaultWait, "how long to wait for a rotation that changes the key")
	window := fs.Duration("window", check.DefaultWindow, "how long after the rotation an open counts")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *wait <= 0 || *window <= 0 {
		fmt.Fprintln(os.Stderr, "check: --wait and --window must be positive")
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	t, err := tf.resolve(ctx, "check", true)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	defer t.close()

	if rep, ok := t.unsupported(); ok {
		rep.Verdict, rep.Reason = verdict.Decide(rep.Evidence)
		return report(rep)
	}
	if rep, ok := t.notUpdatable(); ok {
		// The kubelet never updates the environment; there is no rotation
		// to wait for.
		rep.Verdict, rep.Reason = verdict.Decide(rep.Evidence)
		return report(rep)
	}
	if t.immutability == resolve.Immutable {
		// The kubelet never updates it; there is no rotation to wait for.
		rep := kubestale.Report{Target: t.Target, Evidence: kubestale.Evidence{Immutable: true}}
		applyEnv(t, &rep.Evidence)
		rep.Verdict, rep.Reason = verdict.Decide(rep.Evidence)
		return report(rep)
	}
	armed := func() {
		fmt.Fprintf(os.Stderr, "kubestale: armed on %s; waiting up to %s for a rotation of %s\n", t.MountPath, *wait, t.Key)
	}
	rep := check.Check(ctx, t.Target, check.Options{Wait: *wait, Window: *window, Armed: armed})
	applyImmutability(t, &rep.Evidence)
	applyEnv(t, &rep.Evidence)
	if t.cri != nil {
		restarted(context.Background(), t, &tf, &rep.Evidence)
	}
	rep.Verdict, rep.Reason = verdict.Decide(rep.Evidence)
	return report(rep)
}

// restarted asks the runtime again after the window. A different container
// ID or restart count means the container was replaced, whatever the init
// PID's start time says.
func restarted(ctx context.Context, t *target, tf *targetFlags, ev *kubestale.Evidence) {
	after, err := lookup(ctx, t.cri, tf)
	switch {
	case errors.Is(err, resolve.ErrNotFound):
		ev.ContainerRestarted = true
	case err != nil:
		ev.Errors = append(ev.Errors, "CRI lookup after the window: "+err.Error())
	case after.ContainerID != t.before.ContainerID || after.RestartCount != t.before.RestartCount:
		ev.ContainerRestarted = true
	}
}

func report(rep kubestale.Report) int {
	return emit(rep, rep.Verdict)
}

func emit(doc any, v kubestale.Verdict) int {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(doc); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	return v.ExitCode()
}

func runProbe(args []string) int {
	fs := flag.NewFlagSet("probe", flag.ContinueOnError)
	addr := fs.String("addr", "", "the TLS endpoint, host:port")
	serverName := fs.String("server-name", "", "SNI to send (default: the host in --addr)")
	certFile := fs.String("expect-cert", "", "PEM file whose first certificate is the expected one (tls.crt; a file with a private key is refused)")
	fingerprint := fs.String("expect-sha256", "", "SHA-256 fingerprint of the expected certificate's DER, hex, colons allowed")
	wait := fs.Duration("wait", 0, "keep trying this long for the expected certificate (0: one attempt)")
	interval := fs.Duration("interval", probe.DefaultInterval, "pause between attempts")
	timeout := fs.Duration("timeout", probe.DefaultTimeout, "limit for each connection and handshake")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "probe: unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	if err := probe.SplitAddress(*addr); err != nil {
		fmt.Fprintln(os.Stderr, "probe: --addr:", err)
		return 2
	}
	if *wait < 0 || *interval <= 0 || *timeout <= 0 {
		fmt.Fprintln(os.Stderr, "probe: --wait must not be negative; --interval and --timeout must be positive")
		return 2
	}
	o := probe.Options{Address: *addr, ServerName: *serverName, Wait: *wait, Interval: *interval, Timeout: *timeout}
	switch {
	case (*certFile == "") == (*fingerprint == ""):
		fmt.Fprintln(os.Stderr, "probe: give exactly one of --expect-cert and --expect-sha256")
		return 2
	case *certFile != "":
		data, err := os.ReadFile(*certFile)
		if err != nil {
			fmt.Fprintln(os.Stderr, "probe:", err)
			return 2
		}
		if o.Expected, err = probe.ExpectedFromPEM(data); err != nil {
			fmt.Fprintf(os.Stderr, "probe: %s: %v\n", *certFile, err)
			return 2
		}
	default:
		var err error
		if o.Expected, err = probe.ParseSHA256(*fingerprint); err != nil {
			fmt.Fprintln(os.Stderr, "probe: --expect-sha256:", err)
			return 2
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	rep := probe.Probe(ctx, o)
	return emit(rep, rep.Verdict)
}
