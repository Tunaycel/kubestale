// Command kubestale reports whether processes in a container picked up a
// rotated Secret or ConfigMap file.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/Tunaycel/kubestale/pkg/check"
	"github.com/Tunaycel/kubestale/pkg/kubestale"
	"github.com/Tunaycel/kubestale/pkg/stale"
)

var version = "dev"

const usage = `kubestale: did the container pick up the rotated file?

Usage:
  kubestale scan --pid <host pid> --mount <path in container>    Layer 0: deleted revisions held open
  kubestale check --pid <host pid of init> --mount <path> --key <key> [--wait 5m] [--window 60s]
                                                                 Layer 1: was the new revision opened?
  kubestale agent ...                                            DaemonSet mode, v0.3
  kubestale version

Exit codes: 0 nothing stale found, 1 stale or non-updatable file,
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
		return runStale(args[1:])
	case "version":
		fmt.Println(version)
		return 0
	case "check":
		return runCheck(args[1:])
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

func runStale(args []string) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	pid := fs.Int("pid", 0, "host PID of a process in the target container")
	mount := fs.String("mount", "", "the volume's mount path inside the container")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *pid <= 0 || *mount == "" {
		fmt.Fprintln(os.Stderr, "scan: --pid and --mount are required")
		return 2
	}
	return report(stale.Scan(kubestale.Target{PID: *pid, MountPath: *mount}, stale.Options{}))
}

func runCheck(args []string) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	pid := fs.Int("pid", 0, "host PID of the container's init process, as the CRI reports it")
	mount := fs.String("mount", "", "the volume's mount path inside the container")
	key := fs.String("key", "", "the key's file name in the volume")
	wait := fs.Duration("wait", check.DefaultWait, "how long to wait for a rotation that changes the key")
	window := fs.Duration("window", check.DefaultWindow, "how long after the rotation an open counts")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *pid <= 0 || *mount == "" || *key == "" {
		fmt.Fprintln(os.Stderr, "check: --pid, --mount and --key are required")
		return 2
	}
	if *wait <= 0 || *window <= 0 {
		fmt.Fprintln(os.Stderr, "check: --wait and --window must be positive")
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	t := kubestale.Target{PID: *pid, MountPath: *mount, Key: *key}
	armed := func() {
		fmt.Fprintf(os.Stderr, "kubestale: armed on %s; waiting up to %s for a rotation of %s\n", *mount, *wait, *key)
	}
	return report(check.Check(ctx, t, check.Options{Wait: *wait, Window: *window, Armed: armed}))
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
