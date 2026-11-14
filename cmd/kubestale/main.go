// Command kubestale reports whether processes in a container picked up a
// rotated Secret or ConfigMap file.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/Tunaycel/kubestale/pkg/kubestale"
	"github.com/Tunaycel/kubestale/pkg/stale"
)

var version = "dev"

const usage = `kubestale: did the container pick up the rotated file?

Usage:
  kubestale scan --pid <host pid> --mount <path in container>    Layer 0: deleted revisions held open
  kubestale check ...                                            Layer 1 (eBPF), v0.2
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
	case "check", "agent":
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
	rep := stale.Scan(kubestale.Target{PID: *pid, MountPath: *mount}, stale.Options{})
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(rep); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	return rep.Verdict.ExitCode()
}
