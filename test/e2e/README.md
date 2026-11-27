# End-to-end suite

`run.sh` runs kubestale against a real kind cluster. A real kubelet writes the volumes with its
AtomicWriter, a real API update rotates them, and kubestale runs on the node in one-shot
`hostPID` pods, the way the agent will run: a scan with `CAP_SYS_PTRACE` as its only capability,
a check with `CAP_BPF`, `CAP_PERFMON`, `CAP_SYS_ADMIN` and `CAP_SYS_PTRACE`. Checks are armed
before the rotation and collected after it. Every pod mounts containerd's CRI socket: checks and
E18 find their container by pod name, the other scans by the PID crictl reports. Pods run as
the `kubestale` ServiceAccount, which may get pods, Secrets and ConfigMaps in the namespace;
E23 runs as `kubestale-pods-only` to show a missing Secret permission.

```bash
make e2e            # create cluster, run, delete
KEEP=1 make e2e     # keep the cluster for inspection
```

| File | Content |
|---|---|
| `run.sh` | cluster setup, image build and load, scenarios E01–E30, summary |
| `manifests/workloads.yaml` | Secrets (one immutable), a ConfigMap, the pods that read them in different ways, and kubestale's ServiceAccounts |

The scenarios and their results are listed in
[docs/development.md](../../docs/development.md#measured-results). Each maps to a row of the
adversarial matrix in [docs/architecture.md](../../docs/architecture.md#8-adversarial-test-matrix).
`WINDOW` (default 20) sets the checks' window in seconds. `USE_IMAGE=ghcr.io/tunaycel/kubestale@sha256:...`
runs the suite against a published image instead of a local build; only the node's platform is
loaded into kind.
