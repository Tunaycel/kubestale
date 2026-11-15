# End-to-end suite

`run.sh` runs kubestale against a real kind cluster. A real kubelet writes the volumes with its
AtomicWriter, a real API update rotates them, and kubestale runs on the node in a one-shot
`hostPID` pod with `CAP_SYS_PTRACE` as its only capability, the way the agent will run.

```bash
make e2e            # create cluster, run, delete
KEEP=1 make e2e     # keep the cluster for inspection
```

| File | Content |
|---|---|
| `run.sh` | cluster setup, image build and load, scenarios E01–E12, summary |
| `manifests/workloads.yaml` | one Secret, one ConfigMap and the pods that read them in different ways |

The scenarios and their results are listed in
[docs/development.md](../../docs/development.md#measured-results). Each maps to a row of the
adversarial matrix in [docs/architecture.md](../../docs/architecture.md#8-adversarial-test-matrix).
Scenarios that need Layer 1 (an app that reopens, an exec probe that reads) arrive with v0.2.
