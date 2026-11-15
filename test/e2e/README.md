# End-to-end scenarios

One directory per row of the adversarial matrix in
[docs/architecture.md](../../docs/architecture.md#8-adversarial-test-matrix). Each holds the pod
manifest, the rotation step and the expected verdict. `run.sh` creates a kind cluster, runs every
scenario and compares verdicts.

v0.1 needs rows 2 (exec probe reads, app does not), 6 (subPath) and 7 (rotation before the tool
started). Not written yet.
