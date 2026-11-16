# Development environment

kubestale is tested against real components only: a real kernel verifier, a real kubelet
writing real volumes, a real rotation. Nothing in the suite simulates the kernel or Kubernetes.
Unit tests use mountinfo lines captured from a running cluster.

## Requirements

`make doctor` probes the machine and prints one line per requirement.

| Area | Requirement | Why | Verified with |
|---|---|---|---|
| Kernel | Linux 5.8+ to load at all; **verified on x86_64 5.10, 5.15, 6.1, 6.6, 6.12 and 7.0** | BPF ring buffer (5.8), `fexit` (5.5 on x86_64, about 6.0 on arm64), BTF (5.4); older kernels report `UNSUPPORTED` (5.4 tested) | kernel matrix (5.4–6.12), 6.6.87 (WSL2), 7.0 (CI runner) |
| Kernel | `/sys/kernel/btf/vmlinux` | CO-RE relocations resolve against the running kernel | 6.0 MB BTF |
| Kernel | `CONFIG_BPF_SYSCALL`, `CONFIG_BPF_JIT`, `CONFIG_DEBUG_INFO_BTF` | load and JIT the program | `y` |
| Kernel | `CONFIG_DYNAMIC_FTRACE_WITH_DIRECT_CALLS` | BPF trampoline behind `fexit` | `y` |
| Toolchain | Go 1.26+ | module language version; the oldest Go release still receiving security fixes | 1.26.11 (Linux, `toolchain` in go.mod), 1.27 (Windows) |
| Toolchain | clang 14+ with the BPF target | compiles `bpf/kubestale.bpf.c` | 21.1.8 |
| Toolchain | libbpf headers (`libbpf-dev`) | `bpf_helpers.h`, `bpf_tracing.h`, `bpf_core_read.h` | Ubuntu 26.04 package |
| Toolchain | bpftool 7+ | verifier log, attach, run-time statistics | 7.7.0 |
| Cluster | Docker 24+, kind 0.20+, kubectl 1.28+ | end-to-end suite | 29.0.1, 0.33.0, 1.37 |
| Cluster | node image | real kubelet and containerd | kindest/node v1.37.0, containerd 2.3.4 |

On Windows, everything Linux-side runs in WSL2 (Ubuntu); Docker Desktop provides the cluster.
On Ubuntu:

```bash
sudo apt-get install -y golang-go clang llvm libbpf-dev bpftool make
```

## Libraries

The module has no third-party dependency today. Each library below enters with the code that
uses it, never ahead of it, so `go.mod` always matches what the binary links.

| Library | Enters in | Used for | Why this one |
|---|---|---|---|
| Go standard library | v0.1 | `/proc` parsing, CLI, JSON | Layer 0 needs nothing else |
| `github.com/cilium/ebpf` | v0.2 | load the CO-RE object, attach `fexit`, read the ring buffer; `bpf2go` embeds the object | pure Go, no cgo or libbpf at run time; used by Cilium, Tetragon and Inspektor Gadget |
| `k8s.io/cri-api` v0.37.2 + `google.golang.org/grpc` v1.85.0 | v0.2 (in use) | `ListContainers` by the kubelet's labels, `ContainerStatus` (verbose) for the init PID, restart count and mounts | the kubelet's own runtime interface; works with containerd and CRI-O |
| `k8s.io/client-go`, `k8s.io/api`, `k8s.io/apimachinery` v0.37.2 | v0.2 (in use) | pod spec to volume to `mountPath` and the key's file; Secret and ConfigMap `immutable` flag | the reference client |
| `k8s.io/cli-runtime` | v0.2 | `--context`, `-n` and resource arguments for `kubectl stale` | the flags every kubectl plugin shares |
| `golang.org/x/sys/unix` | v0.2 (in use) | inotify on `/proc/<pid>/root/<mountPath>`, `IN_Q_OVERFLOW` | direct access to queue overflow, which must map to `INCONCLUSIVE` |
| `github.com/prometheus/client_golang` | v0.3 | agent metrics | the standard exposition library |

## Make targets

| Target | What it does | Needs |
|---|---|---|
| `make test` | `go vet` and unit tests | Go |
| `make doctor` | probes kernel, toolchain and cluster tools | Linux |
| `make verify-bpf` | compiles the eBPF program, loads it through the verifier, attaches it, measures it, unloads it | Linux, root |
| `make generate` | compiles `bpf/kubestale.bpf.c` with bpf2go into `internal/observer` and records the source digest | Linux, clang |
| `make check-generate` | fails when the C source changed without `make generate` (runs in CI) | sha256sum |
| `make test-integration` | loads the committed object through the Go observer and checks which opens produce events, then runs whole checks against a real tmpfs rotation | Linux, root |
| `make kernel-matrix KERNEL=5.10` | boots that kernel in a QEMU VM (little-vm-helper image, pulled by digest) and runs the integration tests in it; 5.4 must report `UNSUPPORTED` | Linux with KVM, docker, qemu, zstd |
| `make image` | builds the container image (static binary on distroless, digest-pinned bases) | Docker |
| `make e2e` | creates a kind cluster, runs every scenario, deletes the cluster (`KEEP=1` keeps it; `USE_IMAGE=<ref>` tests a published image instead of building one) | Docker, kind |

## Continuous integration

`.github/workflows/ci.yml` runs on every pull request and on pushes to `main`:

| Job | Runs | Proves |
|---|---|---|
| `vet, test, govulncheck` | `gofmt`, `go vet`, `go test -race`, `govulncheck` | the code builds, is race-free under test and calls no known-vulnerable code |
| `eBPF verify (runner kernel)`, `eBPF verify (arm64 runner)` | `hack/doctor.sh kernel toolchain`, `hack/verify-bpf.sh`, `make test-integration` | the program passes the verifier, attaches and passes the integration tests on the x86_64 and the arm64 runner's kernel |
| `e2e (kind)` | `hack/doctor.sh cluster`, `test/e2e/run.sh` | scenarios E01–E28 on a fresh cluster |
| `kernel <version>` | `hack/kernel-matrix.sh` for 5.4, 5.10, 5.15, 6.1, 6.6, 6.12 | the integration tests pass in a VM on each kernel; 5.4 reports `UNSUPPORTED` |

The workflow follows the same rules as the rest of the repository: `pull_request` only (never
`pull_request_target`), a read-only token, no secrets and no caches, actions pinned by commit
SHA, kind and kubectl pinned by version and SHA-256, and VM images pinned by digest. `actionlint`
and `zizmor` reported no findings up to the e2e job; the kernel and release jobs were added later
and have not been run through them.

## Releases

`.github/workflows/release.yml` runs when a tag `vX.Y.Z` is pushed:

| Job | Permissions | Publishes |
|---|---|---|
| `image (amd64, arm64)` | `packages: write` | `ghcr.io/tunaycel/kubestale:<tag>`, cross-compiled for both platforms; the job runs the pushed amd64 image and checks its version |
| `GitHub Release` | `contents: write` | static `kubestale-linux-amd64`, `kubestale-linux-arm64` and `SHA256SUMS`, with the image digest in the notes |

Releases are not signed yet. Keyless signing records the repository's name in Sigstore's public
log, and GitHub's private alternative needs GitHub Enterprise Cloud; signing comes when the
repository is public.

## Measured results

Kernel 6.6.87.2 (WSL2), kind v0.33.0, kubelet v1.37.0, containerd 2.3.4.

**eBPF program** (`make verify-bpf`, 20 000 opens), the same object source on two kernels:

| Metric | Linux 6.6.87 (WSL2, clang 21) | Linux 7.0.0-1017-azure (CI runner, clang 18) |
|---|---|---|
| Attach point in BTF | `security_file_open` present | `security_file_open` present |
| Verifier | accepted, 6059 instructions | accepted, 4377 instructions |
| Stack | 64 bytes | 64 bytes |
| Invocations per open | 1.01 | 1.02 |
| Cost per `open`, nothing watched | 139 ns mean | 120 ns mean |

Both hosts are shared virtual machines, so the cost is an upper bound that varies with load; the
instruction count differs because each kernel's CO-RE relocations and verifier differ.

**Kernel matrix** (`hack/kernel-matrix.sh`, CI job `kernel <version>`): each kernel boots from a
cilium/little-vm-helper `kind` image (tag `<kernel>-20261021.083220`, pulled by digest) under QEMU
with KVM, and the observer and check integration tests run inside it as root.

| Kernel | BTF | cgroup | Result |
|---|---|---|---|
| 5.4.302 | present | v2 | program refused: "no BPF ring buffer (Linux 5.8+)"; `check` reports `UNSUPPORTED`, Layer 0 still reports a held deleted revision |
| 5.10.272 | present | v2 | 14 tests pass |
| 5.15.223 | present | v2 | 14 tests pass |
| 6.1.190 | present | v2 | 14 tests pass |
| 6.6.160 | present | v2 | 14 tests pass |
| 6.12.114 | present | v2 | 14 tests pass |

The first run found a real defect: on 5.4 the missing ring buffer failed the load with a plain
`EINVAL`, which was not classified, so `check` reported `INCONCLUSIVE`. `New` now probes for the
ring buffer and tracing programs first. Every image boots with cgroup v2, so matrix row 11 rests on
kubestale reading no cgroup data; no run used a cgroup v1 host.

**End-to-end suite** (`make e2e`): 28 of 28 scenarios pass locally. E13–E17 and E24–E28 are Layer 1
checks, armed before the rotation with a 20 s window. E13–E24 find their container through the
CRI; E13, E17 and E19–E24 name the volume by Secret or ConfigMap, read from the pod spec.

| ID | Scenario | Verdict | Exit |
|---|---|---|---|
| E01 | Secret holder before rotation | `NO_OLD_REVISION_HELD` | 0 |
| E02 | Secret key mounted by subPath | `NOT_UPDATABLE` | 1 |
| E03 | path that is not a mount | `INCONCLUSIVE` | 3 |
| E04 | ConfigMap holder before rotation | `NO_OLD_REVISION_HELD` | 0 |
| E05 | ConfigMap key mounted by subPath | `NOT_UPDATABLE` | 1 |
| E06 | projected (Secret + ConfigMap) holder before rotation | `NO_OLD_REVISION_HELD` | 0 |
| E07 | Secret holder after rotation | `HOLDS_OLD_REVISION` | 1 |
| E08 | process that rereads, after rotation | `NO_OLD_REVISION_HELD` | 0 |
| E09 | ConfigMap holder after rotation | `HOLDS_OLD_REVISION` | 1 |
| E10 | projected holder after rotation | `HOLDS_OLD_REVISION` | 1 |
| E11 | Secret subPath after rotation | `NOT_UPDATABLE`, pinned revision deleted | 1 |
| E12 | scanner without `CAP_SYS_PTRACE` | `INCONCLUSIVE` | 3 |
| E13 | app spawns a child that rereads the Secret | `OPENED_NEW_REVISION` | 0 |
| E14 | app reloads on inotify within milliseconds | `OPENED_NEW_REVISION` | 0 |
| E15 | holder never rereads; an exec probe reads the file | `HOLDS_OLD_REVISION`, no open counted | 1 |
| E16 | app read the file once at startup and closed it | `NOT_OPENED_WITHIN_WINDOW` | 1 |
| E17 | app rereads a disk-backed ConfigMap | `OPENED_NEW_REVISION` | 0 |
| E18 | scan with the container found by pod name through the CRI | `NO_OLD_REVISION_HELD`, same PID as crictl | 0 |
| E19 | Secret named instead of its mount path | `NO_OLD_REVISION_HELD`, mount `/etc/secret` | 0 |
| E20 | Secret key mounted by subPath, found from the spec | `NOT_UPDATABLE` | 1 |
| E21 | immutable Secret | `NOT_UPDATABLE`, `immutable: true` | 1 |
| E22 | check on an immutable Secret | `NOT_UPDATABLE` without waiting | 1 |
| E23 | no permission to read Secrets | `NO_OLD_REVISION_HELD`, `immutable_unknown: true` | 0 |
| E24 | key projected as `db/pass` by `items` | `OPENED_NEW_REVISION`, key `db/pass` | 0 |
| E25 | a second check on E13's container at the same time | `OPENED_NEW_REVISION` (both) | 0 |
| E26 | `shareProcessNamespace`, reader double-forked and reparented to pause | `OPENED_NEW_REVISION`, `sandbox_pid` set | 0 |
| E27 | container stopped by the runtime during the check | `INCONCLUSIVE`, `container_restarted` | 3 |
| E28 | projected volume: another source rotates, the watched key does not | `NO_CHANGE` | 3 |

The kubelet applied the rotation 22 to 77 seconds after the API update in these runs; the suite
waits up to `TIMEOUT` (180 s) and fails if it does not.

## What the real cluster corrected

Running against a real kubelet changed three assumptions in the design:

1. **subPath detection.** The first rule looked for `/volume-subpaths/` in the mount's root.
   That path exists only on the node; inside the container the root is the file in a revision
   directory (`/..2026_11_14_15_56_18.1452380136/password`). The rule now matches the revision
   directory, and reads the kernel's `//deleted` marker to report a pin to a deleted revision.
2. **ConfigMap volumes are not tmpfs.** They live on the node's disk, so the eBPF device key is
   coarser for them; see [architecture.md](architecture.md#layer-1-ebpf-open-tracing).
3. **Privilege.** The scanner needs `CAP_SYS_PTRACE` only, not a privileged container.
