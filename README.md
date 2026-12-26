<h1 align="center">
  <img src="docs/images/kubestale-hero.svg" alt="kubestale" width="100%">
</h1>

<p align="center">
  <a href="https://github.com/Tunaycel/kubestale/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/Tunaycel/kubestale/actions/workflows/ci.yml/badge.svg?branch=main"></a>
  <a href="https://github.com/Tunaycel/kubestale/releases"><img alt="Latest release" src="https://img.shields.io/github/v/release/Tunaycel/kubestale?color=7cc4ff"></a>
  <a href="LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-9b8cff"></a>
  <a href="go.mod"><img alt="Go version" src="https://img.shields.io/github/go-mod/go-version/Tunaycel/kubestale?color=5ff2c4"></a>
</p>

> Status: pre-alpha. Releases start with v0.2.0.

**Did the container pick up the rotated Secret?** Kubernetes reports a Secret or ConfigMap update
as done once the kubelet has written the new files. kubestale looks at the processes in the
container and reports whether they still hold the old revision open, or opened the new one.

It is for pods that are deliberately not restarted on a change: secrets rotated by External
Secrets Operator, Vault or cert-manager, and applications that claim to hot-reload.

![Animated: the kubelet writes a new revision and swaps ..data, the app keeps the old file open, kubestale scan reports HOLDS_OLD_REVISION, and after a reload NO_OLD_REVISION_HELD](docs/images/fig0-rotation-live.svg)

## Contents

- [The problem](#the-problem)
- [What it shows, and what it does not](#what-it-shows-and-what-it-does-not)
- [Layer by layer](#layer-by-layer)
  - [Layer 0: procfs scan](#layer-0-procfs-scan)
  - [Layer 1: eBPF open tracing](#layer-1-ebpf-open-tracing)
  - [The check sequence](#the-check-sequence)
  - [Layer 2: TLS probe](#layer-2-tls-probe)
- [Finding the target](#finding-the-target)
- [In the wild](#in-the-wild)
- [Install](#install)
- [Usage](#usage)
- [Requirements](#requirements)
  - [The CRI socket controls every container on the node](#the-cri-socket-controls-every-container-on-the-node)
- [How kubestale protects the node](#how-kubestale-protects-the-node)
- [Package layout](#package-layout)
- [As a library](#as-a-library)
- [Development](#development)
- [Known limits](#known-limits)
- [Security](#security) · [License](#license)

## The problem

![A Secret volume during a rotation](docs/images/fig2-rotation.svg)

The kubelet never edits a Secret's file in place. It writes the new keys into a fresh
`..<timestamp>` directory, points `..data_tmp` at it, renames `..data_tmp` over `..data` in one
step, and then removes the old directory. The path the application opens,
`/etc/secret/password`, is a link through `..data`, so it names the new revision from the moment
of the rename.

A process that read its configuration at startup keeps the old value. If it holds the old file
open, it keeps reading the old inode, which the kubelet has already deleted. The pod stays
`Running` and `Ready`, and nothing reports the drift until the old credential is revoked or the
old certificate expires.

Restarting on every change (Helm `checksum/config` annotations, Reloader) avoids the problem.
kubestale is for the cases where pods are not restarted.

## What it shows, and what it does not

The signal is file-level. kubestale shows which revision of a file a process holds or opened. It
does not show what the application does with the value.

| It can show | It cannot show |
|---|---|
| A process still holds a deleted revision of the file open | That the app uses the value it holds |
| No process of the container opened the current revision within the window after the swap | That an app which opened the new file also parsed and applied it |
| Which process opened the current revision, and when | How an app gets a value from a sidecar over a socket |

Verdicts are named after what was observed:

| Verdict | Meaning | Layer |
|---|---|---|
| `OPENED_NEW_REVISION` | A process of the target container (not an exec'd one) opened the current revision for reading. | 1 |
| `HOLDS_OLD_REVISION` | A process of the target container holds a deleted revision open, or maps it into memory. | 0 |
| `NO_OLD_REVISION_HELD` | No process holds a deleted revision open or maps it. It does not show that the current one was read. | 0 |
| `NOT_OPENED_WITHIN_WINDOW` | The observer was armed before the rotation, lost no events, and saw no open of the current revision in the window. | 1 |
| `NOT_UPDATABLE` | The value can never change in the running container: a `subPath` mount, an immutable Secret or ConfigMap, or a key the container takes only as an environment variable. | 0, API |
| `NO_CHANGE` | The rotation did not change the watched key's content. | 1 |
| `INCONCLUSIVE` | Something could not be observed: lost events, a read error, a PID or mount that cannot be read, a rotation before the observer was armed, a restarted container. | any |
| `UNSUPPORTED` | The kernel or node cannot run the requested layer. | any |

**Rule:** what was not observed is never reported as a negative verdict. The order is:
`NOT_UPDATABLE`, then `UNSUPPORTED` for a sandboxed runtime, then `INCONCLUSIVE` for a container
restart. After that, positive evidence (an open of the new revision, an old revision held) stands
even when another part of the run failed; a kernel that cannot run Layer 1 gives `UNSUPPORTED`;
and any other error ends in `INCONCLUSIVE`. A target that cannot be resolved through the CRI or
the API server is a setup error (exit 2) with no report.

## Layer by layer

Each layer works on its own. Higher layers add evidence; none is required by the ones below.

![Exploded view of kubestale's layers above a Linux node](docs/images/fig1-layers.svg)

| Layer | Command | Needs | Answers |
|---|---|---|---|
| 0: procfs scan | `kubestale scan` | Linux, `hostPID`, `CAP_SYS_PTRACE` | Which processes hold a deleted revision open |
| 1: eBPF open tracing | `kubestale check` | Layer 0's needs, plus BTF, `fexit`, `CAP_BPF`, `CAP_PERFMON` (in practice `CAP_SYS_ADMIN`), Linux 5.8+ | Which process opened the current revision, and when |
| 2: TLS probe | `kubestale probe` | network access to the port | Whether the served certificate is the expected one |

### Layer 0: procfs scan

kubestale reads `/proc/<pid>/fd/*` of every process of the container: those in the init's mount
namespace (including processes exec'd into the container) and every descendant of the init, even
one that moved to a mount namespace of its own. It keeps the descriptors whose link ends in
` (deleted)` and whose file was opened through a mount of the volume (`mnt_id` in
`/proc/<pid>/fdinfo`), whatever path the holder names it by, so a chrooted holder is found and
another volume on the same disk is not mistaken for this one. It also reads `/proc/<pid>/maps`, so
a process that mapped the old revision with `mmap` and closed the descriptor is found. A deleted
revision held open or mapped is direct evidence of a stale reader.

A process that cannot be read is left out only if it cannot be the container's: it does not
descend from the init and its cgroups (readable without ptrace access) are outside the container's.
Otherwise it might be the holder, and the scan reports `INCONCLUSIVE` instead of leaving it out.

- **Works after the fact.** A rotation that happened before kubestale started is still visible,
  as long as the process keeps the old file open.
- **The mount.** The target's `/proc/<pid>/mountinfo` names the volume's mount, its filesystem
  and its device (field 3, `major:minor`, the kernel's `sb->s_dev`). The report shows the device,
  and Layer 1 uses it as part of its key; each Secret volume is its own tmpfs.
- **subPath.** A `subPath` mount binds one file inside one `..<timestamp>` directory and stays
  there. After the next rotation mountinfo shows the mount's root ending in `//deleted`, and the
  report names the pinned revision as `NOT_UPDATABLE`. A mountinfo line of that kind, cut after
  the filesystem type:

  ```
  5963 5950 0:863 /..2026_11_14_15_56_18.1452380136/password//deleted /etc/app/password ro - tmpfs
  ```

- **Missing capability.** Without `CAP_SYS_PTRACE` the scan cannot read `/proc/<pid>/ns/mnt`
  and reports `INCONCLUSIVE`, not a clean verdict (end-to-end scenario E12).

`NO_OLD_REVISION_HELD` only says that no old revision is held. A process that read the value once
and closed the file looks the same as one that never read it; Layer 1 answers that.

### Layer 1: eBPF open tracing

![Layer 1's in-kernel filter](docs/images/fig3-ebpf.svg)

One eBPF program runs on `fexit/security_file_open`, the LSM hook every open passes once the file
is set up. The LSM interface keeps its signature across kernels; VFS internals do not: an earlier
design attached to `do_filp_open`, which is absent from the BTF of Linux 7.0.

Every open on the node reaches the program. It filters in the kernel, cheapest test first:

1. **Result and mode.** The hook returned 0 (the open was allowed) and `f_mode & FMODE_READ`.
   Denied and write-only opens stop here; `O_PATH` opens never reach the hook.
2. **Volume and container.** `(f_inode->i_sb->s_dev, task->nsproxy->mnt_ns->ns.inum)` must be a
   key of the `watches` map. The mount namespace ties the key to the container. A Secret or
   projected volume is its own tmpfs, so the device alone selects it. ConfigMap and downward API
   volumes live on the filesystem of the kubelet's root directory; the key then admits the
   container's other disk-backed volumes too, and user space drops those by inode.
3. **Lineage.** The `real_parent` chain must reach the container's init process within 32
   tasks, the opener included.
   `kubectl exec` and exec probes descend from the runtime's shim, not from init, so a probe that
   `cat`s the file never counts. The comparison uses PIDs as the agent's PID namespace numbers
   them, so it also works on nodes that run in a PID namespace themselves (kind, nested
   containers, WSL). With `shareProcessNamespace`, the pause process counts as an init too,
   because a daemon that double-forks is reparented to it; this needs a target found through the
   CRI, and with `--pid` such a daemon's opens are not counted.

What passes goes to a ring buffer as `(ktime, ino, dev, mnt_ns, tgid, comm, f_mode)`. User space
keeps an event only if its inode is one of the recorded revisions, its device is the volume's, and
its time is not after the window's end. Because the filter is armed **before** the rotation, an application
that reopens the file within microseconds of the rename is not missed.

### The check sequence

![Timeline of kubestale check](docs/images/fig4-check.svg)

`kubestale check` makes "armed before the rotation" true by construction:

1. Read mountinfo. A `subPath` mount is `NOT_UPDATABLE` at once; nothing is armed.
2. Record the init process's start time (`/proc/<pid>/stat`, field 22).
3. Arm the eBPF watch, then an inotify watch on the volume directory (it reports `..data` being
   renamed in), and only then read the starting
   revision and a hash of the key. Any swap inotify reports therefore happened after the eBPF
   watch was armed. The CLI prints `armed on <mountPath>` to stderr at this point.
4. On each swap: if `..data` still names the starting revision, the swap is ignored; if the key's
   hash is unchanged, another source of a projected volume rotated and the check keeps waiting
   (`NO_CHANGE` if nothing else arrives within `--wait`). Otherwise the new inode is recorded
   and the window (`--window`) starts.
5. When the window closes, kubestale keeps reading events for another 200 ms, so that opens
   already in the ring buffer arrive. Event times and the window's end are both
   `CLOCK_MONOTONIC`. kubestale's own reads of the key are excluded.
6. The lost-event counters and the init's start time are compared with their values at the
   start, and Layer 0 runs to find processes still holding the old revision. When the target
   came from the CRI, the CLI asks the runtime again: a different container ID or restart count
   means the container was replaced.

A rotation before the watches are armed is never counted: unless Layer 0 finds an old revision
held, the result is `INCONCLUSIVE` (no rotation observed), never `NOT_OPENED_WITHIN_WINDOW`. Lost
events and read errors do the same when no open was seen; a container restart always does.

Several checks of the same volume and container in one process share one kernel watch. Each has
its own subscription and its own count of events it fell behind on, so one check's backlog never
marks another's window.

### Layer 2: TLS probe

Layers 0 and 1 show which file a process opened. Opening the new certificate does not mean the
server presents it, and some servers serve a copy of the Secret that no volume watch can see.
`kubestale probe` checks what clients actually get: it opens a new TLS connection, takes the leaf
certificate the server presents and compares the SHA-256 of its DER with the one you expect.

```sh
kubestale probe --addr 10.244.0.25:9127 --expect-cert tls.crt --wait 2m
kubestale probe --addr 10.244.0.25:9127 --expect-sha256 "$(openssl x509 -in tls.crt -noout -fingerprint -sha256)"
```

- **Input.** `--expect-cert` takes a PEM file; its first certificate is the expected one.
  `--expect-sha256` takes a fingerprint as hex, with or without colons, as `openssl x509
  -fingerprint -sha256` prints it. A file that holds a private key is refused (exit 2); the key
  is never parsed or printed. kubestale needs no access to the Secret and no privileges on the
  node.
- **Verdicts.** `SERVES_EXPECTED_CERT` (exit 0), `SERVES_OTHER_CERT` (exit 1), `INCONCLUSIVE`
  (exit 3). A mismatch is reported only when the last attempt completed a handshake: a server that
  cannot be reached may be restarting with the new certificate. An interrupted probe is
  `INCONCLUSIVE`.
- **Waiting.** `--wait` retries every `--interval` and stops at the first match. The last attempt
  runs when the wait ends, so a run lasts at most `--wait` plus one `--timeout`. The report gives
  the attempts, the elapsed time and, on a match, when it came.
- **Every connection is new.** No TLS session is resumed, so the server presents its certificate
  on every attempt.

Limits:

- It is no substitute for normal TLS verification: the chain, the name and the validity dates are
  not checked. The fingerprint comparison is the whole check.
- Point `--addr` at one pod. Behind a Service or a name with several addresses each connection can
  reach another pod, and one updated pod is enough for a match.
- Only the leaf certificate is compared. A rotated intermediate with the same leaf is not seen.
- A TLS 1.2 server that requires a client certificate ends the handshake before it completes, so
  the result is `INCONCLUSIVE`. TLS 1.3 servers are not affected. (Found by reading the protocol,
  not tested.)
- It does not tell why the old certificate is served: whether the file was not updated, not
  reread, or not reloaded. Layers 0 and 1 answer that for files in a volume.

## Finding the target

kubestale needs the container's init process and the path the volume is mounted at.

- **Through the CRI.** `-n <namespace> --pod <pod> [--container <name>]` asks the runtime's CRI
  socket (containerd, CRI-O, k3s, or `--cri-endpoint`) for the running container. Its verbose
  status gives the init PID, the restart count and every bind mount with its host path.
- **By Secret or ConfigMap.** `--secret` or `--configmap` reads the pod spec from the API server.
  The pod's UID must equal the one the CRI reports, so a pod recreated under the same name is
  refused. Every volume that projects the object is found (a `secret` or `configMap` volume, or a
  source of a `projected` one), `items` mappings are followed, and the object's `immutable` flag
  is read. An immutable object is `NOT_UPDATABLE`. A key the container takes only from its
  environment (`env` `valueFrom`, or `envFrom` of the object) is `NOT_UPDATABLE` too: the kubelet
  sets the environment at start and never updates it. When the key is in a volume and also in the
  environment, the volume is checked, the report lists the variables (`env_vars`) and its reason
  says they never update: an exit code of 0 then covers the volume, not the environment.
- **By path.** `--mount <path>` names the volume directly and needs no API access.
- **Without a CRI.** `--pid` takes the container's init process as the node numbers it
  (`crictl inspect`, `info.pid`). It must be the init, not any process in the container: opens
  count only from the init and its descendants.
- **Restarts.** During a `check`, a restart is detected (the init's start time, and the CRI's
  container ID and restart count) and reported as `INCONCLUSIVE` with the restart named. `scan` is
  a single snapshot.
- **Sandboxed runtimes.** gVisor and Kata run the container in their own kernel, so its opens
  never reach the host's hook. They are recognised from the CRI's runtime type and handler
  (`runsc`, `gvisor`, `kata`) and reported `UNSUPPORTED`.

## In the wild

<p align="center">
  <img src="docs/images/in-the-wild.svg" alt="In the wild: listed in awesome-k8s-security under Defending tools, merged on 2026-12-17. Used to test the Dex TLS reload fix dexidp/dex#5053: v2.46.1 gave NOT_OPENED_WITHIN_WINDOW and served the old certificate, the fix branch gave OPENED_NEW_REVISION and served the new one with no restart; merged on 2026-12-22." width="100%">
</p>

| | Where | What happened |
|---|---|---|
| Listed | [magnologan/awesome-k8s-security#85](https://github.com/magnologan/awesome-k8s-security/pull/85) | Added under Defending tools; merged on 2026-12-17. |
| Fix tested | [dexidp/dex#5053](https://github.com/dexidp/dex/pull/5053) | On kind, Dex v2.46.1 kept serving the old certificate after its TLS Secret was rotated (`NOT_OPENED_WITHIN_WINDOW`). The fix branch opened the new revision (`OPENED_NEW_REVISION`) and served the new certificate without a restart. [Results posted](https://github.com/dexidp/dex/pull/5053#issuecomment-7751349152); merged on 2026-12-22. |

## Install

Each release publishes a container image and static Linux binaries:

```bash
docker pull ghcr.io/tunaycel/kubestale:v0.2.2          # linux/amd64, linux/arm64
curl -fsSLO https://github.com/Tunaycel/kubestale/releases/download/v0.2.2/kubestale-linux-amd64
curl -fsSLO https://github.com/Tunaycel/kubestale/releases/download/v0.2.2/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS
```

Layer 1 is verified on x86_64 Linux 5.10, 5.15, 6.1, 6.6, 6.12 and 7.0, and on the arm64 CI
runner's kernel (Linux 7.0); no other arm64 kernel or hardware is tested.

## Usage

```bash
# On the node, as root: does any process of the container hold an old revision?
kubestale scan -n prod --pod api-7f9c --secret db-creds
```

```bash
# On the node, as root, before the rotation: did the app open the new revision
# within 60 s of the kubelet's swap? Rotate once it prints "armed on".
kubestale check -n prod --pod api-7f9c --container api --secret db-creds --key password \
  --wait 5m --window 60s
```

`--container` may be omitted when the pod runs one container. `--wait` (default 5m) bounds the
wait for a rotation that changes the key; `--window` (default 60s) is how long after the rotation
an open counts. The report is JSON on stdout.

Exit codes: 0 the new revision was opened or no old revision is held, 1 stale or non-updatable file, 2 usage or setup error (no
report), 3 inconclusive, unsupported or no change.

## Requirements

| What | Needed for | Why |
|---|---|---|
| `hostPID` | both layers | to see the container's processes in `/proc` |
| `CAP_SYS_PTRACE` | both layers | the kernel checks ptrace read access before it shows another process's fd table or namespace links; `check` also reads the volume through `/proc/<pid>/root` |
| `CAP_BPF`, `CAP_PERFMON` (in practice `CAP_SYS_ADMIN`, which the end-to-end tests add for attaching `fexit`) | Layer 1 | to load and attach the program; when loading fails for lack of permission the check reports `INCONCLUSIVE` |
| Kernel with BTF and `fexit`, Linux 5.8+ | Layer 1 | `fexit` is x86_64 5.5+ and about 6.0+ on arm64; the BPF ring buffer and `statx` mount IDs need 5.8. A kernel that lacks them makes Layer 1 report `UNSUPPORTED`, and Layer 0 still runs (tested on 5.4) |
| the CRI socket | `-n`/`--pod` | to find the init PID and the container's mounts; it gives control of every container on the node, see [below](#the-cri-socket-controls-every-container-on-the-node) |
| `get` on pods | `--secret`, `--configmap` | to read the pod spec |
| `get` on secrets and configmaps | the immutable flag | without it the flag is reported unknown (`immutable_unknown`) and the run goes on |

Run it as UID 0 in a pod that drops every other capability, is not privileged and has a
read-only root filesystem, as the end-to-end tests do, and mount the CRI socket only when you
pass `-n`/`--pod` (the tests mount it in every pod for convenience). cgroup v1 and v2 both work: no cgroup data is used, and the integration
tests also run on a cgroup v1 VM in CI.

### The CRI socket controls every container on the node

kubestale calls three read-only CRI methods (`ListContainers`, `ContainerStatus`,
`PodSandboxStatus`), but the socket does not limit a client to those. Whoever can connect to it
can use the whole CRI: create, start, stop and exec into any container on the node, and through
a privileged container it gets root on the node. Mounting the socket with `readOnly: true` does
not change this: a read-only mount does not stop a process from connecting to a socket on it.

Measured on a kind node with containerd: a pod running as UID 0 with every capability dropped,
not privileged, and with the socket mounted read-only (as the end-to-end tests mount it) listed
34 containers, ran `id` as root inside another pod's container and stopped that container. In a
second run a pod with the same settings started a privileged container with the node's PID namespace through the
socket; that container entered the mount namespace of the node's PID 1 as root, read
`/etc/kubernetes/pki` and `/etc/shadow`, and wrote to `/root`. The kubelet removed the sandbox it
did not know a few seconds later, after the commands had run.

Every kubestale pod is already a node administrator's tool: it runs as root with `hostPID` and
`CAP_SYS_PTRACE`, and a check adds the broad Layer 1 capabilities. The socket adds control of
every container, and root on the node, on top of that. So, with or without the socket:

- Do not leave it running. Start it for one scan or check and delete it.
- Limit who can create it, `exec` into it or change its image, as you would for any pod that
  mounts host paths.

`--pid` needs no socket (find the PID on the node with `crictl inspect`, `info.pid`), but it gives
up `--secret` and `--configmap` (and with them the pod UID check, `items`, the immutable flag and
the environment), the CRI's restart check, sandboxed runtime detection, and the opens of a daemon
reparented to pause under `shareProcessNamespace`, which can make a `check` report
`NOT_OPENED_WITHIN_WINDOW` for an app that did reload. See [Finding the target](#finding-the-target).

## How kubestale protects the node

kubestale runs as root on the node and reads files a container controls. It is built so that the
container cannot turn that against the node:

- **No symlinks out of the volume.** Keys are read through `openat2`: the volume directory with
  `RESOLVE_IN_ROOT` and `RESOLVE_NO_SYMLINKS` relative to `/proc/<pid>/root`, each key with
  `RESOLVE_BENEATH`, `RESOLVE_NO_XDEV` and `RESOLVE_NO_MAGICLINKS`. A key must be a regular file
  of at most 1 MiB before it is opened for reading. A container that can write to its volume
  cannot make kubestale read a node file, a device or a FIFO.
- **The right mount.** The directory is resolved again for every read, must keep the device and
  inode it had, and must be on the mount mountinfo names for the path (`statx` mount ID). A volume
  hidden by a later mount, or a chrooted process with no mount at `/`, is refused.
- **No waiting on remote filesystems.** Every mount on the way to the volume must be a local
  filesystem (tmpfs, ramfs, overlay, ext2/3/4, xfs, btrfs, f2fs, zfs). A volume on or under FUSE
  or NFS is refused with `INCONCLUSIVE` instead of blocking: measured on Linux 6.6, a check that
  used to hang past `--wait` now ends in under a second.

What remains is listed under [Known limits](docs/architecture.md#7-known-limits), for example an
overlay whose lower layer is FUSE.

## Package layout

![kubestale's Go packages in tiers](docs/images/fig5-packages.svg)

| Package | Role |
|---|---|
| `cmd/kubestale` | CLI: flags, target resolution, JSON report, exit codes |
| `pkg/check` | the Layer 1 check sequence above |
| `pkg/stale` | the Layer 0 scan |
| `pkg/kubestale` | public types: `Target`, `Report`, `Verdict` |
| `internal/observer` | loads `bpf/kubestale.bpf.c`, one ring buffer reader, shared watches |
| `internal/procfs` | mountinfo parser, fd scan, namespace links |
| `internal/volume` | revision watcher, key hash, `openat2` volume handle |
| `internal/resolve` | CRI lookup, pod spec, immutable flag |
| `internal/verdict` | evidence to verdict, the only place a verdict is decided |
| `test/e2e` | kind scenarios: the adversarial test matrix |

## As a library

```go
import (
	"github.com/Tunaycel/kubestale/pkg/kubestale"
	"github.com/Tunaycel/kubestale/pkg/stale"
)

rep := stale.Scan(kubestale.Target{PID: pid, MountPath: "/etc/secret"}, stale.Options{})
```

## Development

```bash
make test        # unit tests, any OS
make generate    # bpf2go, needs Linux and clang
make build
```

The kernel matrix, the cgroup v1 VM, the end-to-end scenarios on kind and every Make target are
described in [docs/development.md](docs/development.md). The full design is in
[docs/architecture.md](docs/architecture.md).

## Known limits

The main ones:

- An app that opens the new file and rejects its content is still `OPENED_NEW_REVISION`.
- An app that reads a value only when it needs it (a new database connection) can be correct and
  still show `NOT_OPENED_WITHIN_WINDOW`. The window is configurable.
- An event proves a read-mode open that the LSM allowed, not that the content was read.
- With `shareProcessNamespace`, an exec'd process that double-forks is reparented to pause and its
  opens count as the container's.

The full list is in [docs/architecture.md](docs/architecture.md#7-known-limits).

## Security

Report vulnerabilities privately; see [SECURITY.md](SECURITY.md).

## License

Apache License 2.0; see [LICENSE](LICENSE). The eBPF program in `bpf/` is dual-licensed MIT OR
GPL-2.0-only, so its license string is GPL-compatible, which the kernel requires before a program
may call GPL-only helpers such as `bpf_get_current_task`. Third-party licenses are in
[THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES).
