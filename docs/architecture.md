# kubestale architecture

## 1. Problem

Kubernetes reports a Secret or ConfigMap update as done once the kubelet has written the new
files into the pod's volume. Nothing checks whether the process in the container ever read them.

A process that read its configuration at startup keeps the old value until it restarts. When it
holds the old file open, it keeps reading the old inode, which the kubelet has already deleted.
The pod stays `Running` and `Ready`, and the drift is silent until the old credential is revoked
or the old certificate expires.

Restarting on every change (Helm `checksum/config` annotations, Reloader) avoids the problem.
This tool is for the cases where pods are deliberately not restarted: secrets rotated by
External Secrets Operator, Vault or cert-manager, and applications that claim to hot-reload.

## 2. What the tool claims, and what it does not

The signal is file-level. It shows what a process did with the files, not what it does with the
values.

| It can show | It cannot show |
|---|---|
| A process still holds a deleted revision of the file open | That the app uses the value it holds |
| No process of the container opened the current revision since it was written | That an app which opened the new file also parsed and applied it |
| Which process opened the current revision, and when | How an app gets a value from a sidecar over a socket |

Verdicts are named after what was observed, never after "adoption":

| Verdict | Meaning |
|---|---|
| `OPENED_NEW_REVISION` | A process of the target container (excluding exec'd processes) opened the current revision for reading. |
| `HOLDS_OLD_REVISION` | A process of the target container holds a deleted revision open, or maps it into memory. |
| `NO_OLD_REVISION_HELD` | Layer 0 only: no process holds a deleted revision open or maps it. It does not show that the current one was read. |
| `NOT_OPENED_WITHIN_WINDOW` | The observer was armed before the rotation, lost no events, and saw no open of the current revision in the window. |
| `NOT_UPDATABLE` | The value can never change in the running container: a `subPath` mount, an immutable Secret/ConfigMap, or a key the container takes only as an environment variable. |
| `NO_CHANGE` | The rotation did not change the watched key's content. |
| `INCONCLUSIVE` | Anything the tool could not observe: lost events, a read error, an unresolved target, a rotation before the observer was armed, a restarted container. |
| `UNSUPPORTED` | The kernel or node cannot run the requested layer. |

**Rule:** what was not observed is never reported as a negative verdict. Every error path ends in
`INCONCLUSIVE`.

## 3. Layers

Each layer works on its own. Higher layers add evidence; none is required by the ones below.

```
 Layer 0  procfs scan        no eBPF, any kernel   "who holds a deleted revision open"
 Layer 1  eBPF open tracing  BTF + fexit           "who opened the current revision, and when"
 Layer 2  behaviour probes   no privileges         "is the served TLS certificate the new one"
```

### Layer 0: procfs scan (first release)

Read `/proc/<pid>/fd/*` of every process of the container and keep the descriptors that hold a
deleted revision. A deleted revision held open is direct evidence of a stale reader, and the scan
works after the fact, so a rotation that happened before the tool started is still visible.

- **Which processes.** Those in the init's mount namespace (the init's descendants and processes
  exec'd into the container), and every descendant of the init by `/proc/<pid>/stat`'s parent PID,
  so a child that moved to a mount namespace of its own (`unshare -m`) is still scanned.
- **Which descriptors.** The link ends in ` (deleted)`, and the mount the file was opened through
  (`mnt_id` in `/proc/<pid>/fdinfo/<fd>`, looked up in the holder's mountinfo, then the init's) is
  on the volume's device with a root at or below the volume mount's root. The path in the link is
  not used: a chrooted holder's descriptors are named from the mount namespace's root while its
  mountinfo is relative to the chroot, and a holder in a mount namespace of its own may see the
  volume elsewhere. Two ConfigMaps on the node's disk share a device but have different roots, so
  one's revisions never count for the other. A subPath mount of the same volume does not count
  either: it is pinned to one revision and reads as deleted after every rotation however recently
  it was opened (a subPath is reported as `NOT_UPDATABLE` when it is the target). A deleted file
  on a mount in neither table is not the volume's (a memfd, a pipe), unless its path runs through
  a revision directory: then it may have been opened through a mount detached since, and the scan
  ends `INCONCLUSIVE`.
- **Mapped files.** `/proc/<pid>/maps` is read too: a process that mapped a revision (`mmap`) and
  closed the descriptor holds no descriptor for it but still reads the old content. maps gives the
  file's device and path, not the mount, so a deleted mapping counts when it is on the volume's
  device and its path lies under the mount path, or, for a tmpfs or ramfs volume (a device of its
  own), runs through a revision directory. A subPath names its mount point there, not a revision
  directory, and does not count. On a node-disk volume a mapping under another path (a chrooted
  holder) is not matched.
- **Unreadable is not empty.** A descriptor table or descriptor link of a container process that
  cannot be read, for any reason other than the process having exited, is an error, so the scan
  ends `INCONCLUSIVE` unless it found a held revision. A process whose namespace link or `stat`
  cannot be read is an error too, unless it cannot be the container's: it does not descend from
  the init and its `/proc/<pid>/cgroup` paths, which need no ptrace access, are outside the
  container's cgroups. The container's cgroup is the init's, without a trailing `/init.scope`, in
  each hierarchy where it differs from the init's parent (the runtime's shim) and from `/`; a
  hierarchy inherited from the runtime does not tell containers apart and is ignored. Unknown
  cgroups count as inside. That keeps a scanner whose LSM profile confines ptrace to its peers
  from failing on the node's other processes; this case was not measured on an AppArmor node.
- **Exited leaders.** A thread-group leader that exited while its other threads run reads as a
  zombie without namespaces; it is treated as unreadable, since its threads may hold the file. A
  listing that no longer contains the init is an error.

### Layer 1: eBPF open tracing

One program on `fexit/security_file_open`, the LSM hook every open passes once the file is set
up. The LSM interface keeps its signature across kernels; VFS internals do not: the first design
attached to `do_filp_open`, which is absent from the BTF of Linux 7.0 (found by CI on the GitHub
runner). Filters run in the kernel, cheapest first:

1. The hook returned 0 (the open was allowed) and `f_mode & FMODE_READ` (drops write-only opens;
   `O_PATH` opens never reach the hook).
2. `(f_inode->i_sb->s_dev, task->nsproxy->mnt_ns->ns.inum)` is a key of the `watches` map. The
   mount namespace ties the key to the container; the map value holds the container's init TGID
   for step 3. How much the device narrows depends on the volume type (measured on kubelet 1.37):
   - Secret and projected volumes are each their own tmpfs (`0:856`, `0:885`), so the device
     alone selects the volume and the ring buffer stays quiet.
   - ConfigMap and downward API volumes are written to the node's disk (`ext4 8:80` on kind,
     shared with all of `/var`). The key then admits every read open the container makes on that
     disk, which in practice means its other disk-backed volumes; its rootfs is overlay, a
     different device. User space drops those events by inode.
3. The `real_parent` chain reaches the container's init process within 32 steps. `runc exec`
   processes (exec probes, `kubectl exec`) descend from the shim, not from init, and are
   dropped. Lineage is compared **in the agent's PID namespace**, not with `task->tgid`: the
   CRI reports PIDs as the node sees them, and a node that itself runs in a PID namespace
   (kind, nested containers, WSL) numbers them differently from the kernel's initial
   namespace. The program finds the namespace's level in `pid->numbers[]` once per open and
   reads every ancestor's TGID at that level; the event reports the TGID in the same
   numbering. Comparing `task->tgid` directly was the first design, and it matched nothing on
   kind or WSL; the observer's integration test found it.

   In a pod with `shareProcessNamespace` the pause process is the namespace's reaper, so a
   daemon that double-forks is reparented to pause and never meets the app's init. When the CRI
   reports the sandbox's PID namespace mode as `POD`, the watch also names the pause process,
   and a chain that reaches it counts. Exec'd processes still descend from the shim. `Add`
   refuses a sandbox that is not in the init's PID namespace.

Matching events go to a ring buffer as `(ktime, ino, dev, tgid, comm, f_mode)`. User space
buffers them and matches them against the revision's inode afterwards. The filter is armed
**before** the rotation, so an application that reopens the file within microseconds of the
kubelet's rename is not missed.

The device is read from `/proc/<pid>/mountinfo` (field 3, `major:minor`), which is the kernel's
`sb->s_dev`. No conversion from `stat()`'s `st_dev` is needed, and btrfs subvolumes do not
mislead it.

### Layer 2: TLS probe

`kubestale probe` (`pkg/probe`) opens a new TLS connection to a pod's port, takes the leaf
certificate the server presents and compares the SHA-256 of its DER with the one the caller gives
(a PEM file or a fingerprint). It is the only layer that shows the value is in use, and it covers
servers that present a copy of the Secret (an `emptyDir` copy is invisible to Layers 0 and 1).
It reads no Secret and needs no privileges on the node.

- No session cache: every attempt is a full handshake.
- `InsecureSkipVerify` on purpose: the probe must see self-signed and expired certificates. The
  fingerprint comparison is the whole check, not a substitute for TLS verification.
- With `--wait`, attempts repeat every `--interval`; the sleep is cut at the deadline so the last
  attempt runs when the wait ends. A run lasts at most the wait plus one per-attempt timeout.
- Verdicts are decided in `internal/verdict` (`DecideProbe`): a match is `SERVES_EXPECTED_CERT`; a
  mismatch is `SERVES_OTHER_CERT` only when the last attempt completed a handshake; a failed last
  attempt or an interruption is `INCONCLUSIVE`.
- Input holding a private key is refused before any PEM block is parsed.

## 4. Components

```
cmd/kubestale            CLI: scan, check, agent
pkg/kubestale            public Go API: Target, Report, Verdict, Verifier
internal/procfs        mountinfo, namespaces, fd scan            (Layer 0)
internal/volume        AtomicWriter revision watcher, key hash
internal/resolve       pod/container -> init PID via the CRI
internal/observer      eBPF loader and ring buffer reader        (Layer 1, Linux)
internal/verdict       evidence -> verdict, the only place verdicts are decided
bpf/                   kernel program (C, CO-RE)
test/e2e               kind scenarios: the adversarial matrix
deploy/                DaemonSet for the agent mode (planned)
```

### Target resolution

Input: namespace, pod, container (optional when the pod runs one), a mount path and a key.
`--pid` skips the CRI for nodes without one.

1. Ask the CRI for the running container with the kubelet's labels
   (`io.kubernetes.pod.namespace`, `io.kubernetes.pod.name`, `io.kubernetes.container.name`),
   then for its verbose `ContainerStatus`: the init PID is `pid` in the JSON under `info`, the
   restart count is `metadata.attempt`, and `mounts` lists every bind mount with its host path.
   containerd and CRI-O both report it this way; the socket is the first of containerd's,
   CRI-O's and k3s's that exists, or `--cri-endpoint`.
2. The mount path must be one of the container's CRI mounts. Its host path names the volume
   plugin and the volume (`.../volumes/kubernetes.io~secret/<volume>`; a subPath is
   `.../volume-subpaths/<volume>/<container>/<index>`). Only the part after the pod UID is
   matched, since the kubelet root differs between distributions.
3. With `--secret` or `--configmap` instead of `--mount`, the pod spec comes from the API server.
   Its UID must equal the CRI's `io.kubernetes.pod.uid` label, so a pod recreated under the same
   name is refused. Every volume that projects the object is found: a `secret` or `configMap`
   volume, or a source of a `projected` one. An `items` list projects only the keys it names,
   under their mapped paths, so the key `password` with `items: [{key: password, path: db/pass}]`
   is the file `db/pass`. The container's mounts of those volumes give the mount path; one that
   mounts exactly the key's file by `subPath` is reported `NOT_UPDATABLE`. A whole-volume mount
   is preferred to a subPath; several whole mounts need `--mount`. `subPathExpr` is refused.
4. The object's `immutable` flag is read. An immutable Secret or ConfigMap is `NOT_UPDATABLE`;
   `check` reports it at once instead of waiting for a rotation that cannot happen. Without
   `get` on Secrets the flag is reported unknown (`immutable_unknown`) and the run goes on:
   an immutable volume is never rotated, so it can only end in `INCONCLUSIVE`, never in a false
   negative.
3. Read `/proc/<pid>/ns/mnt` and `/proc/<pid>/mountinfo`. The volume's mount gives its device and
   tells whether it is a `subPath`. A whole volume is mounted at its root; for a subPath the
   kubelet resolves the key's symlinks and bind-mounts the file inside one revision directory, so
   the mount's root runs through `..<timestamp>` and stays there. Once a later rotation deletes
   that directory the kernel appends `//deleted` to the root, and the report says the container
   reads stale content:

   ```
   5963 5950 0:863 /..2026_11_14_15_56_18.1452380136/password//deleted /etc/app/password ro - tmpfs
   ```
4. Watch the volume through `/proc/<pid>/root/<mountPath>`, never through the kubelet's directory,
   whose root differs between distributions (k3s, MicroK8s).

A container restart changes the init PID; it is detected and reported as `INCONCLUSIVE` with the
restart named, never as a negative verdict. `check` detects it twice: the init's start time, and,
when the target came from the CRI, a second lookup after the window whose container ID or restart
count differs (or finds no running container).

### Revision watcher

The kubelet's AtomicWriter writes a new `..<timestamp>` directory, points `..data_tmp` at it and
renames it over `..data`, then creates links for new keys and removes the old directory.

- A `..data` rename alone is not a change of the watched key: a projected ServiceAccount token
  rotates `..data` roughly every hour. The watcher compares a hash of the key's content before
  and after.
- The watch is a plain inotify watch (`IN_MOVED_TO` of `..data`) on the volume's root through
  `/proc/<pid>/root`. `IN_Q_OVERFLOW` means a swap may have been missed and is `INCONCLUSIVE`;
  `IN_DELETE_SELF`, `IN_UNMOUNT` or `IN_IGNORED` mean the pod went away, also `INCONCLUSIVE`.
- The new revision's inode is read with `stat` through `<mountPath>/<key>` right after the swap,
  which follows `..data` the way the application's own open does. The key must exist when the
  check is armed, so the link the kubelet creates for a brand-new key does not race this.

### The check sequence

`kubestale check` (`pkg/check`) makes "armed before the rotation" true by construction:

1. Read mountinfo. A subPath mount is `NOT_UPDATABLE` at once; nothing is armed.
2. Record the init process's start time (`/proc/<pid>/stat`, field 22).
3. Arm the eBPF watch, then the inotify watch, and only then read the starting revision and the
   key's hash. Any swap the inotify watch reports therefore happened after the eBPF watch was
   armed.
4. On each swap: if `..data` still names the starting revision, the swap predates step 3's read
   and is ignored; if the key's hash is unchanged, it was another source of a projected volume
   and the check keeps waiting (`NO_CHANGE` if nothing else arrives). Otherwise the new inode
   is recorded and the window starts.
5. When the window closes, events already in the ring buffer are drained for 200 ms. An event
   counts if its inode is one of the recorded revisions, its device is the volume's, and its
   `bpf_ktime_get_ns` time is not after the window's end; both bounds are `CLOCK_MONOTONIC`.
   The checker's own reads (it hashes each revision) are excluded by PID.
6. The lost-event counter is compared with its value at step 3, the init's start time with step
   2's, and Layer 0 runs once more to find processes still holding the old revision.

The CLI prints `armed on <mountPath>` to stderr after step 3; rotating before that line is
reported as `INCONCLUSIVE` (no rotation observed), never as a negative verdict.

### Concurrency

One ring buffer reader dispatches events to all running checks. Checks on the same volume of the
same container share one kernel watch: each gets a subscription with its own channel and its own
count of events it fell behind on, and the watch is disarmed with its last subscription. A window
is `INCONCLUSIVE` when the kernel's ring-buffer-full counter rose during it (that loss may have
been anyone's) or when its own subscription dropped events; another check's backlog never marks
it. Two `kubestale check` processes each load their own program and do not interact.

## 5. Modes

| Mode | Use | Layers |
|---|---|---|
| `kubestale scan` | One-off scan of a node or pod: who holds deleted revisions | 0 |
| `kubestale check` | Arm, wait for one rotation, report one verdict (CI) | 0, 1 |
| `kubestale agent` (planned) | DaemonSet; every rotation of every watched volume; Prometheus metrics | 0, 1, (2) |

Metrics (agent): `kubestale_old_revision_held{namespace,pod,container,volume}` and
`kubestale_revision_not_opened_seconds{...}`.

## 6. Requirements

- Layer 0: Linux, `hostPID`, and `CAP_SYS_PTRACE` as the only capability: the kernel checks
  ptrace read access before it shows another process's fd table, mountinfo or namespace links.
  The pod is not privileged and its root filesystem is read-only. Measured: with every capability
  dropped the scan cannot read `/proc/<pid>/ns/mnt` and reports `INCONCLUSIVE`, never a clean
  verdict (scenario E12).
- Layer 1: kernel with BTF; `fexit` (x86_64 5.5+, arm64 about 6.0+); `CAP_BPF` and `CAP_PERFMON`,
  in practice `CAP_SYS_ADMIN`. Without them, loading fails with a permission error and the check
  reports `INCONCLUSIVE`; a kernel without BTF, `fexit` or the ring buffer makes Layer 1 report
  `UNSUPPORTED`, and Layer 0 still runs.
- Naming the volume by Secret or ConfigMap: `get` on pods; `get` on secrets and configmaps for
  the immutable flag. Reading a Secret transfers its data, which kubestale discards; a
  deployment that does not want that grants pods only and accepts `immutable_unknown`.
- kubestale runs as UID 0 in a pod that drops every capability except those listed above, is not
  privileged and has a read-only root filesystem (the image cannot set these; the pod's
  `securityContext` does, as in `test/e2e/run.sh`). A non-root user cannot hold them: Kubernetes clears added
  capabilities when the container switches from UID 0 (KEP-2763), and `allowPrivilegeEscalation:
  false` blocks file capabilities. KEP-2763's ambient capabilities would lift this; its release
  status was not checked.
- Key files are read through a volume handle opened with `openat2`: the volume directory with
  `RESOLVE_IN_ROOT` and `RESOLVE_NO_SYMLINKS` relative to `/proc/<pid>/root`, each key with
  `RESOLVE_BENEATH`, `RESOLVE_NO_XDEV` and `RESOLVE_NO_MAGICLINKS`, first as `O_PATH`. A key must be
  a regular file of at most 1 MiB (the API server's limit) before it is opened for reading. A
  container that can write to the volume therefore cannot make kubestale, root on the node, open a
  node file, a device or a FIFO through a symlink. Linux 5.8+, Layer 1's own floor. The directory is
  resolved again for every read, must keep the device and inode `Open` found, and must be on the
  mount mountinfo names for the path; it is never held open, since an open descriptor would hold
  back the inotify events that report the pod going away.
- cgroup v1 and v2 both work: no cgroup ID is used.
- Resolving through the CRI mounts the runtime's socket. kubestale calls only `ListContainers`,
  `ContainerStatus` and `PodSandboxStatus`, but the socket accepts every CRI call from any client
  that connects, and a read-only mount does not stop a connect. Measured on kind with containerd:
  a pod with every capability dropped and the socket mounted read-only listed the node's
  containers, ran a command as root in another pod's container and stopped it, and started a
  privileged container that entered the node's mount namespace as root. Every kubestale pod
  is a node administrator's tool, run for one scan or check; the socket adds control of every
  container and root on the node. `--pid` needs no socket but gives up what the CRI and the pod
  spec provide (README, "The CRI socket controls every container on the node").

Measured with `hack/verify-bpf.sh` while no volume is watched: on Linux 6.6 the verifier processes
6059 instructions (64-byte stack) and the program adds about 139 ns per `open` system-wide; on
Linux 7.0 (CI runner) 4377 instructions (64-byte stack) and about 120 ns. See [development.md](development.md#measured-results).

## 7. Known limits

- Environment variables are read from the container's `env` and `envFrom` only: not from init or
  sidecar containers, not through `$(VAR)` references, and without checking that the key exists in
  the object or is a valid variable name. When several `envFrom` sources carry the same key, the
  last one sets the variable, but each is reported.
- A mapping on a node-disk volume is matched by path, so one made through a chroot is not found,
  nor one whose path holds the literal text `\012` (maps escapes a newline that way);
  on an overlay mount, kernels may report the underlying file's device in `/proc/<pid>/maps`
  (not measured).
- Layer 0 finds a container's processes by mount namespace and by parent PID. A process that
  moved to a mount namespace of its own and was then reparented away from the init (to `pause`
  with `shareProcessNamespace`, or to a subreaper) is not found; neither is a thread with its own
  descriptor table or mount namespace whose leader is alive. The process list is read once, so a
  PID reused during the listing can be misread.
- An app that opens the new file and rejects its content is `OPENED_NEW_REVISION`.
- With `shareProcessNamespace: true` the pod's PID 1 is `pause`; the init PID must come from the
  CRI, never from "PID 1 of the namespace".
- An app that reads a value only when it needs it (a new database connection) can be correct and
  still show `NOT_OPENED_WITHIN_WINDOW`. The window is configurable and the verdict says so.
- Layer 1 is verified on x86_64 Linux 5.10, 5.15, 6.1, 6.6, 6.12 (kernel matrix) and 7.0 (CI
  runner). On 5.4, which has no BPF ring buffer, it reports `UNSUPPORTED` and Layer 0 runs; that
  too is tested. arm64 needs about 6.0 for `fexit`; it is tested only on the arm64 CI runner's
  kernel (Linux 7.0), with the same integration tests.
- An event proves a read-mode open that the LSM allowed, not that the content was read. The
  open's `f_op->open` runs after the hook and can still fail; negligible for tmpfs, documented
  rather than filtered.
- With `shareProcessNamespace`, an exec'd process that double-forks is also reparented to pause
  and its opens count as the container's.
- Sandboxed runtimes (gVisor, Kata) run the container in their own kernel: its opens never reach
  the host's `security_file_open`, and the PID the CRI reports is a host-side process. They are
  recognised from the CRI's runtime type and handler (`runsc`, `gvisor`, `kata`) and reported
  `UNSUPPORTED` by both layers. A handler named otherwise is not recognised; the volume is then
  not found in the reported process's mountinfo and the run ends `INCONCLUSIVE`, still never a
  negative verdict. Only the names are tested, not a real gVisor or Kata node.
- Keys are reached only through mounts of local filesystems. Every mount a walk to the volume passes
  through, the volume's own and each ancestor's up to `/` (including mounts hidden under another),
  must be tmpfs, ramfs, overlay, ext2/3/4, xfs, btrfs, f2fs or zfs, as mountinfo names its type. The
  mount point must be exactly the given path, and the directory the walk ends in must be on that
  mount (its mount ID, from `statx`), so a volume hidden by a later mount is refused. A process
  chrooted into a directory that is no mount point lists no mount at `/` and is refused too. All of
  this is checked before the volume is first opened and again before every later walk to it, and
  the walk follows no symlink. The reason is that a lookup or read on FUSE, or on a network
  filesystem whose server stops answering, waits in the kernel. Measured on Linux 6.6:

  | Volume | Without the check | Now |
  |---|---|---|
  | on a FUSE server that never answers a read | `check --wait 5s` still running after 3 minutes; `SIGKILL` left a zombie until the server went away | `INCONCLUSIVE` in under 100 ms |
  | tmpfs under a FUSE directory, server stopped | no report; killed at 20 s | `INCONCLUSIVE` in under 100 ms |
  | tmpfs under an NFSv4.1 directory, server unreachable | no report after 15 s with `--wait 3s`; `SIGKILL` ended it | `INCONCLUSIVE` within 1 s |

  With the servers running, the unguarded check finished normally in each ancestor case. Other
  network filesystems are refused by type but were not measured. A Secret mounted under an NFS or
  FUSE volume is therefore never checked.
- A check can still block, past `--wait` and without a report, where mountinfo does not show what
  can stop answering:
  - an overlay whose lower layer is FUSE or a network filesystem, as images pulled lazily by a FUSE
    snapshotter use. Measured with a tmpfs volume mounted in an overlay over a stopped FUSE server:
    killed at 20 s with no report, while with the server running the check finished. No real lazy
    snapshotter was tested;
  - a local filesystem on a network block device (iSCSI, RBD, NBD); not measured;
  - the mount table is read just before each walk, not together with it. A container that changes
    its own mounts, or renames directories so that a FUSE or network volume of its pod lands on the
    path, in that gap can still make the walk enter it.
- The mount table is not read again when the window closes. A mount made over the volume after the
  last swap makes the app open files elsewhere, and the check reports `NOT_OPENED_WITHIN_WINDOW`.
- The init TGID, mount-namespace inode and a tmpfs's anonymous device number are all reused after
  a container restart. `kubestale check` compares the init's start time and the CRI's restart
  count at both ends of the window; the agent's long-lived watches must also be removed when the
  container exits.

## 8. Adversarial test matrix

Every row is a kind scenario in `test/e2e`; a verdict change needs its row to pass. Rows marked
with an E-number run today in `test/e2e/run.sh`.

| # | Scenario | Expected |
|---|---|---|
| 1 | App reopens on inotify within microseconds of the rename (E14) | `OPENED_NEW_REVISION` |
| 2 | App never rereads; an exec probe `cat`s the file (E15, E16) | `NOT_OPENED_WITHIN_WINDOW` / `HOLDS_OLD_REVISION` |
| 3 | App spawns a child that reads the file (E13, E17) | `OPENED_NEW_REVISION` |
| 4 | Projected volume, only another source rotates (E28: a ConfigMap; a ServiceAccount token rotates the same way, every ~48 min) | `NO_CHANGE` |
| 5 | Another volume's file has the target's inode number (integration test `TestRealSameInodeOtherDevice`) | no false match |
| 6 | `subPath` mount, Secret and ConfigMap, before and after rotation (E02, E05, E11) | `NOT_UPDATABLE`, pinned revision named |
| 7 | Rotation happened before the tool started (E07, E09, E10) | Layer 0 verdict, else `INCONCLUSIVE` |
| 8 | Two checks on one container at once (E13 + E25) | both correct |
| 9 | `shareProcessNamespace: true`, reader reparented to pause (E26) | `OPENED_NEW_REVISION` for the app's own open |
| 10 | Container restarts during the window (E27) | `INCONCLUSIVE`, restart named |
| 11 | cgroup v1 node (kubelet 1.35+ needs `failCgroupV1: false`); kubestale reads no cgroup data. The integration tests run on a cgroup v1 VM (`hack/cgroupv1-vm.sh`, CI job `cgroup v1 (Ubuntu 22.04)`); the kind scenarios do not | works |
| 12 | Kernel without fexit or the ring buffer (`hack/kernel-matrix.sh 5.4`) | Layer 1 `UNSUPPORTED`, Layer 0 runs |
| 13 | Scanner lacks `CAP_SYS_PTRACE` (E12) | `INCONCLUSIVE`, never clean |
| 14 | Same files before any rotation (E01, E04, E06) | `NO_OLD_REVISION_HELD`: no false positive |

## 9. Roadmap

1. **v0.1:** Layer 0 (`kubestale scan`), procfs and mountinfo, JSON report, scenarios 6, 7, 13,
   14 (passing on kind), 2 with Layer 1.
2. **v0.2:** Layer 1 (`kubestale check`), CRI resolution, scenarios 1, 3–5, 8–12.
3. **v0.3:** agent mode, Prometheus metrics, DaemonSet. A DaemonSet runs all the time, so its
   design must first settle how it reaches the CRI without the risk described in §6.
4. **Next:** Layer 2 TLS probe (`kubestale probe`), on the `feat/tls-probe` branch.
