# kubestale

> Working name. Status: pre-alpha. Releases start with v0.2.0.

**Did the container pick up the rotated Secret?** Kubernetes reports a Secret or ConfigMap update
as done once the kubelet has written the new files. kubestale looks at the processes in the
container and reports whether they still hold the old revision open, or opened the new one.

It is for pods that are deliberately not restarted on a change: secrets rotated by External
Secrets Operator, Vault or cert-manager, and applications that claim to hot-reload.

## What it shows, and what it does not

The signal is file-level. kubestale shows which revision of a file a process holds or opened. It
does not show what the application does with the value. See
[docs/architecture.md](docs/architecture.md#2-what-the-tool-claims-and-what-it-does-not).

| Layer | Needs | Answers |
|---|---|---|
| 0: procfs scan | Linux, `/proc` | Which processes hold a deleted revision open |
| 1: eBPF (v0.2, `check`) | BTF, `fexit` | Which process opened the current revision, and when |
| 2: TLS probe (later) | network access | Whether the served certificate is the new one |

## Install

Each release publishes a container image and static Linux binaries:

```bash
docker pull ghcr.io/tunaycel/kubestale:v0.2.0          # linux/amd64, linux/arm64
curl -fsSLO https://github.com/Tunaycel/kubestale/releases/download/v0.2.0/kubestale-linux-amd64
curl -fsSLO https://github.com/Tunaycel/kubestale/releases/download/v0.2.0/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS
```

Layer 1 is verified on x86_64 kernels 5.10 to 7.0 and on the arm64 CI runner's kernel (Linux 7.0);
no other arm64 kernel or hardware is tested.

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

The container is found through the runtime's CRI socket (containerd, CRI-O, k3s), so kubestale
needs `hostPID` and the socket. `--secret` or `--configmap` reads the pod spec to find where the
key is mounted, following `items` and projected volumes, and reports an immutable object as
`NOT_UPDATABLE`; it needs `get` on pods, and on secrets or configmaps for the immutable flag.
`--mount <path>` names the volume directly and needs no API access. `--container` may be omitted when the pod runs one container.
Without a CRI, `--pid` takes the container's init process as the node numbers it (`crictl
inspect`, `info.pid`); not any process in the container: opens count only from the init and its
descendants, so an exec probe's read never does.

Exit codes: 0 nothing stale found, 1 stale or non-updatable file, 2 usage error,
3 inconclusive or unsupported.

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

## Security

Report vulnerabilities privately; see [SECURITY.md](SECURITY.md).

## License

Apache License 2.0; see [LICENSE](LICENSE). The eBPF program in `bpf/` is dual-licensed MIT OR
GPL-2.0-only, so its license string is GPL-compatible, which the kernel requires before a program
may call GPL-only helpers such as `bpf_get_current_task`. Third-party licenses are in
[THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES).
