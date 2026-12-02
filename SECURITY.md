# Security policy

kubestale runs as root on Kubernetes nodes, with `hostPID` and added capabilities, and reads
other containers' files and process state. A flaw in it can expose the node. Please report one
privately.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting: the **Report a vulnerability** button under this
repository's **Security** tab. Do not open a public issue, pull request or discussion for it.

Please include the version (`kubestale version`), the kernel and container runtime, what an
attacker needs (for example: control of a container on the node), and the steps to reproduce.

This is a project maintained by one person in their own time. Reports are read and answered on a
best-effort basis; there is no guaranteed response time.

## Running it safely

Every kubestale pod runs as root with `hostPID` and added capabilities. Run it only for the length
of a scan or check, and restrict who can create it, `exec` into it or change its image. A pod that
resolves targets with `-n`/`--pod` also mounts the container runtime's CRI socket, which gives
control of every container on the node and, through a privileged container, root on the node; a
read-only mount does not limit it. `--pid` needs no socket but loses some checks. See
[The CRI socket controls every container on the node](README.md#the-cri-socket-controls-every-container-on-the-node).

## Supported versions

Only the latest release receives fixes. The project is pre-alpha.

## Scope

In scope: anything that lets a container, or a user without access to the node, make kubestale
read, write or execute outside what it is asked to inspect, block it indefinitely, or report a
verdict its evidence does not support. Known limits are listed in
[docs/architecture.md](docs/architecture.md#7-known-limits); a report that one of them is worse
than described is in scope.

Out of scope: what the CRI socket allows a client that can reach it. That is the runtime's design,
described above; a way for another container to use kubestale's socket mount is in scope.
