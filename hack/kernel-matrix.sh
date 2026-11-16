#!/usr/bin/env bash
# kernel-matrix.sh boots one older or newer kernel in a QEMU VM and runs the
# observer and check integration tests inside it, as root, against that
# kernel's verifier and LSM hook.
#
# The VM images are cilium/little-vm-helper's "kind" images: a Debian root
# filesystem with its own bootloader and kernel, root login over SSH with an
# empty password, and the 9p tag host_mount mounted at /host. They are pulled
# by digest; the test binaries are built here, statically, and reached
# through /host, so the VM needs no Go toolchain.
#
# Usage: hack/kernel-matrix.sh KERNEL
#   KERNEL  one of the versions in the table below
#
# Needs: Linux with /dev/kvm, docker, qemu-system-x86_64, zstd, ssh, Go.
# Environment:
#   WORK  scratch directory for the VM disk (default: a new temporary one)
#   PORT  host port forwarded to the VM's SSH (default 2222)
set -euo pipefail

cd "$(dirname "$0")/.."

# kernel -> image digest (linux/amd64 manifest of
# quay.io/lvh-images/kind:<kernel>-20261021.083220) and expectation:
# "run" means the program loads and every test must pass; "unsupported"
# means loading must fail with ErrUnsupported and Layer 0 must still work.
declare -A DIGEST=(
	[5.4]=sha256:5db9b50f9e5d9661eb11540d524572bcefcddcd7e2d579afe58cb520b5659d60
	[5.10]=sha256:7b45e2ef3dd0708e7993ae783618e9b05f5bdbb82ff88e51a9697269002bcc8f
	[5.15]=sha256:7680c814f70a8b3d7187337ce2d8275f9f2daaec1644e08068e6191bbec9caaf
	[6.1]=sha256:dd53311e99130f55d026c645b5c984b12f7a15bc6b4240d12282b5e0a351b059
	[6.6]=sha256:0abf24058f4d9b4b0eb6365520e136aad72d3b3e65d9bb860e7da5a77124d7dd
	[6.12]=sha256:28ed5fa9ecb9ca848e3a3fb892b8fd8c389676fa076a230c92ffeacfc6a056fe
)
# 5.4 has neither the BPF ring buffer (5.8) nor a usable fexit on this hook.
declare -A EXPECT=([5.4]=unsupported [5.10]=run [5.15]=run [6.1]=run [6.6]=run [6.12]=run)

KERNEL=${1:?usage: hack/kernel-matrix.sh KERNEL (one of: ${!DIGEST[*]})}
digest=${DIGEST[$KERNEL]:?unknown kernel $KERNEL (one of: ${!DIGEST[*]})}
expect=${EXPECT[$KERNEL]}
PORT=${PORT:-2222}
WORK=${WORK:-$(mktemp -d)}
image="quay.io/lvh-images/kind@$digest"

log() { printf '%s  %s\n' "$(date +%H:%M:%S)" "$*"; }

for tool in docker qemu-system-x86_64 zstd ssh go; do
	command -v "$tool" >/dev/null || { echo "missing: $tool" >&2; exit 2; }
done
[ -w /dev/kvm ] || { echo "/dev/kvm is not writable" >&2; exit 2; }

log "building static test binaries"
mkdir -p bin/matrix
CGO_ENABLED=0 go test -c -tags integration -o bin/matrix/observer.test ./internal/observer/
CGO_ENABLED=0 go test -c -tags integration -o bin/matrix/check.test ./pkg/check/

log "pulling $image"
docker pull -q "$image" >/dev/null
cid=$(docker create "$image" /none)
trap 'docker rm -f "$cid" >/dev/null 2>&1 || true' EXIT
docker cp "$cid:/data/images/kind_$KERNEL.qcow2.zst" "$WORK/vm.qcow2.zst"
zstd -q -d -f "$WORK/vm.qcow2.zst" -o "$WORK/vm.qcow2"
rm -f "$WORK/vm.qcow2.zst"

log "booting kernel $KERNEL"
qemu-system-x86_64 \
	-nodefaults -display none -no-reboot \
	-enable-kvm -cpu host -smp 2 -m 2G \
	-drive "file=$WORK/vm.qcow2,if=virtio,index=0,media=disk" \
	-netdev "user,id=net0,hostfwd=tcp:127.0.0.1:$PORT-:22" -device virtio-net-pci,netdev=net0 \
	-fsdev "local,id=host_id,path=$PWD,security_model=none" \
	-device virtio-9p-pci,fsdev=host_id,mount_tag=host_mount \
	-serial "file:$WORK/console.log" \
	-pidfile "$WORK/qemu.pid" -daemonize
trap 'kill "$(cat "$WORK/qemu.pid")" 2>/dev/null || true; docker rm -f "$cid" >/dev/null 2>&1 || true' EXIT

vm() {
	ssh -q -p "$PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
		-o ConnectTimeout=5 root@127.0.0.1 "$@"
}
for i in $(seq 120); do
	vm true 2>/dev/null && break
	[ "$i" = 120 ] && { echo "VM did not come up; console:" >&2; tail -50 "$WORK/console.log" >&2; exit 1; }
	sleep 2
done

log "running tests (expect: $expect)"
env=""
[ "$expect" = unsupported ] && env="KUBESTALE_EXPECT_UNSUPPORTED=1"
vm bash -s <<EOF
set -euo pipefail
echo "kernel:  \$(uname -r)"
echo "cgroup:  \$(stat -fc %T /sys/fs/cgroup)"
echo "btf:     \$(test -e /sys/kernel/btf/vmlinux && echo present || echo absent)"
cd /host
# Both run, so one boot reports every failure.
status=0
$env ./bin/matrix/observer.test -test.v -test.count=1 || status=1
$env ./bin/matrix/check.test -test.v -test.count=1 -test.run Real || status=1
exit \$status
EOF
log "kernel $KERNEL: $expect, all tests passed"
