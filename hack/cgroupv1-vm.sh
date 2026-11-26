#!/usr/bin/env bash
# cgroupv1-vm.sh boots an Ubuntu 22.04 cloud image with cgroup v1 (systemd's
# legacy hierarchy) in a QEMU VM and runs the observer and check integration
# tests in it as root: matrix row 11, a cgroup v1 node.
#
# Recent systemd (258+) cannot boot with cgroup v1 at all, so the kernel
# matrix's Debian images cannot be used. Ubuntu 22.04 ships systemd 249,
# which still boots the legacy hierarchy with systemd.unified_cgroup_hierarchy=0.
# The image's own kernel and initrd are booted directly to pass that option.
#
# The VM is configured by cloud-init from a NoCloud seed served over HTTP
# from this host (10.0.2.2 in QEMU's user network): root login with a key
# made for this run. The test binaries are built here, statically, and copied
# in over SSH.
#
# Needs: Linux with /dev/kvm, qemu-system-x86_64, qemu-img, curl, python3,
# ssh, ssh-keygen, Go.
# Environment:
#   WORK  scratch directory (default: a new temporary one)
#   PORT  host port forwarded to the VM's SSH (default 2223)
set -euo pipefail

cd "$(dirname "$0")/.."

# Ubuntu 22.04 cloud image, release 20261020: kernel 5.15.0-198, systemd 249.
BASE=https://cloud-images.ubuntu.com/releases/jammy/release-20261020
IMG=ubuntu-22.04-server-cloudimg-amd64.img
IMG_SHA256=2099e63da0b822ef8e05e3d596c1b402eaaae658fc08ab919cb8495bfcdc488b
KERNEL=ubuntu-22.04-server-cloudimg-amd64-vmlinuz-generic
KERNEL_SHA256=e674dce98d3b3f3bca3ffaca1d2a22ed50c36fa2ff530a74c0908867363cd001
INITRD=ubuntu-22.04-server-cloudimg-amd64-initrd-generic
INITRD_SHA256=ac7602be6616a1131acbaefd283fb919a33d7da7c803d6ceabc7272ef21ea97f

PORT=${PORT:-2223}
SEED_PORT=8123
WORK=${WORK:-$(mktemp -d)}

log() { printf '%s  %s\n' "$(date +%H:%M:%S)" "$*"; }

for tool in qemu-system-x86_64 qemu-img curl python3 ssh scp ssh-keygen go; do
	command -v "$tool" >/dev/null || { echo "missing: $tool" >&2; exit 2; }
done
[ -w /dev/kvm ] || { echo "/dev/kvm is not writable" >&2; exit 2; }

log "building static test binaries"
mkdir -p bin/matrix
CGO_ENABLED=0 go test -c -tags integration -o bin/matrix/observer.test ./internal/observer/
CGO_ENABLED=0 go test -c -tags integration -o bin/matrix/check.test ./pkg/check/

fetch() { # fetch PATH FILE SHA256
	curl -fsSLo "$WORK/$2" "$BASE/$1"
	echo "$3  $WORK/$2" | sha256sum -c - >/dev/null
}
log "downloading Ubuntu 22.04 release-20261020"
fetch "$IMG" base.img "$IMG_SHA256"
fetch "unpacked/$KERNEL" vmlinuz "$KERNEL_SHA256"
fetch "unpacked/$INITRD" initrd "$INITRD_SHA256"
qemu-img create -q -f qcow2 -b "$WORK/base.img" -F qcow2 "$WORK/vm.qcow2" 10G

log "preparing the cloud-init seed"
ssh-keygen -q -t ed25519 -N "" -f "$WORK/id"
mkdir -p "$WORK/seed"
echo "instance-id: kubestale-cgroupv1" > "$WORK/seed/meta-data"
cat > "$WORK/seed/user-data" <<EOF
#cloud-config
disable_root: false
ssh_pwauth: false
users:
  - name: root
    ssh_authorized_keys:
      - $(cat "$WORK/id.pub")
EOF
python3 -m http.server "$SEED_PORT" --bind 127.0.0.1 --directory "$WORK/seed" >/dev/null 2>&1 &
seed_pid=$!

log "booting Ubuntu 22.04 with cgroup v1"
qemu-system-x86_64 \
	-nodefaults -display none -no-reboot \
	-enable-kvm -cpu host -smp 2 -m 2G \
	-kernel "$WORK/vmlinuz" -initrd "$WORK/initrd" \
	-append "root=LABEL=cloudimg-rootfs ro console=ttyS0 panic=-1 systemd.unified_cgroup_hierarchy=0 ds=nocloud;s=http://10.0.2.2:$SEED_PORT/" \
	-drive "file=$WORK/vm.qcow2,if=virtio,format=qcow2" \
	-netdev "user,id=net0,hostfwd=tcp:127.0.0.1:$PORT-:22" -device virtio-net-pci,netdev=net0 \
	-serial "file:$WORK/console.log" \
	-pidfile "$WORK/qemu.pid" -daemonize
trap 'kill "$(cat "$WORK/qemu.pid" 2>/dev/null)" "$seed_pid" 2>/dev/null || true' EXIT

vm() {
	ssh -q -i "$WORK/id" -p "$PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
		-o ConnectTimeout=5 -o BatchMode=yes root@127.0.0.1 "$@"
}
for i in $(seq 150); do
	vm true 2>/dev/null && break
	[ "$i" = 150 ] && { echo "VM did not come up; console:" >&2; tail -60 "$WORK/console.log" >&2; exit 1; }
	sleep 2
done

log "copying the test binaries"
scp -q -i "$WORK/id" -P "$PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
	bin/matrix/observer.test bin/matrix/check.test root@127.0.0.1:/root/

log "running tests"
vm bash -s <<'EOF'
set -euo pipefail
fs=$(stat -fc %T /sys/fs/cgroup)
echo "kernel:  $(uname -r)"
echo "systemd: $(systemctl --version | head -1)"
echo "cgroup:  $fs ($(ls /sys/fs/cgroup | tr '\n' ' '))"
echo "btf:     $(test -e /sys/kernel/btf/vmlinux && echo present || echo absent)"
# A v1 (legacy) boot mounts a tmpfs with one directory per controller; a v2
# boot mounts cgroup2fs. Anything else means the option did not take.
if [ "$fs" != tmpfs ] || [ ! -d /sys/fs/cgroup/memory ] || [ ! -d /sys/fs/cgroup/pids ]; then
	echo "not a cgroup v1 host" >&2
	exit 1
fi
cd /root
status=0
./observer.test -test.v -test.count=1 || status=1
./check.test -test.v -test.count=1 -test.run Real || status=1
exit $status
EOF
log "cgroup v1 VM: all tests passed"
