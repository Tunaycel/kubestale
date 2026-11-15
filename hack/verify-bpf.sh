#!/usr/bin/env bash
# verify-bpf.sh compiles bpf/kubestale.bpf.c, loads it through the running
# kernel's verifier, attaches it to fexit/security_file_open and measures it on a
# burst of real opens. Everything it loads is removed on exit.
#
# It answers three questions with evidence from the kernel itself:
#   1. Does the program pass the verifier on this kernel?
#   2. Does the fexit attachment resolve (BTF, trampoline support)?
#   3. What does the filter cost per open when nothing is watched?
set -euo pipefail

cd "$(dirname "$0")/.."
OUT=${OUT:-bin/kubestale.bpf.o}
PIN=/sys/fs/bpf/kubestale-verify-$$
OPENS=${OPENS:-20000}
ARCH=$(uname -m | sed -e 's/x86_64/x86/' -e 's/aarch64/arm64/')
SUDO=""
[ "$(id -u)" -eq 0 ] || SUDO="sudo"

stats_before=$($SUDO sysctl -n kernel.bpf_stats_enabled)
id=""
cleanup() {
	$SUDO rm -rf "$PIN"
	$SUDO sysctl -qw kernel.bpf_stats_enabled="$stats_before"
	[ -n "$id" ] || return 0
	# The kernel frees a program after an RCU grace period, not at unpin.
	for _ in $(seq 50); do
		$SUDO bpftool prog show id "$id" >/dev/null 2>&1 || { echo "unload    prog $id released"; return 0; }
		sleep 0.1
	done
	echo "unload    prog $id still loaded after 5s" >&2
	exit 1
}
trap cleanup EXIT

mkdir -p "$(dirname "$OUT")"
echo "compile   clang $(clang -dumpversion), target bpf, arch $ARCH"
# Debian and Ubuntu keep <asm/*.h> under the multiarch directory, which clang
# does not search for the bpf target.
MULTIARCH=/usr/include/$(uname -m)-linux-gnu
INCLUDES=()
[ -d "$MULTIARCH" ] && INCLUDES+=(-I"$MULTIARCH")
clang -O2 -g -Wall -Werror -target bpf -D__TARGET_ARCH_"$ARCH" "${INCLUDES[@]}" -c bpf/kubestale.bpf.c -o "$OUT"

mountpoint -q /sys/fs/bpf || $SUDO mount -t bpf bpf /sys/fs/bpf
$SUDO mkdir -p "$PIN"
$SUDO sysctl -qw kernel.bpf_stats_enabled=1

log=$(mktemp)
if ! $SUDO bpftool -d prog loadall "$OUT" "$PIN" autoattach 2>"$log"; then
	# The failure can come from CO-RE relocation, attachment or the verifier;
	# print what libbpf reported and the end of the verifier log.
	echo "load      FAILED on $(uname -r)"
	echo "--- libbpf errors"
	grep -iE '^libbpf: .*(fail|error|err:|-[0-9]+$|not found|unknown|invalid)' "$log" | tail -20
	echo "--- verifier log (end)"
	grep -vE '^libbpf: |^from [0-9]+ to [0-9]+: safe$' "$log" | tail -40
	rm -f "$log"
	exit 1
fi
insns=$(grep -oE 'processed [0-9]+ insns' "$log" | tail -1 | grep -oE '[0-9]+')
stack=$(grep -oE 'stack depth [0-9]+' "$log" | tail -1 | grep -oE '[0-9]+$')
rm -f "$log"
echo "verifier  accepted on $(uname -r): ${insns:-?} instructions processed, stack ${stack:-?} bytes"

prog_json=$($SUDO bpftool -j prog show name on_open)
id=$(grep -oE '"id":[0-9]+' <<<"$prog_json" | head -1 | cut -d: -f2)
counters() { $SUDO bpftool -j prog show id "$id" | grep -oE '"(run_time_ns|run_cnt)":[0-9]+' | cut -d: -f2 | paste -sd' '; }
read -r t0 c0 < <(counters)

tmp=$(mktemp)
for _ in $(seq "$OPENS"); do : <"$tmp"; done
rm -f "$tmp"

read -r t1 c1 < <(counters)
runs=$((c1 - c0))
echo "attach    fexit/security_file_open, prog id $id"
echo "measure   $runs invocations during $OPENS opens (includes the rest of the system)"
if [ "$runs" -gt 0 ]; then
	echo "cost      $(((t1 - t0) / runs)) ns mean per open, empty watch map"
else
	echo "cost      no invocations recorded"
	exit 1
fi
