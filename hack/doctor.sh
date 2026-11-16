#!/usr/bin/env bash
# doctor.sh checks that this machine can build kubestale, load its eBPF
# program and run the end-to-end suite. It reads the running kernel, not a
# list of assumptions: every line is a probe.
#
# Usage: doctor.sh [kernel] [toolchain] [cluster]   (default: all three)
# Exit status: 0 when every required check in the chosen sections passes.
set -uo pipefail

SECTIONS=" ${*:-kernel toolchain cluster} "
want() { [[ $SECTIONS == *" $1 "* ]]; }

fail=0
row() { printf '  %-6s %-34s %s\n' "$1" "$2" "$3"; }
pass() { row PASS "$1" "$2"; }
warn() { row WARN "$1" "$2"; }
miss() { row FAIL "$1" "$2"; fail=1; }

# version_ge A B: true when version A >= B (dotted numeric).
version_ge() { [ "$(printf '%s\n%s\n' "$2" "$1" | sort -V | head -1)" = "$2" ]; }

kconfig() {
	local key=$1
	if [ -r /proc/config.gz ]; then
		zcat /proc/config.gz | grep -E "^${key}=" | cut -d= -f2
	elif [ -r "/boot/config-$(uname -r)" ]; then
		grep -E "^${key}=" "/boot/config-$(uname -r)" | cut -d= -f2
	fi
}

tool() {
	local name=$1 min=$2 got=$3
	if ! command -v "$name" >/dev/null 2>&1; then
		miss "$name >= $min" "not installed"
	elif version_ge "$got" "$min"; then
		pass "$name >= $min" "$got"
	else
		miss "$name >= $min" "$got"
	fi
}

if want kernel; then
	echo "Kernel"
	if [ "$(uname -s)" != Linux ]; then
		miss "operating system" "$(uname -s); eBPF and /proc need Linux"
	else
		rel=$(uname -r)
		base=${rel%%-*}
		# 5.8: BPF ring buffer. fexit needs 5.5 and BTF needs 5.4, so 5.8 is the floor.
		if version_ge "$base" 5.8; then pass "kernel >= 5.8" "$rel"; else miss "kernel >= 5.8" "$rel"; fi
		if [ -r /sys/kernel/btf/vmlinux ]; then
			pass "BTF (/sys/kernel/btf/vmlinux)" "$(stat -c %s /sys/kernel/btf/vmlinux) bytes"
		else
			miss "BTF (/sys/kernel/btf/vmlinux)" "absent; CO-RE relocations cannot resolve"
		fi
		for key in CONFIG_BPF_SYSCALL CONFIG_BPF_JIT CONFIG_DEBUG_INFO_BTF CONFIG_FUNCTION_TRACER CONFIG_DYNAMIC_FTRACE_WITH_DIRECT_CALLS; do
			v=$(kconfig "$key")
			if [ "$v" = y ]; then
				pass "$key" y
			elif [ -z "$v" ] && [ ! -r /proc/config.gz ] && [ ! -r "/boot/config-$(uname -r)" ]; then
				warn "$key" "kernel config not readable"
			else
				miss "$key" "${v:-not set}"
			fi
		done
		if mountpoint -q /sys/fs/bpf 2>/dev/null; then
			pass "bpffs" /sys/fs/bpf
		else
			warn "bpffs" "not mounted; hack/verify-bpf.sh mounts it"
		fi
		# The program attaches to this function; it must be in the running
		# kernel's BTF (CONFIG_SECURITY=y), whatever the kernel version.
		hook=security_file_open
		sudo=""
		[ "$(id -u)" -eq 0 ] || ! sudo -n true 2>/dev/null || sudo="sudo -n"
		# Ubuntu's /usr/sbin/bpftool is a wrapper that fails without the
		# running kernel's linux-tools; a failing dump must not read as a
		# missing hook.
		if ! bpftool version >/dev/null 2>&1 || [ ! -r /sys/kernel/btf/vmlinux ]; then
			warn "attach point $hook" "needs a working bpftool and BTF to check"
		elif $sudo bpftool btf dump file /sys/kernel/btf/vmlinux format raw 2>/dev/null | grep -E "FUNC '$hook' " >/dev/null; then
			pass "attach point $hook" "in kernel BTF"
		else
			miss "attach point $hook" "absent from kernel BTF"
		fi
	fi
fi

if want toolchain; then
	echo "Toolchain"
	tool go 1.26 "$(go env GOVERSION 2>/dev/null | sed 's/^go//')"
	tool clang 14 "$(clang -dumpversion 2>/dev/null)"
	tool make 4 "$(make --version 2>/dev/null | head -1 | grep -oE '[0-9]+(\.[0-9]+)+' | head -1)"
	tool bpftool 7 "$(bpftool version 2>/dev/null | head -1 | grep -oE '[0-9]+(\.[0-9]+)+' | head -1)"
	if [ -r /usr/include/bpf/bpf_helpers.h ]; then
		pass "libbpf headers" /usr/include/bpf
	else
		miss "libbpf headers" "install libbpf-dev"
	fi
	asm=""
	for d in /usr/include "/usr/include/$(uname -m)-linux-gnu"; do
		[ -r "$d/asm/types.h" ] && { asm=$d/asm; break; }
	done
	if [ -n "$asm" ]; then
		pass "kernel UAPI headers (asm/types.h)" "$asm"
	else
		miss "kernel UAPI headers (asm/types.h)" "install linux-libc-dev"
	fi
fi

if want cluster; then
	echo "Cluster"
	tool docker 24 "$(docker version --format '{{.Server.Version}}' 2>/dev/null)"
	tool kind 0.20 "$(kind version 2>/dev/null | grep -oE 'v[0-9]+(\.[0-9]+)+' | head -1 | tr -d v)"
	tool kubectl 1.28 "$(kubectl version --client -o json 2>/dev/null | grep -oE '"gitVersion": *"v[0-9.]+' | grep -oE '[0-9]+(\.[0-9]+)+')"

	if sudo -n true 2>/dev/null; then
		pass "root for BPF load" "passwordless sudo"
	else
		warn "root for BPF load" "verify-bpf.sh will prompt for sudo"
	fi
fi

echo
if [ $fail -eq 0 ]; then echo "All required checks passed."; else echo "Some required checks failed."; fi
exit $fail
