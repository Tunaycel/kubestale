// SPDX-License-Identifier: (MIT OR GPL-2.0-only)
//go:build ignore

// Layer 1: report opens for reading of files on watched volumes, by processes
// that descend from a watched container's init process.
//
// Filters run cheapest first. Events carry (ino, dev); user space matches
// them against the current revision afterwards, so the program is armed
// before a rotation and needs no inode in advance.

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

char __license[] SEC("license") = "Dual MIT/GPL";

#define FMODE_READ    0x1
#define MAX_ANCESTORS 32

// Minimal CO-RE definitions; field offsets are relocated against the
// running kernel's BTF.
struct ns_common { unsigned int inum; } __attribute__((preserve_access_index));
struct mnt_namespace { struct ns_common ns; } __attribute__((preserve_access_index));
struct nsproxy { struct mnt_namespace *mnt_ns; } __attribute__((preserve_access_index));
struct task_struct {
	int tgid;
	struct task_struct *real_parent;
	struct nsproxy *nsproxy;
} __attribute__((preserve_access_index));
struct super_block { unsigned int s_dev; } __attribute__((preserve_access_index));
struct inode {
	unsigned long i_ino;
	struct super_block *i_sb;
} __attribute__((preserve_access_index));
struct file {
	struct inode *f_inode;
	unsigned int f_mode;
} __attribute__((preserve_access_index));

// One entry per (volume, container): a pod's volume is mounted in each of
// its containers, with the same device and different mount namespaces.
struct watch_key {
	__u32 dev;    // kernel s_dev, from mountinfo
	__u32 mnt_ns;
};

struct watch_val {
	__u32 init_tgid; // host TGID of the container's init, from the CRI
	__u32 _pad;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, struct watch_key);
	__type(value, struct watch_val);
} watches SEC(".maps");

// stats[0]: events lost because the ring buffer was full.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} stats SEC(".maps");

// 64-bit fields first: no implicit padding, so Go reads it as laid out.
struct open_event {
	__u64 ktime_ns;
	__u64 ino;
	__u32 dev;
	__u32 tgid;
	__u32 mnt_ns;
	__u32 f_mode;
	char comm[16];
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 20);
} events SEC(".maps");

// descends_from walks real_parent from task. exec'd processes (probes,
// kubectl exec) are children of the runtime shim, not of the container's
// init, so the walk never meets init_tgid for them.
static __always_inline int descends_from(struct task_struct *task, __u32 init_tgid)
{
	struct task_struct *p = task;
	for (int i = 0; i < MAX_ANCESTORS; i++) {
		__u32 tgid = BPF_CORE_READ(p, tgid);
		if (tgid == init_tgid)
			return 1;
		if (tgid <= 1)
			return 0;
		p = BPF_CORE_READ(p, real_parent);
		if (!p)
			return 0;
	}
	return 0;
}

/*
 * security_file_open() is the LSM hook every open passes through once the
 * file is set up (do_dentry_open). It is the attachment point because its
 * signature is part of the LSM interface and stays stable across kernels,
 * where VFS internals do not: do_filp_open() is absent from the BTF of
 * Linux 7.0. It also covers open_by_handle_at(), and O_PATH opens never
 * reach it. fexit sees its return value, so denied opens are skipped.
 */
SEC("fexit/security_file_open")
int BPF_PROG(on_open, struct file *file, int ret)
{
	if (ret != 0 || !file)
		return 0;

	__u32 f_mode = BPF_CORE_READ(file, f_mode);
	if (!(f_mode & FMODE_READ))
		return 0;

	struct inode *inode = BPF_CORE_READ(file, f_inode);
	if (!inode)
		return 0;

	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	struct watch_key key = {
		.dev = BPF_CORE_READ(inode, i_sb, s_dev),
		.mnt_ns = BPF_CORE_READ(task, nsproxy, mnt_ns, ns.inum),
	};
	struct watch_val *w = bpf_map_lookup_elem(&watches, &key);
	if (!w)
		return 0;

	if (!descends_from(task, w->init_tgid))
		return 0;

	struct open_event *ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
	if (!ev) {
		__u32 zero = 0;
		__u64 *lost = bpf_map_lookup_elem(&stats, &zero);
		if (lost)
			__sync_fetch_and_add(lost, 1);
		return 0;
	}
	ev->ktime_ns = bpf_ktime_get_ns();
	ev->ino = BPF_CORE_READ(inode, i_ino);
	ev->dev = key.dev;
	ev->tgid = bpf_get_current_pid_tgid() >> 32;
	ev->mnt_ns = key.mnt_ns;
	ev->f_mode = f_mode;
	bpf_get_current_comm(&ev->comm, sizeof(ev->comm));
	bpf_ringbuf_submit(ev, 0);
	return 0;
}
