// SPDX-License-Identifier: (MIT OR GPL-2.0-only)
//go:build ignore

// Layer 1: report opens for reading of files on watched volumes, by processes
// that descend from a watched container's init process (or, in a pod that
// shares its PID namespace, from the pod's sandbox process).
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
#define MAX_PIDNS_LEVEL 32 // the kernel's MAX_PID_NS_LEVEL

// Minimal CO-RE definitions; field offsets are relocated against the
// running kernel's BTF.
struct ns_common { unsigned int inum; } __attribute__((preserve_access_index));
struct mnt_namespace { struct ns_common ns; } __attribute__((preserve_access_index));
struct nsproxy { struct mnt_namespace *mnt_ns; } __attribute__((preserve_access_index));
struct pid_namespace { struct ns_common ns; } __attribute__((preserve_access_index));
struct upid {
	int nr;
	struct pid_namespace *ns;
} __attribute__((preserve_access_index));
struct pid {
	unsigned int level;
	struct upid numbers[1];
} __attribute__((preserve_access_index));
struct task_struct {
	int tgid;
	struct task_struct *real_parent;
	struct task_struct *group_leader;
	struct pid *thread_pid;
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

// init_tgid is a number in one PID namespace, the one the agent and the
// container runtime share (hostPID). task->tgid is the number in the initial
// namespace, which differs whenever the node itself runs in a PID namespace
// (kind, nested containers, WSL); so lineage is compared in pidns_inum.
//
// sandbox_tgid is the pod's pause process when the pod shares one PID
// namespace (shareProcessNamespace), else 0. pause is then the namespace's
// reaper: a daemon that double-forks is reparented to it, not to the
// container's init, and must still count. exec'd processes descend from the
// runtime shim either way, so they stay excluded.
struct watch_val {
	__u32 init_tgid;    // TGID of the container's init, as the CRI reports it
	__u32 pidns_inum;   // PID namespace init_tgid is numbered in
	__u32 sandbox_tgid; // pause, numbered like init_tgid; 0 without a shared PID namespace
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

// The ring buffer carries no value type, so nothing else keeps open_event in
// the object's BTF; this unused pointer does, and bpf2go generates the Go
// type from it.
const struct open_event *unused_open_event __attribute__((unused));

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 20);
} events SEC(".maps");

// upid_at returns &pid->numbers[level], with the array's offset and the
// element size both relocated against the running kernel's BTF.
static __always_inline struct upid *upid_at(struct pid *pid, __u32 level)
{
	return (struct upid *)((void *)pid + bpf_core_field_offset(struct pid, numbers) +
			       level * bpf_core_type_size(struct upid));
}

// ns_level returns the level at which task's thread group is numbered in the
// PID namespace pidns_inum, or -1 when it is not visible there. A namespace
// sits at one fixed level, so the answer holds for every task in it.
static __always_inline int ns_level(struct task_struct *task, __u32 pidns_inum)
{
	struct pid *pid = BPF_CORE_READ(task, group_leader, thread_pid);
	if (!pid)
		return -1;
	__u32 level = BPF_CORE_READ(pid, level);
	for (__u32 i = 0; i < MAX_PIDNS_LEVEL; i++) {
		if (i > level)
			return -1;
		struct upid *u = upid_at(pid, i);
		if (BPF_CORE_READ(u, ns, ns.inum) == pidns_inum)
			return i;
	}
	return -1;
}

// tgid_at returns task's TGID at level, as that level's namespace numbers
// it, or 0 when the task is not visible that deep.
static __always_inline __u32 tgid_at(struct task_struct *task, __u32 level)
{
	struct pid *pid = BPF_CORE_READ(task, group_leader, thread_pid);
	if (!pid || BPF_CORE_READ(pid, level) < level)
		return 0;
	return BPF_CORE_READ(upid_at(pid, level), nr);
}

// descends_from walks real_parent from task. exec'd processes (probes,
// kubectl exec) are children of the runtime shim, not of the container's
// init or the pod's sandbox, so the walk never meets either for them.
static __always_inline int descends_from(struct task_struct *task, const struct watch_val *w,
					 __u32 level)
{
	struct task_struct *p = task;
	for (int i = 0; i < MAX_ANCESTORS; i++) {
		__u32 tgid = tgid_at(p, level);
		if (tgid == 0)
			return 0; // left the namespace before meeting init
		if (tgid == w->init_tgid || (w->sandbox_tgid && tgid == w->sandbox_tgid))
			return 1;
		if (BPF_CORE_READ(p, tgid) <= 1)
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

	int level = ns_level(task, w->pidns_inum);
	if (level < 0 || !descends_from(task, w, level))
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
	ev->tgid = tgid_at(task, level); // numbered like init_tgid, not globally
	ev->mnt_ns = key.mnt_ns;
	ev->f_mode = f_mode;
	bpf_get_current_comm(&ev->comm, sizeof(ev->comm));
	bpf_ringbuf_submit(ev, 0);
	return 0;
}
