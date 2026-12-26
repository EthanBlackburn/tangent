// SPDX-License-Identifier: MPL-2.0 OR GPL-2.0-only
//
// sensor.bpf.c: the linux pack's sensor, the part that runs in the kernel.
//
// It says what plugin linux reads of a machine: every program started, with
// its arguments, environment and working directory; every process made and
// ended, which is the process tree; what was opened, written, made, renamed
// and removed, by path; and every TCP connection begun. Each is one record
// in a ring buffer, in the order it happened, which main.rs reads and writes
// out as a line.
//
// Nothing here decides what matters. A file event is left out only for what
// no rule of the pack could match: a pipe, a socket, a device, and the
// kernel's own filesystems (/proc, /sys). The pack's paths are the reader's
// to match (rules.rs).
//
// The kernel must be 5.11 or later, built with BTF (CONFIG_DEBUG_INFO_BTF),
// which every distribution's since 2021 is. The programs are compiled once
// and fitted to the running kernel when they are loaded (CO-RE).

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_endian.h>

// The kernel lends its helpers to programs under the GPL or a licence that
// is also the GPL: this one is the repository's (MPL 2.0) or the GPL.
char LICENSE[] SEC("license") = "Dual MPL/GPL";

// MARK: what a record holds

// The kinds, by Endpoint Security's numbers for the same events, which the
// macos pack's lines carry: one reader counts either sensor's gaps.
#define K_EXEC 9
#define K_OPEN 10
#define K_FORK 11
#define K_CLOSE 12
#define K_CREATE 13
#define K_EXIT 15
#define K_RENAME 25
#define K_UNLINK 32
// not Endpoint Security's: it has no network event
#define K_CONNECT 200
#define K_SYMLINK 201
#define K_DNS 202
#define K_LINK 203
#define K_TRUNCATE 204
#define KINDS 256

#define PATH_BYTES 4096
#define PATH_MASK (PATH_BYTES - 1)
// How many names of a path are walked. A deeper file's path is its last
// names, marked cut.
#define PATH_NAMES 48

// A command line or an environment longer than this is kept by its start
// and its end, with how long it was: what is put at the end of a long one
// to be cut off is still read.
#define BLOB_HEAD 24576
#define BLOB_TAIL 8192
#define BLOB_BYTES (BLOB_HEAD + BLOB_TAIL)

// A DNS answer is read to this many bytes: what a UDP answer holds, before
// the extensions that make one longer.
#define DNS_BYTES 512

#define EXEC_DATA (4 * PATH_BYTES + 2 * BLOB_BYTES)
#define FILE_DATA (3 * PATH_BYTES)

// flags of a path
#define F_CUT 1          // longer or deeper than is walked: the start is missing
#define F_DETACHED 2     // in no directory: a memfd, a file of a pipe or a socket
// flags of an exec
#define F_SCRIPT 4       // the kernel was handed a `#!` file, and started its interpreter
#define F_ARGS_UNREAD 8  // the arguments could not be read
#define F_ENV_UNREAD 16  // the environment could not be read
// flags of a file event
#define F_CREATED 32     // the open made the file
#define F_EXISTING 64    // a rename's new name was a file already

struct ts_hdr {
	__u64 ts; // nanoseconds since boot
	__u32 kind;
	__u32 pid; // the process, not the thread
	__u32 tid;
	__u32 euid;
	// the mount namespace the process names files in: a path is as that
	// namespace has it, and another's is not this machine's
	__u32 mntns;
	__u32 pad;
};

struct ts_task_info {
	__u32 pid, ppid, pgid, sid;
	__u32 uid, euid, gid, egid;
	__u32 loginuid, sessionid;
	__u64 start; // nanoseconds since boot
	__u64 cgroup;
	char tty[32];
};

struct ts_proc_event { // fork, exit
	struct ts_hdr h;
	struct ts_task_info t; // the child, or the process ending
	__u32 parent; // fork: the process that forked
	__s32 code; // exit: its status
};

struct ts_exec_event {
	struct ts_hdr h;
	struct ts_task_info t;
	__u32 flags;
	__u32 exe_mode;
	__u32 exe_uid;
	__u32 exe_gid;
	__u64 exe_ino;
	__u64 exe_dev;
	__u64 exe_magic;
	// `exe_sb_len`: from another mount namespace, how long the program's
	// path within its own filesystem is (after its path, in `data`)
	__u32 exe_len, cwd_len, file_len, exe_sb_len;
	// each as it was (`len`), and what of it is here: its first bytes and
	// its last
	__u32 args_len, args_head, args_tail, env_len;
	__u32 env_head, env_tail;
	// the program's path (and, from another namespace, its path within its
	// filesystem), the working directory, the name the kernel was given,
	// the arguments, the environment
	char data[EXEC_DATA];
};

struct ts_file_event { // open, close, create, rename, unlink, symlink, link, truncate
	struct ts_hdr h;
	__u32 fflag; // open: 1 read, 2 write, as FREAD and FWRITE
	__u32 mode; // the file's type and permissions
	__u32 path_len, path2_len;
	__u64 ino;
	__u64 magic;
	__u32 flags;
	// From a process in another mount namespace: how long the file's path
	// within its own filesystem is, which with `dev` the reader finds this
	// machine's name for the file by. Zero from this machine's namespace.
	__u32 sb_len;
	__u64 dev;
	// the path; then a rename's new path, what a symbolic link points to, or
	// the file a hard link is another name of; and, from PATH_BYTES * 2, the
	// path within the filesystem
	char data[FILE_DATA];
};

struct ts_conn_event {
	struct ts_hdr h;
	__u16 family, dport, sport, proto;
	__u8 daddr[16];
	__u8 saddr[16];
};

struct ts_dns_event {
	struct ts_hdr h; // the time alone: no process is running where an answer arrives
	__u32 len;
	__u32 pad;
	char data[DNS_BYTES]; // the answer, from its DNS header
};

_Static_assert(sizeof(struct ts_hdr) == 32, "hdr");
_Static_assert(__builtin_offsetof(struct ts_dns_event, data) == 40, "dns_event");
_Static_assert(sizeof(struct ts_task_info) == 88, "task_info");
_Static_assert(sizeof(struct ts_proc_event) == 128, "proc_event");
_Static_assert(__builtin_offsetof(struct ts_exec_event, data) == 200, "exec_event");
_Static_assert(sizeof(((struct ts_exec_event *)0)->data) == EXEC_DATA, "exec_event data");
_Static_assert(__builtin_offsetof(struct ts_file_event, data) == 80, "file_event");
_Static_assert(sizeof(struct ts_conn_event) == 72, "conn_event");

// MARK: maps

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 16 * 1024 * 1024);
} events SEC(".maps");

// What the ring buffer had no room for, by kind: main.rs says so, and
// numbers the next record of the kind past them.
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, KINDS);
	__type(key, __u32);
	__type(value, __u64);
} dropped SEC(".maps");

// A path is built from its end, a name at a time, in a buffer twice a
// path's length so that no write can pass its end.
struct ts_pathbuf {
	char b[PATH_BYTES * 2];
};

struct ts_exec_scratch {
	struct ts_pathbuf pb;
	struct ts_exec_event e;
};

struct ts_file_scratch {
	struct ts_pathbuf pb;
	struct ts_file_event e;
};

// Where a record is built before it is copied to the ring buffer: one a
// CPU, and one map a program. A program is not started again on a CPU
// while it runs there, so a slot has one writer; two programs sharing a
// map could be on one CPU at once, when one is preempted by the other's
// task. An array a CPU's number indexes, and not a per-CPU map, whose
// values end at 32 KB. main.rs sets max_entries to the CPUs there may be.
#define SCRATCH(name, record)                       \
	struct {                                    \
		__uint(type, BPF_MAP_TYPE_ARRAY);   \
		__uint(max_entries, 1);             \
		__type(key, __u32);                 \
		__type(value, record);              \
	} name SEC(".maps")

SCRATCH(exec_buf, struct ts_exec_scratch);
SCRATCH(open_buf, struct ts_file_scratch);
SCRATCH(close_buf, struct ts_file_scratch);
SCRATCH(unlink_buf, struct ts_file_scratch);
SCRATCH(rename_buf, struct ts_file_scratch);
SCRATCH(symlink_buf, struct ts_file_scratch);
SCRATCH(link_buf, struct ts_file_scratch);
SCRATCH(truncate_buf, struct ts_file_scratch);
SCRATCH(sysclose_buf, struct ts_file_scratch);

// A file as it was when it was opened for writing, or when a close last
// found it changed, by its `struct file`: what a close compares it with to
// say whether it was written. Its change time and not its modification
// time: a program may set the second back (`futimens`), and not the first.
struct ts_opened {
	__u64 ino;
	__s64 ctime_sec;
	__u64 ctime_nsec;
	__s64 size;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, __u64);
	__type(value, struct ts_opened);
} writing SEC(".maps");

// The sensor's own process, which is no part of what it reports: it reads
// every script that is started.
const volatile __u32 self_pid = 0;
// The sensor's own mount namespace, which is the machine's: a file event
// from another carries the file's place in its filesystem as well.
const volatile __u32 host_mntns = 0;

// MARK: the kernel's own, as other releases have it

// An inode's change time has had three names.
struct inode___611 { // 6.11 and later
	__s64 i_ctime_sec;
	__u32 i_ctime_nsec;
} __attribute__((preserve_access_index));

struct inode___66 { // 6.6 to 6.10
	struct timespec64 __i_ctime;
} __attribute__((preserve_access_index));

struct inode___old {
	struct timespec64 i_ctime;
} __attribute__((preserve_access_index));

// From 6.13 the top bit of the nanoseconds says the time has been read
// (`stat`), which is no change to the file.
#define CTIME_NSEC_MASK 0x3fffffff

#define S_IFMT 00170000
#define S_IFREG 0100000
#define S_IFDIR 0040000
#define FMODE_READ 0x1
#define FMODE_WRITE 0x2
#define FMODE_CREATED 0x100000
#define PF_KTHREAD 0x00200000
#define AF_INET 2
#define AF_INET6 10
#define IPPROTO_TCP 6
#define IPPROTO_UDP 17

// MARK: helpers

static __always_inline void *slot(void *map)
{
	__u32 cpu = bpf_get_smp_processor_id();
	return bpf_map_lookup_elem(map, &cpu);
}

static __always_inline void lost(__u32 kind)
{
	__u32 k = kind & (KINDS - 1);
	__u64 *n = bpf_map_lookup_elem(&dropped, &k);
	if (n)
		*n += 1;
}

/// Whether what is running is the sensor, or the kernel's own work.
static __always_inline bool unwatched(struct task_struct *task, __u32 pid)
{
	if (pid == self_pid)
		return true;
	return BPF_CORE_READ(task, flags) & PF_KTHREAD;
}

static __always_inline void fill_hdr(struct ts_hdr *h, __u32 kind, struct task_struct *task)
{
	__u64 id = bpf_get_current_pid_tgid();
	h->ts = bpf_ktime_get_boot_ns();
	h->kind = kind;
	h->pid = id >> 32;
	h->tid = (__u32)id;
	h->euid = BPF_CORE_READ(task, cred, euid.val);
	// none once a process is on its way out and has given its namespaces up
	h->mntns = BPF_CORE_READ(task, nsproxy, mnt_ns, ns.inum);
	h->pad = 0;
}

static __always_inline __u32 pid_of(struct signal_struct *sig, int type)
{
	struct pid *pid = BPF_CORE_READ(sig, pids[type]);
	if (!pid)
		return 0;
	return BPF_CORE_READ(pid, numbers[0].nr);
}

static __always_inline void fill_task(struct ts_task_info *t, struct task_struct *task)
{
	struct signal_struct *sig = BPF_CORE_READ(task, signal);
	const struct cred *cred = BPF_CORE_READ(task, cred);
	struct tty_struct *tty = BPF_CORE_READ(sig, tty);

	t->pid = BPF_CORE_READ(task, tgid);
	t->ppid = BPF_CORE_READ(task, real_parent, tgid);
	t->pgid = pid_of(sig, PIDTYPE_PGID);
	t->sid = pid_of(sig, PIDTYPE_SID);
	t->uid = BPF_CORE_READ(cred, uid.val);
	t->euid = BPF_CORE_READ(cred, euid.val);
	t->gid = BPF_CORE_READ(cred, gid.val);
	t->egid = BPF_CORE_READ(cred, egid.val);
	t->loginuid = (__u32)-1;
	t->sessionid = (__u32)-1;
	if (bpf_core_field_exists(task->loginuid)) {
		t->loginuid = BPF_CORE_READ(task, loginuid.val);
		t->sessionid = BPF_CORE_READ(task, sessionid);
	}
	t->start = BPF_CORE_READ(task, group_leader, start_boottime);
	t->cgroup = bpf_get_current_cgroup_id();
	__builtin_memset(t->tty, 0, sizeof(t->tty));
	if (tty)
		bpf_core_read_str(t->tty, sizeof(t->tty), &tty->name);
}

/// Whether a filesystem is the kernel's own, where no file of the pack's
/// can be.
static __always_inline bool kernels_own(__u64 magic)
{
	switch (magic) {
	case 0x9fa0: // proc
	case 0x62656572: // sysfs
	case 0x63677270: // cgroup2
	case 0x27e0eb: // cgroup
	case 0x1cd1: // devpts
	case 0x64626720: // debugfs
	case 0x74726163: // tracefs
	case 0x73636673: // securityfs
	case 0xcafe4a11: // bpf
	case 0x6e736673: // nsfs
	case 0x50495045: // pipefs
	case 0x534f434b: // sockfs
	case 0x09041934: // anon inodes
	case 0x42494e4d: // binfmt_misc
	case 0x19800202: // mqueue
	case 0x958458f6: // hugetlbfs
	case 0x6165676c: // pstore
	case 0x65735543: // fuse's control filesystem (not fuse itself, which holds files)
	case 0x62656570: // configfs
	case 0xf97cff8c: // selinuxfs
		return true;
	}
	return false;
}

/// The path of `dentry` on the mount `vfsmnt`, as the process that opened
/// it would name it from the root of its mount namespace, written to the
/// end of the first half of `pb`. Returns the path's length, and where it
/// starts in `*at`.
static __always_inline __u32 path_of(struct dentry *dentry, struct vfsmount *vfsmnt, struct ts_pathbuf *pb,
				     __u32 *at, __u32 *flags)
{
	struct mount *mnt = (void *)vfsmnt - bpf_core_field_offset(struct mount, mnt);
	struct mount *above = BPF_CORE_READ(mnt, mnt_parent);
	struct dentry *root, *parent;
	const unsigned char *name;
	__u32 off = PATH_BYTES;
	__u32 len, to;
	int i;

	for (i = 0; i < PATH_NAMES; i++) {
		root = BPF_CORE_READ(vfsmnt, mnt_root);
		parent = BPF_CORE_READ(dentry, d_parent);
		if (dentry == root) {
			if (mnt == above)
				break; // the root of everything
			// the root of a mount: on from where it is mounted
			dentry = BPF_CORE_READ(mnt, mnt_mountpoint);
			mnt = above;
			above = BPF_CORE_READ(mnt, mnt_parent);
			vfsmnt = (void *)mnt + bpf_core_field_offset(struct mount, mnt);
			continue;
		}
		len = BPF_CORE_READ(dentry, d_name.len);
		name = BPF_CORE_READ(dentry, d_name.name);
		if (len == 0 || len + 1 > off) {
			*flags |= F_CUT;
			break;
		}
		if (dentry == parent) {
			// in no directory: its own name, with no slash before it
			off -= len;
			to = off & PATH_MASK;
			bpf_probe_read_kernel(&pb->b[to], len & PATH_MASK, name);
			*flags |= F_DETACHED;
			break;
		}
		off -= len + 1;
		to = off & PATH_MASK;
		pb->b[to] = '/';
		bpf_probe_read_kernel(&pb->b[(to + 1) & PATH_MASK], len & PATH_MASK, name);
		dentry = parent;
	}
	if (i == PATH_NAMES)
		*flags |= F_CUT;
	if (off == PATH_BYTES) {
		off = PATH_BYTES - 1;
		pb->b[off] = '/';
	}
	*at = off;
	return PATH_BYTES - off;
}

/// The path of `dentry` within its own filesystem, from that filesystem's
/// root and through no mount, written as [`path_of`] writes one. A bind
/// mount gives a file another name in the namespace it is made in, and
/// none here.
static __always_inline __u32 sb_path_of(struct dentry *dentry, struct ts_pathbuf *pb, __u32 *at)
{
	struct dentry *parent;
	const unsigned char *name;
	__u32 off = PATH_BYTES;
	__u32 len, to;
	int i;

	for (i = 0; i < PATH_NAMES; i++) {
		parent = BPF_CORE_READ(dentry, d_parent);
		if (dentry == parent)
			break;
		len = BPF_CORE_READ(dentry, d_name.len);
		name = BPF_CORE_READ(dentry, d_name.name);
		if (len == 0 || len + 1 > off)
			break;
		off -= len + 1;
		to = off & PATH_MASK;
		pb->b[to] = '/';
		bpf_probe_read_kernel(&pb->b[(to + 1) & PATH_MASK], len & PATH_MASK, name);
		dentry = parent;
	}
	if (off == PATH_BYTES) {
		off = PATH_BYTES - 1;
		pb->b[off] = '/';
	}
	*at = off;
	return PATH_BYTES - off;
}

/// A region of the process's memory (its arguments, its environment) into
/// `to`, which has room for BLOB_BYTES: whole, or its start and its end.
/// Returns how many bytes were written.
static __always_inline __u32 blob(char *to, unsigned long start, unsigned long end, __u32 *len, __u32 *head,
				  __u32 *tail, __u32 *flags, __u32 unread)
{
	__u64 n = end - start;

	*len = 0;
	*head = 0;
	*tail = 0;
	if (end <= start)
		return 0;
	*len = n > 0xffffffffULL ? 0xffffffff : (__u32)n;
	if (n <= BLOB_BYTES) {
		if (bpf_probe_read_user(to, n, (void *)start) < 0) {
			*flags |= unread;
			return 0;
		}
		*head = n;
		return n;
	}
	if (bpf_probe_read_user(to, BLOB_HEAD, (void *)start) < 0 ||
	    bpf_probe_read_user(to + BLOB_HEAD, BLOB_TAIL, (void *)(end - BLOB_TAIL)) < 0) {
		*flags |= unread;
		return 0;
	}
	*head = BLOB_HEAD;
	*tail = BLOB_TAIL;
	return BLOB_BYTES;
}

// MARK: processes

SEC("tp_btf/sched_process_fork")
int BPF_PROG(on_fork, struct task_struct *parent, struct task_struct *child)
{
	struct ts_proc_event *e;

	// a thread is no process
	if (BPF_CORE_READ(child, pid) != BPF_CORE_READ(child, tgid))
		return 0;
	if (BPF_CORE_READ(child, flags) & PF_KTHREAD)
		return 0;
	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		lost(K_FORK);
		return 0;
	}
	fill_hdr(&e->h, K_FORK, parent);
	fill_task(&e->t, child);
	e->parent = BPF_CORE_READ(parent, tgid);
	e->code = 0;
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tp_btf/sched_process_exit")
int BPF_PROG(on_exit, struct task_struct *task)
{
	struct ts_proc_event *e;

	// the process ends when its last thread does, whichever that is: its
	// first may go (`pthread_exit`) while the others work on
	if (BPF_CORE_READ(task, signal, live.counter) != 0)
		return 0;
	if (BPF_CORE_READ(task, flags) & PF_KTHREAD)
		return 0;
	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		lost(K_EXIT);
		return 0;
	}
	fill_hdr(&e->h, K_EXIT, task);
	fill_task(&e->t, task);
	e->parent = e->t.ppid;
	e->code = BPF_CORE_READ(task, exit_code);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tp_btf/sched_process_exec")
int BPF_PROG(on_exec, struct task_struct *task, pid_t old_pid, struct linux_binprm *bprm)
{
	struct ts_exec_scratch *s = slot(&exec_buf);
	struct ts_exec_event *e;
	struct mm_struct *mm;
	struct file *exe;
	struct inode *inode;
	struct path where;
	const char *filename, *interp;
	__u32 pos = 0, at = 0, len;
	long n;

	if (!s)
		return 0;
	e = &s->e;
	fill_hdr(&e->h, K_EXEC, task);
	fill_task(&e->t, task);
	e->flags = 0;
	e->exe_sb_len = 0;

	// the program
	mm = BPF_CORE_READ(task, mm);
	exe = BPF_CORE_READ(mm, exe_file);
	inode = BPF_CORE_READ(exe, f_inode);
	e->exe_mode = BPF_CORE_READ(inode, i_mode);
	e->exe_uid = BPF_CORE_READ(inode, i_uid.val);
	e->exe_gid = BPF_CORE_READ(inode, i_gid.val);
	e->exe_ino = BPF_CORE_READ(inode, i_ino);
	e->exe_dev = BPF_CORE_READ(inode, i_sb, s_dev);
	e->exe_magic = BPF_CORE_READ(inode, i_sb, s_magic);
	where = BPF_CORE_READ(exe, f_path);
	len = path_of(where.dentry, where.mnt, &s->pb, &at, &e->flags);
	bpf_probe_read_kernel(&e->data[pos], len & PATH_MASK, &s->pb.b[at & PATH_MASK]);
	e->exe_len = len & PATH_MASK;
	pos += len & PATH_MASK;
	// In another mount namespace that path is the namespace's, and what
	// is mounted there is its own business: where the file is in its
	// filesystem says whether it is this machine's program.
	if (e->h.mntns && e->h.mntns != host_mntns) {
		len = sb_path_of(where.dentry, &s->pb, &at);
		bpf_probe_read_kernel(&e->data[pos], len & PATH_MASK, &s->pb.b[at & PATH_MASK]);
		e->exe_sb_len = len & PATH_MASK;
		pos += len & PATH_MASK;
	}

	// where it was started
	where = BPF_CORE_READ(task, fs, pwd);
	len = path_of(where.dentry, where.mnt, &s->pb, &at, &e->flags);
	bpf_probe_read_kernel(&e->data[pos], len & PATH_MASK, &s->pb.b[at & PATH_MASK]);
	e->cwd_len = len & PATH_MASK;
	pos += len & PATH_MASK;

	// the name the kernel was given: of a `#!` file, the script
	filename = BPF_CORE_READ(bprm, filename);
	interp = BPF_CORE_READ(bprm, interp);
	if (filename != interp)
		e->flags |= F_SCRIPT;
	n = bpf_probe_read_kernel_str(&e->data[pos], PATH_BYTES, filename);
	len = n > 0 ? (n - 1) & PATH_MASK : 0;
	e->file_len = len;
	pos += len;

	// what it was told, and what it was started with
	pos += blob(&e->data[pos], BPF_CORE_READ(mm, arg_start), BPF_CORE_READ(mm, arg_end), &e->args_len,
		    &e->args_head, &e->args_tail, &e->flags, F_ARGS_UNREAD);
	pos += blob(&e->data[pos], BPF_CORE_READ(mm, env_start), BPF_CORE_READ(mm, env_end), &e->env_len,
		    &e->env_head, &e->env_tail, &e->flags, F_ENV_UNREAD);

	if (pos > EXEC_DATA)
		pos = EXEC_DATA;
	if (bpf_ringbuf_output(&events, e, __builtin_offsetof(struct ts_exec_event, data) + pos, 0) < 0)
		lost(K_EXEC);
	return 0;
}

// MARK: files

/// The record of `kind` for the file `dentry` on `vfsmnt`, with its path,
/// sent. `second` is a path or a string that goes after it, `second_len`
/// long, in the second half of the record's data.
static __always_inline void file_out(struct ts_file_scratch *s, __u32 kind, struct task_struct *task,
				     struct dentry *dentry, struct vfsmount *vfsmnt, __u32 fflag, __u32 flags)
{
	struct ts_file_event *e = &s->e;
	struct inode *inode = BPF_CORE_READ(dentry, d_inode);
	__u32 at = 0, len;

	fill_hdr(&e->h, kind, task);
	e->fflag = fflag;
	e->flags = flags;
	e->mode = 0;
	e->ino = 0;
	if (inode) {
		e->mode = BPF_CORE_READ(inode, i_mode);
		e->ino = BPF_CORE_READ(inode, i_ino);
	}
	e->magic = BPF_CORE_READ(dentry, d_sb, s_magic);
	len = path_of(dentry, vfsmnt, &s->pb, &at, &e->flags);
	bpf_probe_read_kernel(&e->data[0], len & PATH_MASK, &s->pb.b[at & PATH_MASK]);
	e->path_len = len & PATH_MASK;
	e->path2_len = 0;
	e->sb_len = 0;
	e->dev = BPF_CORE_READ(dentry, d_sb, s_dev);
	if (e->h.mntns && e->h.mntns != host_mntns) {
		len = sb_path_of(dentry, &s->pb, &at);
		bpf_probe_read_kernel(&e->data[2 * PATH_BYTES], len & PATH_MASK, &s->pb.b[at & PATH_MASK]);
		e->sb_len = len & PATH_MASK;
	}
}

static __always_inline void file_send(struct ts_file_scratch *s, __u32 kind)
{
	struct ts_file_event *e = &s->e;
	__u32 size = (e->path_len & PATH_MASK) + (e->path2_len & PATH_MASK);

	// the place in the filesystem is after both paths' room
	if (e->sb_len)
		size = 2 * PATH_BYTES + (e->sb_len & PATH_MASK);

	if (bpf_ringbuf_output(&events, e, __builtin_offsetof(struct ts_file_event, data) + size, 0) < 0)
		lost(kind);
}

static __always_inline void state_of(struct inode *inode, struct ts_opened *o)
{
	if (bpf_core_field_exists(((struct inode___611 *)inode)->i_ctime_sec)) {
		o->ctime_sec = BPF_CORE_READ((struct inode___611 *)inode, i_ctime_sec);
		o->ctime_nsec = BPF_CORE_READ((struct inode___611 *)inode, i_ctime_nsec);
	} else if (bpf_core_field_exists(((struct inode___66 *)inode)->__i_ctime)) {
		o->ctime_sec = BPF_CORE_READ((struct inode___66 *)inode, __i_ctime.tv_sec);
		o->ctime_nsec = BPF_CORE_READ((struct inode___66 *)inode, __i_ctime.tv_nsec);
	} else {
		o->ctime_sec = BPF_CORE_READ((struct inode___old *)inode, i_ctime.tv_sec);
		o->ctime_nsec = BPF_CORE_READ((struct inode___old *)inode, i_ctime.tv_nsec);
	}
	o->ctime_nsec &= CTIME_NSEC_MASK;
	o->size = BPF_CORE_READ(inode, i_size);
	o->ino = BPF_CORE_READ(inode, i_ino);
}

SEC("fentry/security_file_open")
int BPF_PROG(on_open, struct file *file)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	__u32 pid = bpf_get_current_pid_tgid() >> 32;
	struct ts_file_scratch *s;
	struct inode *inode;
	struct path where;
	__u32 mode, fmode;
	__u64 key;

	if (unwatched(task, pid))
		return 0;
	inode = BPF_CORE_READ(file, f_inode);
	mode = BPF_CORE_READ(inode, i_mode);
	if ((mode & S_IFMT) != S_IFREG && (mode & S_IFMT) != S_IFDIR)
		return 0;
	if (kernels_own(BPF_CORE_READ(inode, i_sb, s_magic)))
		return 0;
	fmode = BPF_CORE_READ(file, f_mode);

	// what it is now, for the close to compare
	if ((fmode & FMODE_WRITE) && (mode & S_IFMT) == S_IFREG) {
		struct ts_opened o = {};

		state_of(inode, &o);
		key = (__u64)file;
		bpf_map_update_elem(&writing, &key, &o, BPF_ANY);
	}

	s = slot(&open_buf);
	if (!s)
		return 0;
	where = BPF_CORE_READ(file, f_path);
	file_out(s, K_OPEN, task, where.dentry, where.mnt, fmode & (FMODE_READ | FMODE_WRITE),
		 fmode & FMODE_CREATED ? F_CREATED : 0);
	file_send(s, K_OPEN);
	return 0;
}

// A file is being closed: if it was opened for writing and is not as it
// was then, that is a write.
static __always_inline void closed(struct file *file, void *buf)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	struct ts_file_scratch *s;
	struct ts_opened *was, now = {};
	struct inode *inode;
	struct path where;
	__u64 key = (__u64)file;

	was = bpf_map_lookup_elem(&writing, &key);
	if (!was)
		return;
	inode = BPF_CORE_READ(file, f_inode);
	state_of(inode, &now);
	// another file at the address of one whose last close was not seen
	if (now.ino != was->ino) {
		bpf_map_delete_elem(&writing, &key);
		return;
	}
	// As it was: nothing was written through it yet. It is kept, since
	// this may be one descriptor of several (a shell opens a file, makes
	// it its command's output and closes the first), and the write comes
	// through another. What is never closed changed is let go by the map,
	// which holds the latest.
	if (now.ctime_sec == was->ctime_sec && now.ctime_nsec == was->ctime_nsec && now.size == was->size)
		return;
	// changed: said once, and from here on compared with what it is now
	bpf_map_update_elem(&writing, &key, &now, BPF_EXIST);

	s = slot(buf);
	if (!s)
		return;
	where = BPF_CORE_READ(file, f_path);
	file_out(s, K_CLOSE, task, where.dentry, where.mnt, FMODE_WRITE, 0);
	file_send(s, K_CLOSE);
}

// Every close but close(2)'s own: a descriptor replaced (dup2), closed in a
// range or as a program starts, and all that are open when a process ends.
SEC("fentry/filp_close")
int BPF_PROG(on_close, struct file *file)
{
	closed(file, &close_buf);
	return 0;
}

// close(2) itself, which since Linux 6.6 does not go through filp_close:
// the file is looked up by its number as the call begins. On a kernel where
// it does, the close after this one finds the file as this one left it and
// says nothing more.
SEC("tracepoint/syscalls/sys_enter_close")
int on_sys_close(struct trace_event_raw_sys_enter *ctx)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	__u32 fd = (__u32)BPF_CORE_READ(ctx, args[0]);
	struct fdtable *table = BPF_CORE_READ(task, files, fdt);
	struct file **open, *file = NULL;

	if (!table || fd >= BPF_CORE_READ(table, max_fds))
		return 0;
	open = BPF_CORE_READ(table, fd);
	if (bpf_probe_read_kernel(&file, sizeof(file), &open[fd]) < 0 || !file)
		return 0;
	closed(file, &sysclose_buf);
	return 0;
}

SEC("fentry/security_path_unlink")
int BPF_PROG(on_unlink, const struct path *dir, struct dentry *dentry)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	__u32 pid = bpf_get_current_pid_tgid() >> 32;
	struct ts_file_scratch *s;

	if (unwatched(task, pid))
		return 0;
	if (kernels_own(BPF_CORE_READ(dentry, d_sb, s_magic)))
		return 0;
	s = slot(&unlink_buf);
	if (!s)
		return 0;
	file_out(s, K_UNLINK, task, dentry, BPF_CORE_READ(dir, mnt), 0, 0);
	file_send(s, K_UNLINK);
	return 0;
}

SEC("fentry/security_path_rename")
int BPF_PROG(on_rename, const struct path *old_dir, struct dentry *old_dentry, const struct path *new_dir,
	     struct dentry *new_dentry)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	__u32 pid = bpf_get_current_pid_tgid() >> 32;
	struct ts_file_scratch *s;
	struct ts_file_event *e;
	__u32 at = 0, len, first, ignored = 0;

	if (unwatched(task, pid))
		return 0;
	if (kernels_own(BPF_CORE_READ(old_dentry, d_sb, s_magic)))
		return 0;
	s = slot(&rename_buf);
	if (!s)
		return 0;
	e = &s->e;
	file_out(s, K_RENAME, task, old_dentry, BPF_CORE_READ(old_dir, mnt), 0,
		 BPF_CORE_READ(new_dentry, d_inode) ? F_EXISTING : 0);
	first = e->path_len & PATH_MASK;
	len = path_of(new_dentry, BPF_CORE_READ(new_dir, mnt), &s->pb, &at, &ignored);
	bpf_probe_read_kernel(&e->data[first], len & PATH_MASK, &s->pb.b[at & PATH_MASK]);
	e->path2_len = len & PATH_MASK;
	file_send(s, K_RENAME);
	return 0;
}

SEC("fentry/security_path_symlink")
int BPF_PROG(on_symlink, const struct path *dir, struct dentry *dentry, const char *target)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	__u32 pid = bpf_get_current_pid_tgid() >> 32;
	struct ts_file_scratch *s;
	struct ts_file_event *e;
	__u32 first;
	long n;

	if (unwatched(task, pid))
		return 0;
	if (kernels_own(BPF_CORE_READ(dentry, d_sb, s_magic)))
		return 0;
	s = slot(&symlink_buf);
	if (!s)
		return 0;
	e = &s->e;
	file_out(s, K_SYMLINK, task, dentry, BPF_CORE_READ(dir, mnt), 0, 0);
	first = e->path_len & PATH_MASK;
	n = bpf_probe_read_kernel_str(&e->data[first], PATH_BYTES, target);
	e->path2_len = n > 0 ? (n - 1) & PATH_MASK : 0;
	file_send(s, K_SYMLINK);
	return 0;
}

// Another name for a file (a hard link): the file is then read, written and
// run by a path no rule of the pack names, and a file put where one runs on
// its own was never written there.
SEC("fentry/security_path_link")
int BPF_PROG(on_link, struct dentry *old_dentry, const struct path *new_dir, struct dentry *new_dentry)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	__u32 pid = bpf_get_current_pid_tgid() >> 32;
	struct ts_file_scratch *s;
	struct ts_file_event *e;
	struct vfsmount *vfsmnt;
	__u32 at = 0, len, first, ignored = 0;

	if (unwatched(task, pid))
		return 0;
	if (kernels_own(BPF_CORE_READ(old_dentry, d_sb, s_magic)))
		return 0;
	s = slot(&link_buf);
	if (!s)
		return 0;
	e = &s->e;
	// a link is within one mount, so the old name is on the new one's
	vfsmnt = BPF_CORE_READ(new_dir, mnt);
	file_out(s, K_LINK, task, new_dentry, vfsmnt, 0, 0);
	first = e->path_len & PATH_MASK;
	len = path_of(old_dentry, vfsmnt, &s->pb, &at, &ignored);
	bpf_probe_read_kernel(&e->data[first], len & PATH_MASK, &s->pb.b[at & PATH_MASK]);
	e->path2_len = len & PATH_MASK;
	file_send(s, K_LINK);
	return 0;
}

// A file cut short by its path (`truncate`), which opens nothing.
SEC("fentry/security_path_truncate")
int BPF_PROG(on_truncate, const struct path *path)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	__u32 pid = bpf_get_current_pid_tgid() >> 32;
	struct ts_file_scratch *s;
	struct dentry *dentry;

	if (unwatched(task, pid))
		return 0;
	dentry = BPF_CORE_READ(path, dentry);
	if (kernels_own(BPF_CORE_READ(dentry, d_sb, s_magic)))
		return 0;
	s = slot(&truncate_buf);
	if (!s)
		return 0;
	file_out(s, K_TRUNCATE, task, dentry, BPF_CORE_READ(path, mnt), FMODE_WRITE, 0);
	file_send(s, K_TRUNCATE);
	return 0;
}

// MARK: network

SEC("fentry/tcp_connect")
int BPF_PROG(on_tcp_connect, struct sock *sk)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	__u32 pid = bpf_get_current_pid_tgid() >> 32;
	struct ts_conn_event *e;
	__u16 family;

	if (unwatched(task, pid))
		return 0;
	family = BPF_CORE_READ(sk, __sk_common.skc_family);
	if (family != AF_INET && family != AF_INET6)
		return 0;
	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		lost(K_CONNECT);
		return 0;
	}
	fill_hdr(&e->h, K_CONNECT, task);
	e->family = family;
	e->proto = IPPROTO_TCP;
	e->dport = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
	e->sport = BPF_CORE_READ(sk, __sk_common.skc_num);
	__builtin_memset(e->daddr, 0, sizeof(e->daddr));
	__builtin_memset(e->saddr, 0, sizeof(e->saddr));
	if (family == AF_INET) {
		__u32 to = BPF_CORE_READ(sk, __sk_common.skc_daddr);
		__u32 from = BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr);

		__builtin_memcpy(e->daddr, &to, sizeof(to));
		__builtin_memcpy(e->saddr, &from, sizeof(from));
	} else {
		struct in6_addr to = BPF_CORE_READ(sk, __sk_common.skc_v6_daddr);
		struct in6_addr from = BPF_CORE_READ(sk, __sk_common.skc_v6_rcv_saddr);

		__builtin_memcpy(e->daddr, &to, sizeof(to));
		__builtin_memcpy(e->saddr, &from, sizeof(from));
	}
	bpf_ringbuf_submit(e, 0);
	return 0;
}

// A DNS answer as it arrives, for the name a connection's address was asked
// for by: UDP from port 53, to any process on the machine, its own
// resolver's answers to it on the loopback among them. The reader keeps
// which name each address answered (dns.rs). Every packet is let through:
// this program reads, and decides nothing.
SEC("cgroup_skb/ingress")
int on_ingress(struct __sk_buff *skb)
{
	struct ts_dns_event *e;
	__u8 first = 0, proto = 0;
	__be16 from = 0;
	__u32 udp, at, len;

	if (bpf_skb_load_bytes(skb, 0, &first, 1) < 0)
		return 1;
	if ((first >> 4) == 4) {
		udp = (first & 0xf) * 4;
		if (bpf_skb_load_bytes(skb, 9, &proto, 1) < 0)
			return 1;
	} else if ((first >> 4) == 6) {
		// an answer behind an extension header is not read
		udp = 40;
		if (bpf_skb_load_bytes(skb, 6, &proto, 1) < 0)
			return 1;
	} else {
		return 1;
	}
	if (proto != IPPROTO_UDP)
		return 1;
	if (bpf_skb_load_bytes(skb, udp, &from, 2) < 0 || from != bpf_htons(53))
		return 1;
	at = udp + 8;
	if (skb->len <= at)
		return 1;
	// one byte at least, and no more than there is room for: said so that
	// the kernel's check can follow it
	len = skb->len - at - 1;
	if (len > DNS_BYTES - 1)
		len = DNS_BYTES - 1;
	barrier_var(len);
	len &= DNS_BYTES - 1;
	len += 1;
	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		lost(K_DNS);
		return 1;
	}
	e->h.ts = bpf_ktime_get_boot_ns();
	e->h.kind = K_DNS;
	e->h.pid = 0;
	e->h.tid = 0;
	e->h.euid = 0;
	e->h.mntns = 0;
	e->h.pad = 0;
	e->len = len;
	e->pad = 0;
	if (bpf_skb_load_bytes(skb, at, e->data, len) < 0) {
		bpf_ringbuf_discard(e, 0);
		return 1;
	}
	bpf_ringbuf_submit(e, 0);
	return 1;
}
