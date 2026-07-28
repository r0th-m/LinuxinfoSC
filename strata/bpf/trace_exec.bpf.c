// Strata eBPF — execve 持久化追踪
//
// 设计:
//   - 钩 tracepoint/syscalls/sys_enter_execve (跨内核稳定, 不走 kprobe)
//   - BPF ringbuf 投递事件 (内核 ≥5.8, Strata 已声明此基线)
//   - 不依赖 CO-RE: tracepoint ctx layout 内核稳定, struct field offset 硬编码
//   - legacy bpf_map_def 风格 (libbpf 仍兼容, 自写 loader 解析容易)
//
// SPDX: GPL-2.0 (BPF 程序必须 GPL 许可才能调用 GPL helper)

#include "vmlinux_min.h"
#include "common.h"

// BPF helper 函数号 — 从 <linux/bpf.h> 抄, 避免拉整个头
static __u64 (*bpf_ktime_get_ns)(void) = (void *)5;
static __u64 (*bpf_get_current_pid_tgid)(void) = (void *)14;
static __u64 (*bpf_get_current_uid_gid)(void) = (void *)15;
static long  (*bpf_get_current_comm)(void *buf, __u32 size_of_buf) = (void *)16;
static long  (*bpf_probe_read_user_str)(void *dst, __u32 size, const void *unsafe_ptr) = (void *)114;
static void *(*bpf_ringbuf_reserve)(void *ringbuf, __u64 size, __u64 flags) = (void *)131;
static void  (*bpf_ringbuf_submit)(void *data, __u64 flags) = (void *)132;

// BPF map types
#define BPF_MAP_TYPE_RINGBUF 27

// legacy bpf_map_def 风格 - 我们自写的 loader 只解析此风格
struct bpf_map_def {
    unsigned int type;
    unsigned int key_size;
    unsigned int value_size;
    unsigned int max_entries;
    unsigned int map_flags;
};

// ringbuf 大小 1MB (必须 2 的幂; PAGE_SIZE 倍数)
#define RB_SIZE (1 << 20)

struct bpf_map_def events __attribute__((section("maps"), used)) = {
    .type        = BPF_MAP_TYPE_RINGBUF,
    .key_size    = 0,
    .value_size  = 0,
    .max_entries = RB_SIZE,
    .map_flags   = 0,
};

// SEC 宏
#define SEC(name) __attribute__((section(name), used))

SEC("tracepoint/syscalls/sys_enter_execve")
int strata_trace_execve(struct trace_event_raw_sys_enter *ctx) {
    struct exec_event *e;

    e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e)
        return 0;

    // zero 关键字段 (verifier 强制全字段初始化)
    e->evt_type = EVT_EXEC;
    __builtin_memset(e->_pad0, 0, sizeof(e->_pad0));
    e->_pad1 = 0;
    e->ppid = 0;                            // v1 不读 task_struct, 留 0; v2 接 BTF 后补

    e->ts_ns = bpf_ktime_get_ns();

    __u64 id = bpf_get_current_pid_tgid();
    e->pid  = (__u32)id;
    e->tgid = (__u32)(id >> 32);

    __u64 ug = bpf_get_current_uid_gid();
    e->uid = (__u32)ug;
    e->gid = (__u32)(ug >> 32);

    // 进程名 (TASK_COMM_LEN=16 含 \0)
    bpf_get_current_comm(&e->comm, sizeof(e->comm));

    // execve(2) 第一参数 filename = ctx->args[0]
    const char *filename = (const char *)ctx->args[0];
    long n = bpf_probe_read_user_str(&e->filename, sizeof(e->filename), filename);
    if (n < 0) {
        // 读不到也提交 — 留空字符串便于 user-space 看到 PID/comm
        e->filename[0] = '\0';
    }

    bpf_ringbuf_submit(e, 0);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
