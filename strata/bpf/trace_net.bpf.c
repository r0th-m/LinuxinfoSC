// Strata eBPF — connect / accept 网络追踪
//
// 设计:
//   - 钩 tracepoint/syscalls/sys_enter_connect (出向)
//   - 钩 tracepoint/syscalls/sys_enter_accept4 (入向; accept 在新内核走 accept4)
//   - sockaddr 从 user-space 读 (args[1] 是 user 指针)
//   - 只处理 IPv4/IPv6, AF_UNIX 丢弃
//
// 注意:
//   - tracepoint 的 args[N] layout 内核稳定, 不需要 CO-RE
//   - dport 在 sockaddr_in 是 BE, 这里转 host order 减 user-space 负担
//   - daddr 留原 BE; Go 端直接用 net.IPv4(b0,b1,b2,b3) 处理

#include "vmlinux_min.h"
#include "common.h"

static __u64 (*bpf_ktime_get_ns)(void) = (void *)5;
static __u64 (*bpf_get_current_pid_tgid)(void) = (void *)14;
static __u64 (*bpf_get_current_uid_gid)(void) = (void *)15;
static long  (*bpf_get_current_comm)(void *buf, __u32 size_of_buf) = (void *)16;
static long  (*bpf_probe_read_user)(void *dst, __u32 size, const void *unsafe_ptr) = (void *)112;
static void *(*bpf_ringbuf_reserve)(void *ringbuf, __u64 size, __u64 flags) = (void *)131;
static void  (*bpf_ringbuf_submit)(void *data, __u64 flags) = (void *)132;
static void  (*bpf_ringbuf_discard)(void *data, __u64 flags) = (void *)133;

#define BPF_MAP_TYPE_RINGBUF 27

struct bpf_map_def {
    unsigned int type;
    unsigned int key_size;
    unsigned int value_size;
    unsigned int max_entries;
    unsigned int map_flags;
};

#define RB_SIZE (1 << 20)

struct bpf_map_def events __attribute__((section("maps"), used)) = {
    .type        = BPF_MAP_TYPE_RINGBUF,
    .key_size    = 0,
    .value_size  = 0,
    .max_entries = RB_SIZE,
    .map_flags   = 0,
};

#define SEC(name) __attribute__((section(name), used))

// ─── 共用: 填充事件并提交 ───
// 返回 0 表示提交成功, -1 表示放弃(非 IPv4/v6, 或 user-space 不可读)
static __always_inline int
emit_net(__u8 op, const struct sockaddr *sa)
{
    if (!sa)
        return -1;

    __u16 family = 0;
    if (bpf_probe_read_user(&family, sizeof(family), &sa->sa_family) < 0)
        return -1;

    if (family != AF_INET && family != AF_INET6)
        return -1;

    struct net_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e)
        return -1;

    e->evt_type = EVT_NET;
    e->op       = op;
    e->family   = (__u8)family;
    e->_pad0    = 0;
    e->_pad1[0] = 0;
    e->_pad1[1] = 0;
    e->dport    = 0;
    __builtin_memset(&e->daddr, 0, sizeof(e->daddr));

    e->ts_ns = bpf_ktime_get_ns();

    __u64 id = bpf_get_current_pid_tgid();
    e->pid  = (__u32)id;
    e->tgid = (__u32)(id >> 32);

    __u64 ug = bpf_get_current_uid_gid();
    e->uid = (__u32)ug;
    e->gid = (__u32)(ug >> 32);

    bpf_get_current_comm(&e->comm, sizeof(e->comm));

    if (family == AF_INET) {
        struct sockaddr_in sin = {};
        if (bpf_probe_read_user(&sin, sizeof(sin), sa) < 0) {
            bpf_ringbuf_discard(e, 0);
            return -1;
        }
        // BE → host
        __u16 p = sin.sin_port;
        e->dport = (__u16)(((p & 0xff) << 8) | ((p >> 8) & 0xff));
        e->daddr.v4 = sin.sin_addr;        // 保持 BE, Go 端按字节序拼 net.IPv4
    } else {
        struct sockaddr_in6 sin6 = {};
        if (bpf_probe_read_user(&sin6, sizeof(sin6), sa) < 0) {
            bpf_ringbuf_discard(e, 0);
            return -1;
        }
        __u16 p = sin6.sin6_port;
        e->dport = (__u16)(((p & 0xff) << 8) | ((p >> 8) & 0xff));
        __builtin_memcpy(e->daddr.v6, sin6.sin6_addr, IPV6_LEN);
    }

    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_connect")
int strata_trace_connect(struct trace_event_raw_sys_enter *ctx) {
    // connect(int fd, const struct sockaddr *addr, socklen_t addrlen)
    // args[0]=fd, args[1]=addr, args[2]=addrlen
    const struct sockaddr *addr = (const struct sockaddr *)ctx->args[1];
    emit_net(NET_CONNECT, addr);
    return 0;
}

// accept4 是 accept 的现代化版本, 多数 libc 现在调 accept4
// 入向连接的"远端地址"是 args[1] (addr 输出参数), 但 sys_enter 时 addr 尚未填充
// 因此 v1 仅记录 accept 行为本身 (op + comm + pid), addr 留空
// v2 可加 sys_exit tracepoint 取 fd 后再 getsockname 提取
SEC("tracepoint/syscalls/sys_enter_accept4")
int strata_trace_accept4(struct trace_event_raw_sys_enter *ctx) {
    // 直接构造一个 accept 记录, 不填 addr (entry 时无效)
    struct net_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e)
        return 0;
    __builtin_memset(e, 0, sizeof(*e));
    e->evt_type = EVT_NET;
    e->op       = NET_ACCEPT;
    e->family   = 0;                    // unknown at entry
    e->ts_ns    = bpf_ktime_get_ns();
    __u64 id = bpf_get_current_pid_tgid();
    e->pid  = (__u32)id;
    e->tgid = (__u32)(id >> 32);
    __u64 ug = bpf_get_current_uid_gid();
    e->uid = (__u32)ug;
    e->gid = (__u32)(ug >> 32);
    bpf_get_current_comm(&e->comm, sizeof(e->comm));
    bpf_ringbuf_submit(e, 0);
    return 0;
}

// 老程序仍用 accept(2); 提供同样钩子
SEC("tracepoint/syscalls/sys_enter_accept")
int strata_trace_accept(struct trace_event_raw_sys_enter *ctx) {
    return strata_trace_accept4(ctx);
}

char LICENSE[] SEC("license") = "GPL";
