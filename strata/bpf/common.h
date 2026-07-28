// Strata eBPF — shared event ABI (BPF side <-> Go side)
//
// 严格规则:
//   - 结构体字节级对齐, Go 端用 binary.Read(LittleEndian) 镜像
//   - 不嵌入指针, 全是定长 POD; 字符串预留固定 buf
//   - 字段顺序与对齐 1:1 与 Go events.go 对齐, 不允许互改
//   - 32-bit 字段 4 字节对齐, 64-bit 字段 8 字节对齐, BPF 验证器要求

#ifndef STRATA_BPF_COMMON_H
#define STRATA_BPF_COMMON_H

#define TASK_COMM_LEN 16
#define MAX_FILENAME  256
#define MAX_ARGS_LEN  256
#define IPV6_LEN      16

// 事件类型 tag (放在 union 第一字节, Go 端按 tag 反序列化)
#define EVT_EXEC  1
#define EVT_NET   2

// 网络操作子类型
#define NET_CONNECT 1
#define NET_ACCEPT  2

// AF_INET=2 / AF_INET6=10 (Linux 不变常量)
#define AF_INET  2
#define AF_INET6 10

// ─── 进程执行事件 (execve tracepoint) ───
struct exec_event {
    __u8  evt_type;                  // EVT_EXEC
    __u8  _pad0[7];                  // 对齐到 8
    __u64 ts_ns;                     // ktime_get_ns
    __u32 pid;                       // 线程 id
    __u32 tgid;                      // 进程 id (POSIX getpid)
    __u32 ppid;                      // 父进程 (从 task_struct 读取)
    __u32 uid;
    __u32 gid;
    __u32 _pad1;                     // 对齐
    char  comm[TASK_COMM_LEN];       // 当前进程名
    char  filename[MAX_FILENAME];    // execve 第一参数 (可执行路径)
} __attribute__((packed));

// ─── 网络连接事件 (sys_enter_connect / sys_enter_accept) ───
struct net_event {
    __u8  evt_type;                  // EVT_NET
    __u8  op;                        // NET_CONNECT / NET_ACCEPT
    __u8  family;                    // AF_INET / AF_INET6
    __u8  _pad0;
    __u16 dport;                     // 目标端口 (host byte order, BPF 端已 ntohs)
    __u8  _pad1[2];
    __u64 ts_ns;
    __u32 pid, tgid, uid, gid;
    char  comm[TASK_COMM_LEN];
    union {
        __u32 v4;                    // AF_INET
        __u8  v6[IPV6_LEN];          // AF_INET6
    } daddr;
} __attribute__((packed));

#endif // STRATA_BPF_COMMON_H
