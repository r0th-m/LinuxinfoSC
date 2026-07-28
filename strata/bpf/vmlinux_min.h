// Strata eBPF — minimal kernel types (避免拉整个 vmlinux.h, 数 MB)
//
// 只声明本项目 BPF 程序实际用到的 struct / 字段
// 字段 offset 在 Linux 5.x/6.x 稳定; 5.4 之前可能要调整

#ifndef STRATA_VMLINUX_MIN_H
#define STRATA_VMLINUX_MIN_H

typedef signed char        __s8;
typedef unsigned char      __u8;
typedef signed short       __s16;
typedef unsigned short     __u16;
typedef signed int         __s32;
typedef unsigned int       __u32;
typedef signed long long   __s64;
typedef unsigned long long __u64;

typedef __u8  u8;
typedef __u16 u16;
typedef __u32 u32;
typedef __u64 u64;
typedef __s32 s32;

typedef __u32 pid_t;
typedef __u32 uid_t;
typedef __u32 gid_t;
typedef _Bool bool;

#define true  1
#define false 0
#define NULL ((void *)0)

// -nostdinc 下没有 linux/compiler.h, 自己补
#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif

// tracepoint context: 所有 syscall enter tracepoint 的统一 layout
// /sys/kernel/debug/tracing/events/syscalls/sys_enter_*/format 可查
struct trace_event_raw_sys_enter {
    __u16 common_type;
    __u8  common_flags;
    __u8  common_preempt_count;
    __s32 common_pid;
    __s32 __syscall_nr;
    __u64 args[6];                   // execve: [0]=filename, [1]=argv, [2]=envp
                                     // connect: [0]=fd, [1]=sockaddr*, [2]=addrlen
};

// 最小 task_struct (只声明本项目读 ppid 用到的字段路径)
// real_parent->tgid; 注意 ppid 用 real_parent 不用 parent
struct task_struct {
    int    _stuff[1024];             // 占位; 不会真用 offset, 全通过 BPF_CORE_READ
};

// sockaddr 与 IPv4/v6
struct sockaddr {
    __u16 sa_family;
    char  sa_data[14];
};

struct sockaddr_in {
    __u16 sin_family;
    __u16 sin_port;                  // network byte order
    __u32 sin_addr;                  // network byte order
    __u8  sin_zero[8];
};

struct sockaddr_in6 {
    __u16 sin6_family;
    __u16 sin6_port;
    __u32 sin6_flowinfo;
    __u8  sin6_addr[16];
    __u32 sin6_scope_id;
};

#endif // STRATA_VMLINUX_MIN_H
