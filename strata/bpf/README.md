# Strata eBPF — bytecode 源码

这里是 Strata 的 eBPF 程序源码。**重新编译只在你改 BPF C 源码时需要,普通用户用预编译的 `.bpf.o` 即可。**

## 编译

```bash
# 一次性装编译工具链 (与 Strata 运行时无关)
sudo apt install -y clang llvm libbpf-dev linux-headers-$(uname -r) bpftool

# 编译 → 产物落在 ../internal/collector/ebpf/bytecode/
make
```

产物 `.bpf.o` 已 `llvm-strip` 精简(去 BTF debug)。

## 设计取舍

| 取舍 | 选择 | 为什么 |
|---|---|---|
| CO-RE vs 硬编码 | **硬编码 tracepoint layout** | tracepoint ctx 内核稳定,CO-RE 解析复杂度高出 5× |
| 老 map_def vs BTF maps | **老 `struct bpf_map_def`** | 自写 loader 解析容易;ringbuf 用 5 字段 def 已够 |
| ringbuf vs perf buffer | **BPF ringbuf** | 内核 ≥5.8 标准做法,无 per-CPU 排序问题,user-space 简单 |
| 内核版本 | **≥5.8** | ringbuf 要求;低于此用户应跑 `strata collect` 的 L2 易失态 |

## 程序清单

| .bpf.c | 钩点 | 投递事件 |
|---|---|---|
| `trace_exec.bpf.c` | `tracepoint/syscalls/sys_enter_execve` | `exec_event` (pid/tgid/uid/comm/filename) |
| `trace_net.bpf.c` | `tracepoint/syscalls/sys_enter_connect` | `net_event` (op=CONNECT, family/dport/daddr) |
| | `tracepoint/syscalls/sys_enter_accept4` | `net_event` (op=ACCEPT, addr 留空 v2 补) |
| | `tracepoint/syscalls/sys_enter_accept` | 同 accept4 (兼容老程序) |

## ABI 锁定

`common.h` 是 BPF 端与 Go 端的事件 ABI 单一真相源。**改一边必须同步改另一边:**

- BPF 端: `bpf/common.h` struct 字段顺序 / 大小 / pad
- Go 端: `internal/collector/ebpf/events.go` 镜像 + binary.LittleEndian 解析

不一致会导致 user-space 解析出错位字段(BPF 验证器只查内核侧)。
