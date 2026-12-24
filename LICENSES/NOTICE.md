# Third-Party Notices / 第三方声明

LinuxInfoSC 主体以 MIT 许可证发布（见上级目录 `LICENSE`）。

## 1. 不捆绑外部 GPL 二进制组件

- 本发布包**不包含、不内嵌、不分发** BusyBox、libbpf、SystemTap 或自研 Linux 内核模块（`.ko`）。
- `trace` 子命令的内核态观测使用 Linux 内核自带的标准接口：
  - tracefs tracepoint 虚拟文件（内核标准 ABI）；
  - `AF_PACKET` socket 的 classic BPF（cBPF）过滤（由程序运行时以 11 条经典 BPF 指令字构造并经 `setsockopt(SO_ATTACH_FILTER)` 交给内核，不含任何第三方库源码或二进制字节码）。
- 目标机采集主流程 `collect` 完全在纯 Rust 用户态代码中通过系统调用和读取 `/proc`、`/sys`、netlink 完成，不动态加载任何第三方共享库（静态 musl 链接）。

## 2. 编译期静态链接的 Rust crates

通过 Cargo 静态链接进 `linuxinfosc` 的主要 Rust 开源库（各自许可证文本可在 crates.io 或对应源码仓库查看）：

| Crate | 许可证 |
|---|---|
| `serde` / `serde_derive` / `serde_json` | MIT 或 Apache-2.0 双许可 |
| `libc` | MIT 或 Apache-2.0 双许可 |
| `flate2`（`rust_backend` 纯 Rust miniz_oxide 后端，无 zlib C 代码） | MIT 或 Apache-2.0 双许可 |
| `ed25519-dalek` 及其依赖（`curve25519-dalek`、`sha2`、`digest` 等） | BSD-3-Clause / MIT / Apache-2.0（按各 crate 声明） |
| `getrandom` | MIT 或 Apache-2.0 双许可 |

本工程内的 Berkeley DB Hash 页解析器、SQLite 3 B-tree 只读解析器、RPM header 解析器均为本项目独立编写的纯 Rust 代码，仅按公开文件格式规范解析，不静态链接 libdb 或 libsqlite3。
