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

## 4. Microsoft Autoruns for Linux（持久化静态解析设计参考与局部逻辑改写）

本工程部分持久化与自启动静态解析逻辑（如 systemd drop-in 目录优先级链、udev 规则优先级与指令解析、`ld.so.conf` 递归 `include` 展开思路、XDG `Hidden` 覆盖语义、`run-parts` 过滤约定等）参考/改写自 **Microsoft Autoruns for Linux**。本工程并未打包、链接或分发其二进制或依赖树，核心采集架构（零外部命令、proc/netlink 多源对账、Zip64/custody 证据契约等）仍为本工程独立实现。

```text
MIT License

Copyright (c) Microsoft Corporation.

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

本产品与 Microsoft 无隶属、赞助或背书关系；未使用其商标或产品名称作为本工具名称。
