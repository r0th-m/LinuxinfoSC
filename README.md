# LinuxInfoSC — Linux 应急响应纯采集器（Rust 静态 musl 版）

> 只取不改，只呈不断。先易失后持久，证据优先，缺口零静默。

LinuxInfoSC 是与 **WinInfoSC（Rust 版）** 对齐的 Linux 应急响应采集工具：
在失陷或疑似失陷的 Linux 主机上**只采集原始取证痕迹与客观状态视图**，**不在目标机做威胁定性研判、不跑 YARA、不查杀清理**，同时输出人可读文本、机器可解析的 `manifest.jsonl` / `errors.jsonl` / `summary.json` 和与 Win 版同构的兼容五件套，严格档默认打包 **Zip64 + `custody.json`** 并支持深度哈希校验。

详细参数与 55 个采集器说明见 `USAGE.md`；可执行包与源码构建说明见下方「下载与防篡改校验」及第 5 节。

---

## 版本更新记录与特性说明

> **发布与留存规则**：自 `v0.2.0` 起，每次正式更新都会递增 `Cargo.toml` 版本号（二进制 `--version` 同步变化），并创建独立的 Git tag 与 GitHub Release（见 <https://github.com/r0th-m/LinuxinfoSC/releases>）。**不同版本的 Release 与 tag 一律保留，绝不删除旧版本、绝不覆盖旧附件或移动已发布 tag**，方便回溯与对比取证。

### v0.2.0（当前版本，对应 Release `v0.2.0`）

**更新主题：持久化与浏览器静态解析增强、离线根防逃逸修复、证据自身权限加固**（参考 MIT 许可的 Microsoft Autoruns for Linux 静态适配器语义，归属与许可全文见 `LICENSES/NOTICE.md`；保持零外部命令执行、纯采集不研判、55 个采集器 ID 不变、零新增第三方 crate 依赖）。

- **`persistence.systemd` 精度与覆盖面提升**：按 `principal` 区分系统与各用户作用域（修复同名 unit 跨作用域互相覆盖）；完整多级 drop-in 目录链（`service.d` → 前缀 `foo-.service.d` → 模板 `foo@.service.d` → `<unit>.d`）与同文件名跨目录覆盖、`/dev/null` mask 解析；补全 `~/.local/share/systemd/user`、`/usr/local/lib/systemd/user`、`/run/user/<uid>/systemd/user`；支持模板实例展开与 timer/socket/path/automount 间接触发关联；输出 `masked`、`applied_dropin_files`、命令 argv0 静态存在性/可执行位；新增 `mount_autofs_hooks.json`（`autofs` 程序映射、`fstab` `x-systemd.*`、挂载介质 `.autorun`/`.autoopen`）。
- **`persistence.kernel_hooks` 补齐加载器与 udev 全指令**：udev 覆盖全部 5 个规则目录并按优先级与 mask 过滤后输出 `udev_effective_actions.jsonl`（`RUN{program}`/`RUN{builtin}`/`IMPORT{program}`/`PROGRAM`/`WANTS` 与续行）；新增 `ld_so.conf`/`ld.so.conf.d` 递归 `include` glob 根内展开与防环（`ld_so_config_summary.json`）和 `/etc/alternatives` 软链目标清单（`alternatives_symlinks.json`）。
- **新增持久化钩子面（并入现有 ID）**：NetworkManager `dispatcher.d`（含子目录）、`if-up.d`/`if-down.d`、DHCP/PPP hooks 原样复制与元数据（并入 `persistence.init_openrc` 的 `network_hook_files.json`）；`cron` `run-parts` 候选脚本可执行位与 `.` 文件名约定标记（`cron_run_parts_jobs.json`）；XDG `Hidden=true` 同名覆盖关系与 `/usr/share/applications` `.desktop` `Exec=` / `--load-extension` 扫描（`xdg_autostart_effective.json`）。
- **`user.browser` 新增结构化集成清单 `user/browser_integrations.jsonl`**：Chromium `Preferences`/`Secure Preferences` 扩展设置、Firefox `extensions.json` 扩展状态、Firefox `pkcs11.txt` PKCS#11 原生模块路径、系统与用户 native-messaging 宿主 manifest（`path` 静态目标检查、`allowed_origins`）、企业策略 `ExtensionInstallForcelist`/`ExtensionSettings` 与外部扩展注册；补全各浏览器策略目录、Firefox 策略 JSON 与 `/usr/lib64/mozilla/native-messaging-hosts` 原样复制。
- **`--offline-root` 符号链接防逃逸修复**：新增 `rootfs.rs` 根内容纳模块，内核 ≥5.6 使用 `openat2(RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS)`，老内核（如 5.4）自动回退逐组件 `openat`+`O_NOFOLLOW` 并用深度栈将 `..` 钳制在逻辑根内；修复了旧版 `copy_one` 中 `canonicalize` 可能跟随绝对软链读到救援系统本机文件的缺陷（回退路径的 `..` 越界问题也在测试中一并修复）。
- **证据自身权限与写入安全**：证据目录统一 `0700`、证据文件统一 `0600`（含 `index.jsonl`/`index.efu` 和严格档同级 `.zip`、`.custody.json`），写入使用 `O_NOFOLLOW` 防符号链接覆盖；CSV 导出增加公式注入前缀转义（`.efu` 格式不变）。
- **测试情况**：测试扩充至 **43 项**，在 Ubuntu 24.04（内核 7.0）`openat2` 默认路径与强制用户态回退路径各跑一轮均 **43/43 全过**；全量 `strict --zip`（`collected=2897`、0 failed）与权限、离线根逃逸对抗验证通过；5.4 内核 VM 在打包验证时离线未重跑（诚实声明见第 6 节）。

### v0.1.0（初始 Rust 重构发布版，对应留存 Release `v0.1.0`）

- 首个 Rust 静态 musl 重构正式版：以零外部命令执行的静态 musl ELF（无 `PT_INTERP`、无 `DT_NEEDED`）替代旧 Bash / Go Strata 双轨主线；确立纯采集不研判、`--sensitive metadata-only|full` 选项、55 个采集器 ID 契约、worker 子进程默认隔离、统一 `manifest.jsonl`/`summary.json`/`errors.jsonl` 与 Zip64 + `custody.json` 保管链、`verify --deep` 与 Ed25519 签名、`trace`（tracefs + `AF_PACKET` cBPF）、L0 索引与 Everything `.efu` 导出、瘦启动器 + `LinuxInfoSC-Legacy.sh` bash 兜底三轨架构。
- 历史注记：`v0.1.0` 首次发布后曾有一次未递增版本号的同号更新，因此线上留存的 `v0.1.0` Release 附件对应的是首次同号更新后的实现（提交 `3a1bec49`）；自 `v0.2.0` 起严格执行版本递增与 Release 全留存。

---

## 为什么从 Bash / Go 双轨重构为 Rust

旧版 Linux 采集器有两条路线：纯 Bash 脚本（`LinuxSC.sh`）和 Go 写的深度扫描器（`Strata`）。现场实战暴露了几个核心矛盾：

1. **Bash 路线依赖目标机外部命令，抗不了命令劫持与命令缺失**：传统脚本靠调用 `ps`、`ss`、`netstat`、`lsof`、`ls`、`dpkg`、`rpm` 等命令采集。主机失陷后，攻击者常替换这些二进制或用 `LD_PRELOAD`、别名、`PATH` 注入篡改输出，rootkit 环境下“拿命令看到的系统”本身就可能不可信；而在最小化安装或精简容器里这些命令又常常缺失。
2. **Go Strata 是一个妥协**：Go 静态单文件解决了部分部署问题，但 Strata 把采集、离线 hunt、YARA 规则模块和威胁打分/triage 塞进了同一个工具——在失陷主机上跑重扫描既增加噪音和性能开销，又违背了应急响应现场“**只采集、不研判**、把定性留给干净分析端”的原则；维护上也与已 Rust 化的 WinInfoSC 架构分叉。

因此用 Rust 重做 Linux 主线，目标是把 WinInfoSC 已验证的架构原样对齐到 Linux：

- **零外部命令采集，绕过被劫持的用户态命令**：`collect` 主流程不执行任何外部命令（隔离 worker 也是 exec 程序自身 `__worker`），不经过 shell，不 `dlopen` 目标机共享库。进程、网络、挂载、套接字、模块、包基线、日志和持久化全部通过直接系统调用、`getdents64`、netlink（sock_diag / rtnetlink / audit）和自写纯 Rust 解析器（RPM BDB / SQLite rpmdb / dpkg status / utmp / SQLite 浏览器库只读解析等）完成。不捆绑 BusyBox——BusyBox 最终仍要调用系统 ABI、同样受内核态 rootkit 钩子和执行拦截影响，而纯 syscall 路线既不膨胀体积也不引入第三方二进制信任面。
- **纯静态 musl 单 ELF，跨发行版直接跑**：`x86_64-unknown-linux-musl` 静态链接，无 `PT_INTERP`、无 `DT_NEEDED` 共享库，不依赖目标机 glibc 新旧版本，一个约 3 MB 的文件拷过去就能跑。
- **纯采集、不研判**：去掉现场 YARA/打分/威胁结论，只输出原始证据、客观视图与状态分类；用 `--sensitive metadata-only|full` 显式控制 shadow 哈希、SSH 私钥、kubeconfig 等敏感内容的采集边界（默认只记元数据）。
- **单点失败不拖垮全局，缺口零静默**：每个采集任务默认在独立 worker 子进程执行，支持超时强杀、取消与崩溃隔离；产物严格区分 `collected / partial / skipped / not_applicable / failed` 并带机器可读原因码（如 `CAP_MISSING`、`TIMEOUT`、`LOG_BUDGET`），权限受限或能力缺失如实上报，绝不拿空文件冒充成功。
- **针对隐藏与对抗环境的多源对账与辅助观测**：`/proc` 直接解析 + PID 区间扫描对账隐藏进程、跨 netns 网络命名空间对账、孤儿可执行文件与已删除打开文件恢复、`inventory.index` L0 元数据索引（同时导出可在 Windows Everything 直接打开的 `.efu`）、`trace` 子命令（tracefs 独立实例追 exec + `AF_PACKET` cBPF 抓 DNS，跑完自清理实例，不依赖 eBPF/BTF 加载权限）、`--offline-root` 离线根目录模式，以及实验性的 ext4 原始目录项只读扫描。
- **诚实的能力边界（rootkit 对抗）**：纯用户态 syscall 无法保证在内核已被 rootkit 完全控制时看到的 `/proc` 一定真实，因此工具同步提供采集足迹（footprint）、多源交叉视图、内核 `BTF`/`kallsyms`/`version` 元数据（供离线 Volatility 内存取证配合），并保留 `LinuxInfoSC-Legacy.sh` 纯 bash 兜底轨——当 `noexec` 挂载、fapolicyd/IMA/kysec 拦截 ELF 执行时，瘦启动器 `LinuxInfoSC.sh` 会自动切换到脚本兜底。
- **与 Win 对齐的证据契约与防篡改保管链**：统一 `manifest.jsonl` / `errors.jsonl` / `summary.json`、SHA-256 清单、严格档 Zip64 打包与 `custody.json` 保管链、`verify --deep` 离线校验与可选 Ed25519 签名；`.efu` 兼容 Windows Everything 毫秒级离线检索。

---

## 静态持久化深度与离线安全说明

在 55 项采集器 ID 契约不变的前提下，持久化与自启动静态解析参考了 Sysinternals **Autoruns for Linux**（MIT 许可证，归属声明见 `LICENSES/NOTICE.md`）的若干语义并融入本工程纯采集体系：补齐网络状态钩子、`ld.so.conf`/`alternatives`、`autofs` 与挂载介质标记等易遗漏面；udev 规则按跨目录优先级与 mask 全指令解析；systemd 按作用域 principal 完整合并多级 drop-in 链并关联间接触发与命令目标文件静态属性；浏览器扩展策略/PKCS#11/native messaging 输出结构化清单。原始文件始终原样保留，派生视图只做客观字段提取，不做威胁打分或联网信誉查询。

离线 `--offline-root` 模式对符号链接做根内容纳解析（内核 ≥5.6 用 `openat2(RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS)`，老内核自动回退逐组件 `openat` 用户态解析），防止绝对软链或 `..` 读到救援系统本机文件；所有证据输出目录强制 `0700`、证据文件 `0600` 并拒绝跟随软链写入，防止采集到的敏感数据被失陷机低权限用户二次读取。

---

## 下载与防篡改校验（MD5 / SHA-256）

本仓库 git 中保存完整 Rust 源码、构建配置与 Bash 兜底脚本（不包含编译缓存 `target/`）；**编译好的开箱即用包请从 GitHub Releases 页面下载**：<https://github.com/r0th-m/LinuxinfoSC/releases>（Release 附件为 `.tar.gz` 和 `.zip` 两种等价压缩格式，附 `MD5SUMS.txt` 与 `SHA256SUMS.txt`）。

下载后先核对压缩包哈希，再解压使用：

```bash
# Linux / macOS
md5sum -c MD5SUMS.txt
sha256sum -c SHA256SUMS.txt

# 或单独核对某一个文件
md5sum LinuxInfoSC_0.2.0_linux_x86_64.tar.gz
sha256sum LinuxInfoSC_0.2.0_linux_x86_64.tar.gz
```

```bat
:: Windows（无需安装任何工具，系统自带 certutil）
certutil -hashfile LinuxInfoSC_0.2.0_linux_x86_64.tar.gz MD5
certutil -hashfile LinuxInfoSC_0.2.0_linux_x86_64.tar.gz SHA256
```

> MD5 方便快速比对，但由于 MD5 在密码学上已不再抗碰撞，**防恶意篡改请以 SHA-256（及包内 `custody.json` / `build-info.json` 的逐文件 SHA-256）为准**。解压后还可运行 `./linuxinfosc verify <证据包.zip> --deep` 校验证据归档自身的闭合并执行 SHA-256 重算。

---

## 1. 三条执行轨（按现场环境自动/手动分流）

| 组件 | 形态 | 适用场景 | 外部命令依赖 |
|---|---|---|---|
| `linuxinfosc` | **静态 musl Rust 二进制**（CLI） | 主力采集轨。能跑 ELF 的 x86_64/aarch64 Linux 都优先用它 | **零外部命令执行**（默认任务隔离 worker 是 exec 程序自身 `__worker`），不 `dlopen` 任何目标机 `.so`，不经动态链接器 |
| `LinuxInfoSC.sh` | POSIX sh 瘦启动器 | 现场双击/命令行首选入口。用 `--version` 实测 ELF 能否在本机启动，失败自动转兜底脚本 | 自身几乎只用 shell 内建 |
| `LinuxInfoSC-Legacy.sh` | bash ≥4.2 独立兜底脚本 | 极端环境：fapolicyd / IMA / 麒麟 kysec 拦截未签名 ELF、`noexec` 挂载、冷门架构、现场要求逐行审计文本脚本 | **Bash 内建为主**（`printf -v '%(...)T'` 时间、`read` 循环、`[[ =~ ]]`、`$((16#..))` 十六进制解析直读 `/proc` 与 `/proc/net`）；少数做不到的外部命令缺失记 `MISS` 并打 `untrusted_tool_source=true` 标签 |

瘦启动器分流逻辑：
1. 默认探测同目录 `linuxinfosc` 文件存在并实测 `linuxinfosc --version` 退出码 0；
2. 失败（不存在、`noexec`、执行管控拦截、去掉了 x 权限、架构不符）时打印原因并转 `LinuxInfoSC-Legacy.sh`；
3. 传 `--legacy` 或 `/legacy`（或环境变量 `LINUXSC_FORCE_LEGACY=1`）可强制走脚本兜底；
4. 无参数默认 `collect --profile standard`，带参数原样透传给 Rust CLI 并透传退出码。脚本**不自动 sudo**。

---

## 2. 核心设计原则

1. **纯采集、不研判**：所有 finding/verdict/YARA 判定、SSH/sshd 深度策略比对、内存取证（Volatility 3 / mquire）都放在干净分析机。多源对账（如 `proc_net` 与 `sock_diag` 网络双源、readdir 与数字 PID 直探进程双源）只客观记录 `sources` 来源与原始字段，不贴攻击标签。
2. **零外部命令、抗用户态劫持**：静态 musl 链接 ELF 没有 `PT_INTERP`，内核直接映射，不读 `/etc/ld.so.preload`、不响应 `LD_PRELOAD`，不依赖目标机 `libc.so.6`。检测到 `LD_PRELOAD`/`ld.so.preload` 非空时作为环境威胁证据写入 `machine/preflight_environment.json` 并告警，**不拒绝采集**（静态采集器本身不受影响，感染 Symbiote 的机器恰恰最该采）。
3. **易失优先与多源交叉**：`P1` 先抓进程/网络/登录会话/内核 ring buffer（`klogctl READ_ALL` 非破坏读取）等，再跑配置、包基线、日志、持久化，最后跑全盘 L0 元数据索引。网络连接合并 `/proc/net` 与 `NETLINK_SOCK_DIAG` 两个不同内核代码路径来源；进程同时做目录枚举与数值 PID 直探（抗仅 hook readdir 的隐藏）。
4. **防卡死与超时强隔离**：
   - 所有文件读取走 `O_NONBLOCK` 打开 + `fstat` 确认 `S_ISREG` 后再恢复正常读模式，**拒绝 FIFO/设备文件阻塞**（已在 Ubuntu 24.04 `/run/systemd/sessions/*.ref` FIFO 上实测验证防卡死）；
   - **默认全部 55 个采集器都在独立 worker 子进程运行**（程序 exec 自身，非外部工具），硬超时由主进程 `SIGTERM` → 2 秒宽限 → `SIGKILL` 回收，已完成并流式落盘的子记录仍并入 manifest；
   - 协作取消令牌贯穿遍历/哈希；`SIGINT`/`SIGTERM` 触发优雅收尾并保留证据。
5. **atime 低污染与诚实声明**：默认 `statx` 用 `AT_STATX_DONT_SYNC|AT_NO_AUTOMOUNT` 并优先 `O_NOATIME`（`EPERM` 降级普通读并在产物 note 与降级日志记录 atime 风险）；复制完成后用 `utimensat` 恢复源 mtime。不做 LVM/Btrfs 块快照，不挂载目标文件系统。
6. **凭据分级与敏感标记**：`--sensitive metadata-only`（默认）只记 shadow 密码状态/行数/元数据、私钥与凭据文件只记元数据；`--sensitive full` 显式授权后才复制 shadow 哈希原文/私钥/kubeconfig/云凭据内容，并在 manifest 标 `contains_secrets=true`。
7. **内核对齐信息留存（BTF + kallsyms）**：`inventory.kernel_meta` 纯只读复制 `/sys/kernel/btf/` 的 BTF 文件、`/proc/kallsyms` 原文（同时统计地址是否被 `kptr_restrict` 置零）、`/proc/version` banner 与 `/sys/kernel/notes`（build-id），配合离线 mquire / Volatility 3 解决云厂商定制内核无 debuginfo 的符号难题。
8. **监管链可闭合**：`manifest.jsonl` 采集期流式写入并在收尾全局规范化（路径唯一、哈希与磁盘实际文件一致），内联 SHA-256 在复制过程中一次流式读出顺带算完（零二次磁盘读取），严格档 Zip64 打包后立即做 CRC32 + closure 对账，可用 `verify --deep` 在交接机流式重算 SHA-256（O(64 KiB) 内存，不在分析机临时目录落明文）。

---

## 3. 包内文件（发布包）

| 文件 | 用途 |
|---|---|
| `linuxinfosc` | Rust 静态 musl 主程序（CLI） |
| `LinuxInfoSC.sh` | 瘦启动器（推荐日常入口） |
| `LinuxInfoSC-Legacy.sh` | bash ≥4.2 纯脚本独立兜底（单文件拷走可跑） |
| `README.md` / `USAGE.md` | 快速上手与完整手册 |
| `LICENSE` / `LICENSES/NOTICE.md` | 许可证与第三方声明 |
| `SHA256SUMS.txt` / `build-info.json` | 包内文件完整性与构建信息（在干净机核对后再拷去现场） |

**不附带、也不需要** BusyBox、Everything、自研 `.ko`、编译器或内核头文件。

---

## 4. 三分钟上手

建议在干净机器先核对 `SHA256SUMS.txt`（Linux `sha256sum -c SHA256SUMS.txt`），再把整个目录拷到 U 盘。

```bash
# 1. 推荐从启动器入口（能跑 Rust 自动走 Rust，不能跑自动转 Legacy）
chmod +x LinuxInfoSC.sh linuxinfosc
sudo ./LinuxInfoSC.sh --profile standard --out /mnt/usb/ir

# 2. 直接跑 CLI 指定采集项与严格档打包
sudo ./linuxinfosc collect --profile strict --out /mnt/usb/ir --zip

# 3. 只快速看 P1 易失快照
sudo ./linuxinfosc collect --profile quick --out /mnt/usb/ir --no-zip

# 4. 极端环境纯脚本兜底（单文件拷走即可跑）
sudo bash ./LinuxInfoSC-Legacy.sh --profile standard --out /mnt/usb/ir

# 5. 在交接机/分析机校验归档（快检或 --deep 全量重算 SHA-256）
./linuxinfosc verify /mnt/usb/ir/Forensic_<IP>_<host>.zip
./linuxinfosc verify /mnt/usb/ir/Forensic_<IP>_<host>.zip --deep

# 6. 兼容文本清单 sha256sum 反向校验（过滤掉头部说明行）
cd Forensic_<IP>_<host>
grep -E '^[0-9a-f]{64}  ' _HASH_MANIFEST.txt | sha256sum -c -
```

### 短窗口事件流采集（抓短命进程与 DNS 请求来源进程）

`collect` 永远是纯快照不触碰追踪状态；短时事件流用独立的 `trace` 子命令：

```bash
# 抓 30 秒 DNS 53 端口请求（AF_PACKET + classic BPF 内核过滤 + 源端口反查 PID，支持老内核，loopback 本地 stub 也能抓到客户端）
sudo ./linuxinfosc trace --events dns --duration 30s --out /mnt/usb/trace_dns

# 抓 60 秒进程 exec 与网络 connect 事件（tracefs 独立实例，自动清理，3.10 老内核即可用）
sudo ./linuxinfosc trace --events exec,net --duration 60s --out /mnt/usb/trace_proc
```

输出位置：
- DNS：`<out>/dns/dns_events.jsonl`（含 `attribution`、`qname_best_effort` 与原始 `payload_hex`）与 `trace_meta.json`（含 socket 统计与 `tp_drops` 丢包计数）；
- exec/net：`<out>/tracefs/trace_tracefs.log`（原始 tracefs 行未裁剪）与 `trace_meta.json`（含 `cleanup_verified: true` 实例清理校验）。

---

## 5. 从源码构建

要求 Rust 1.80+（本工程在 rustc 1.101 上验证），部署目标无需 Rust/编译器/glibc 特定版本：

```bash
# 在任意安装 rustup 的机器上（Windows 宿主也可交叉编译纯 Rust 依赖 + rust-lld）
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl -p linuxinfosc-cli
# 产物: target/x86_64-unknown-linux-musl/release/linuxinfosc

# 打包（在 Windows 或 Linux 上均可运行，需要 Python 3）
python scripts/build-release.py --skip-build

# 测试（若在 Windows 交叉编译到 musl 可配置远程 runner 在 Linux 上跑；在 Linux 上直接）
cargo test --workspace
```

依赖全部纯 Rust（`serde`/`serde_json`/`libc`/`flate2`(纯 Rust miniz_oxide 后端)/`ed25519-dalek`/`getrandom`），**没有任何 C 交叉编译依赖**（SQLite rpmdb 与 Berkeley DB rpmdb 均为工程内自写纯 Rust 只读解析器）。

---

## 6. 实测状态与诚实边界（必读）

**已在两台 Ubuntu VMware 实机 VM 完成真机测试**（测试二进制通过 cargo 远程 musl runner 传到 VM 上用 root 原生执行，不是只在 Windows 上跑解析器单测）：

| 实测环境 | 内核 | bash | glibc | Docker | tracefs 实际路径 | Python |
| --- | --- | --- | --- | --- | --- | --- |
| VM-A：Ubuntu 24.04.4 LTS | `7.0.0-44-generic` | 5.2.21 | 2.39 | 29.1.3（overlayfs，48 个容器） | `/sys/kernel/tracing` | 3.12 |
| VM-B：Ubuntu 18.04.6 LTS (Bionic) | `5.4.0-150-generic` | 4.4.20 | 2.27 | 20.10.21（overlayfs，19 个容器） | `/sys/kernel/debug/tracing`（父目录 `0700`） | 3.6 |

- **工具链与测试执行**：此前基线版本在两台 VM（内核 7.0 与 5.4）上 `cargo test --workspace --target x86_64-unknown-linux-musl` 均为 **35 项全部通过**；本轮吸收 Autoruns 持久化逻辑与安全加固后测试扩充至 **43 项**，在 VM-A（内核 `7.0.0-44`）上以默认 `openat2` 路径和强制 `LISC_FORCE_USERSPACE_ROOTFS=1` 用户态回退路径各跑一轮，均为 **43/43 全部通过、0 失败**（新增测试覆盖离线根符号链接逃逸对抗、多层 drop-in/mask/模板/触发关联、udev mask/IMPORT、ld.so include 防环、alternatives、NetworkManager 钩子与浏览器策略/pkcs11 解析等）。`cargo check --workspace --all-targets` 目标平台 **0 warning**。说明：本轮加固完成后 VM-B（Ubuntu 18.04 / 内核 5.4）处于关机/离线状态，未能在 5.4 真内核上原生重跑 43 项测试；5.4 所走的 `openat2 ENOSYS` 用户态回退代码路径已在 VM-A 上通过强制开关与真实二进制 `--offline-root` 对抗测试覆盖，VM-B 开机后可再补一轮原生 5.4 复测。
- **静态性**：两台 VM 上 `ldd` 均输出 `statically linked`，无 `PT_INTERP`、无 `DT_NEEDED`（Ubuntu 18.04 glibc 2.27 直接运行无兼容问题）。实测用二进制与本地 release 产物 SHA-256 完全一致。
- **Docker 容器采集（`runtime.containers`）**：
  - 已修复早期版本只查 `/run/docker/containers` 导致漏采的问题（实测 Docker 20.10 与 29.1 上该目录均不存在，权威磁盘配置在 `/var/lib/docker/containers/<id>/`）。现零 exec、零 socket API 直读 `<data-root>/containers/<id>/`（含 `daemon.json` 自定义 `data-root`），原样复制 `config.v2.json`（标 `contains_secrets=true`）/`hostconfig.json`/`hostname`/`hosts`/`resolv.conf` 并按 `LOG_BUDGET` 整文件复制容器日志（不截断，超限记清单），另含 image `repositories.json`（存在时）、containerd task bundle 配置、Podman 配置与 CRI 链接清单。
  - **VM-A（root）**：48/48 容器 ID 与 `docker ps -aq --no-trunc` 完全一致，48 份 `config.v2.json` + 48 份 `hostconfig.json` 全部复制入 manifest；41 个容器日志复制（约 21.9 MB），1 个 **1.91 GB** 超大日志按 `LOG_BUDGET` 整文件跳过并登记路径与大小；全部 `config.v2.json`/`hostconfig.json` 的 manifest SHA-256 与源文件 0 不符、`contains_secrets` 标记 0 错误；summary 的 `name`/`image`/`state_running`/`state_pid`/`privileged` 及运行容器 `pid_alive_in_proc_now` 与 `docker inspect` 逐项核对 **0 不符**。
  - **VM-B（root）**：19/19 容器 ID 与 `docker ps -aq --no-trunc` 一致，19 份 `config.v2.json` + 19 份 `hostconfig.json` 全部复制，`docker inspect` 字段核对 **0 不符**，18 个日志（约 6.9 MB）全部复制、0 预算跳过。核对期间距采集约 40 秒后有 2 个活跃蜜罐容器的 `config.v2.json` 在宿主机上被 dockerd 再次改写大小（复制窗口内 `source_changed=false`，包内自洽校验 `verified=true`），属活跃系统正常取证时间窗现象，manifest 记录的是采集时点哈希。
  - **非 root**：两台机器 `/var/lib/docker/containers` 均权限不足，非 root 采集退出码 0，不崩溃，干净输出 `not_applicable` + `CAP_MISSING` 状态记录并在 summary 记录权限拒绝原因（同时仍采集可读的 `/etc/docker` 与目录元信息）。
- **采集档位实跑**（均退出码 0）：
  - VM-A：非 root `quick`、root `quick`、root `standard`、root `strict --zip` 全部通过；本轮加固后最新版 `strict` 耗时 **41 秒**，`collected=2897`（含新增持久化解析产物、48 容器配置与容器日志）、`0 partial / 0 skipped / 0 failed / 4 NA`，Zip64 约 66.4 MB，`verify --deep` 与 `sha256sum -c` 全部通过；改动采集器在线 root/非 root `custom` 组合跑与 `--offline-root` 逃逸对抗跑均 rc=0，证据目录全部 `0700`、文件全部 `0600`（离线含 zip/custody 外部文件）。
  - VM-B（剩余空间约 5.3 GB 低于默认 10% 文件系统安全线约 8.4 GB，触发并验证了 `DISK_LOW` 保护：未加 `--ack-disk-low` 时如实返回退出码 2 且不写证据；确认后加 `--ack-disk-low` 测试，全程剩余空间未低于 3.8 GB，远高于 2 GiB 硬底线）：
    - 非 root `quick`：15 秒，`collected=741`，0 failed，1 NA（`volatile.audit` 为 `CAP_MISSING`）；
    - root `quick`：7 秒，`collected=755`，0 failed；
    - root `standard`：297 秒（大头为约 161 万文件项的 L0 `inventory.index` 全量索引，产出约 353 MB `index.jsonl` + 170 MB `index.efu`），`collected=1658`，0 failed，2 NA；
    - root `strict --zip`：277 秒，`collected=2021`（含 19/19 容器配置与 18 日志），`0 partial / 0 skipped / 0 failed / 4 NA`，Zip64 121 MB。
- **校验与保管链**：两台 VM 的 `strict` 包自带 `verify` / `verify --deep` 均返回 `verified=true`、closure 闭合；`_HASH_MANIFEST.txt` 经系统 `sha256sum -c` 全部通过；Python `zipfile.testzip()` 返回 `None` 且对包内证据文件逐一用 Python 重算 SHA-256 与 manifest 对比 **0 不一致**（VM-A 2705 个、VM-B 2021 个）；Ed25519 签名与 `--pub` 验签、篡改 1 字节准确判失败在此前 VM-A 测试中通过。
- **追踪、Legacy 与启动器实测**：
  - root `trace --events exec,dns --duration 3` 两台均 rc=0：VM-A 自动用 `/sys/kernel/tracing`，VM-B 自动发现 `/sys/kernel/debug/tracing` 并抓到 `sched_process_exec` 等 75 行事件及 2 条 DNS 事件（socket drop 0），`cleanup_verified=true`，结束后 `/sys/kernel/.../instances` 目录零残留实例；非 root `trace` 两台均 rc=0 并在 summary 如实记录 `CAP_MISSING` 与 `AF_PACKET Operation not permitted`。
  - Legacy 脚本在两台（bash 5.2 与 bash 4.4）root `-Hash` 下 rc=0、FAIL=0（VM-A 42 行、VM-B 40 行 SHA-256 清单 `sha256sum -c` 全部 rc=0），缺失命令记 MISS；非 root Legacy rc=0，已修复非 root 读 `/proc/<pid>/{environ,maps,stack}` 时 `read` 返回 EACCES 产生的 stderr 噪音（复测 stderr 干净）；非 root 外部命令如 `iptables-save` 返回 1 时 Legacy 按设计如实记 1 条 FAIL 并保留 stderr 原文，不伪报成功。
  - 瘦启动器 `LinuxInfoSC.sh` 在两台均实测三种路径全部 rc=0：正常 Rust、显式 `--legacy`、将 `linuxinfosc` 换成执行即失败的假 ELF 后自动回退 Legacy（日志明确打印切换原因）。
  - 其它既有 VM-A 边界测试仍有效：FIFO 防卡死与 worker 超时强杀（退出码 1、`timed_out=true`）、SIGINT（退出码 3）、`--sensitive metadata-only`/`full` 分支差异、`filesystem.ext_raw` 32MB ext4 loop 镜像恢复与非 ext4 干净 NA。

**尚未在真机实测、现场使用前需自行验证的项（诚实声明）**：
- CentOS 7（3.10 内核、bash 4.2）、Kylin 麒麟 V10、统信 UOS、openEuler、SUSE、Alpine 等**特定发行版整机实机覆盖尚待补充**（代码和参数解析按多发行版格式设计，SQLite/BDB 样本测试覆盖了 CentOS 5/7/s390x 大端真实 rpmdb 样本，但 3.10 老内核 syscall 分支与 kysec/UOS 管控环境需现场实测；Legacy 脚本已兼容 bash 4.2 语法规避空数组 `set -u` 等坑，bash 4.2 真机未测、bash 4.4 与 5.2 已实测）。
- `trace` 当前实现后端为 **tracefs 独立实例（exec/exit/net）+ `AF_PACKET` classic BPF（DNS）**，**未实现 eBPF ringbuf 加载后端**（内核 lockdown/BPF 限制下反而少一类失败面；tracefs 不可用如内核未编译 tracefs 时 `exec/net` 追踪会如实报错返回 `CAP_MISSING`）。
- RPM 数据库支持 Berkeley DB Hash 后端（含内联小条目，已用真实 BDB 大小端样本测试）与 SQLite `rpmdb.sqlite` 后端（纯 Rust B-tree 只读解析）；**SUSE NDB `Packages.db` 后端不在当前版本解码范围内**：遇到 NDB 时原样复制 rpmdb 文件并在日志记降级说明，供离线工具解析。pacman 基线摘要仅在本地库含摘要段时校验。
- `filesystem.ext_raw` 为实验性可选采集器：支持 ext4 extents 目录树与原始 inode/目录项扫描，不做 journal 重放，不做 XFS/Btrfs 原始解析；在挂载读写中的块设备上读原始块存在瞬时不一致性（summary 中已标注），强烈建议只对离线快照/镜像或已设块只读的设备使用。
