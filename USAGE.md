# LinuxInfoSC 使用说明书

> 对应 LinuxInfoSC Rust 重构版 v0.3.0。实现与本文有出入时以 `./linuxinfosc --help` 和 `capabilities` 输出为准并回写本文。

---

## 1. 子命令总览

| 子命令 | 说明 | 默认/退出码 |
|---|---|---|
| `collect`（或 `linuxinfosc` 直接带 collect 参数） | 纯采集快照。零外部命令、全 job 子进程隔离、按 P1→P7 顺序执行 | 退出码 0/1/2/3/5（见第 7 节） |
| `trace` | 显式时间窗口事件流采集（不与 `collect` 混合） | 完成 0；参数错误 4 |
| `capabilities` | 打印本机权限/caps/LSM/BPF ringbuf syscall 探测/审计 socket/tracefs/BTF 与全部采集器元数据 JSON 后退出 | 0 |
| `verify <zip> [--deep] [--pub pub.pem]` | 校验归档：Zip64 结构 + 边车 `custody.json` closure + 归档 SHA-256；`--deep` 逐文件流式解压重算 SHA-256 对比；若存在 `<zip>.sig` 自动验签（默认提示 TOFU 使用 `<zip>.pub.pem`，正式交接强烈建议加 `--pub` 指定带外可信公钥） | 通过 0；失败 **5** |
| `hash <file>` 或 `--hash-file <file>` | 单遍流式算 MD5 / SHA-1 / SHA-256，输出 JSON 并写 `<file>.hashes.json`（加 `--stdout` 只打印不写文件） | 成功 0；写失败 2 |
| `pack <证据目录>` | 对已有证据目录按 `manifest.jsonl` 重新打包 Zip64 并生成 `custody.json`（不重新采集） | 闭合 0；失败 5 |
| `keygen --out <前缀>` | 生成 Ed25519 密钥对（`<前缀>.priv.pem` 0600、`<前缀>.pub.pem` 0644）——**只在干净机生成与保管私钥** | 0 |
| `sign <文件...> --key <priv.pem>` | 在干净机对一个或多个文件做 Ed25519 签名，写 `<文件>.sig` 和 `<文件>.pub.pem` 侧车 | 0 |
| `export <证据目录> [--out 目录]` | 从已采 JSON/JSONL 渲染纯客观可读文本表到 `readable/`（不输出定性结论） | 0 |
| `__worker` | 内部子进程 worker 入口，供调度器隔离执行采集器，现场无需手动调用 | 内部使用 |

---

## 2. `collect` 参数与档位

### 2.1 档位表

| Profile | 包含范围 | 默认 Zip64 打包 | 日志策略 |
|---|---|---|---|
| `quick` | 仅 P1 易失快照标配（16 项 P1 中标注 quick 的项，含内核元数据见下） | 关 | 不触发 P3 |
| `standard`（默认） | P1–P7 标配核心项（共 45 项标准默认开启项） | 关 | `budget`（总预算 `min(4 GiB, 可用空间 50%)`，按 auditd/journal/syslog/Web 日志比例分配） |
| `strict` | 全部核心标配 + 严格扩展项（strict-only 的进程树镜像哈希、内核栈原文、sysstat、远控/敏感凭据元数据、Web/DBus 持久化、deleted fd 恢复等） | **开** | `full`（无总量上限，仅守磁盘安全线；注意 strict 会把 `budget` 覆盖为 `full`，需控制体积请显式用 `--logs inventory`） |
| `lite` | 精简低负载集（不含全盘 L0 索引、包哈希大校验收窄上限、不救二进制样本仅元数据等） | 关 | `budget` |
| `custom` | 完全由 `--only`/`--skip` 决定（也可 `--profile custom` 只用 `--only` 组合） | 关（`--zip` 覆盖） | 默认 `budget` |

哈希说明：Rust 版在**把每个文件复制写入证据包的那一遍流式 I/O 中同步计算 SHA-256**，因此所有落盘证据文件天然带内联 SHA-256 写入 `manifest.jsonl` 与 `_HASH_MANIFEST.txt`（零二次读取目标盘）。超预算未复制的项标 `skipped` + `LOG_BUDGET` 并写清单，不产生假文件。

### 2.2 参数表

| 参数 | 说明 |
|---|---|
| `--profile <quick\|standard\|strict\|lite\|custom>` | 选择档位（默认 `standard`） |
| `--only <id1,id2>` / `--modules <...>` | 只跑指定 collector ID（可重复传入，逗号分隔）。显式 `--only` 可以启用默认关闭的 4 个可选项 |
| `--skip <id1,id2>` | 排除指定 collector ID（优先于 `--only` 与 profile） |
| `--out <目录>` | 证据根目录 `Forensic_<IP>_<host>` 的**父目录**。默认放在 `linuxinfosc` 可执行文件所在目录；同名自动追加 `_01`、`_02` 不覆盖旧证据 |
| `--naming timestamp` | 输出目录名追加 `_YYYYMMDD-HHMMSS` |
| `--zip` / `--no-zip` | 覆盖档位默认打包行为 |
| `--sensitive <metadata-only\|full>` | 敏感材料策略（默认 `metadata-only`） |
| `--logs <full\|budget\|inventory>` | 日志策略：`inventory` 只写清单不复制日志文件；`budget` 超预算记 `skipped(LOG_BUDGET)`（Web 日志独立占用总预算 1/4，manifest 单条跳过记录最多写 50 条，完整列表在 `web_logs_inventory.jsonl`）；`full` 全拷不截断（`--profile strict` 会把 `budget` 提升为 `full`） |
| `--copy-logs` | 允许 Web 日志预算超限时仍全量复制（`collect_web_logs` 中直接使预算上限变为无上限；其余日志仍按各自预算策略处理） |
| `--imds <auto\|off>` | IMDS 只读元数据探测（默认 `auto`：直连链路本地 IP、绕代理、总预算 ≤1500ms，非云主机如实写 `reachable_cloud_instance:false`；`off` 完全关闭网络探测，`machine/imds.json` 记 `IMDS_DISABLED_BY_OPTION`；`--offline-root` 下无论 `auto` 与否都跳过网络请求） |
| `--timeout <ms>` / `--timeout-class T-M=180000` | 覆盖 job 超时阈值（可逗号分隔多个档位覆盖） |
| `--on-timeout <skip\|abort\|retry>` | 超时处置：`skip` 默认继续；`abort` 触发取消收尾（退出码 3）；`retry` 对该 job 重试一次再按超时跳过处理 |
| `--ack-disk-low` | 输出盘低于 `max(10%, 2 GiB)` 安全线时强制继续，但运行中仍守 **2 GiB 硬底线** |
| `--offline-root <目录>` | 离线模式：所有 `/etc`、`/var` 等读取根前缀改为该目录（用于可信 Live USB 挂载目标盘后采集）。符号链接仅在所选根目录内部解析（内核 ≥5.6 用 `openat2(RESOLVE_IN_ROOT\|RESOLVE_NO_MAGICLINKS)`；老内核如 5.4 自动回退逐组件 `openat`+`O_NOFOLLOW` 根内解析），绝对软链与 `..` 不会逃逸到宿主机根目录；证据目录权限 `0700`、证据文件 `0600` |
| `--no-xdev` | L0 索引允许跨文件系统挂载点（默认不跨挂载点，但挂载点本身记录进索引） |
| `--raw-device <路径>` | 配合 `--only filesystem.ext_raw` 指定 ext4 块设备或镜像文件（只读打开） |
| `--disable-noatime` | 禁用 `O_NOATIME`（默认开启） |
| `--no-isolate` | 调试选项：关闭全量 worker 子进程隔离改进程内运行（正常现场不建议使用） |
| 兼容旧参数 | `-Hash` / `--hash` / `/strict` / `--strict` → `strict`；`/lite` → `lite`；`/quick` / `--quick` → `quick` |

未识别的参数或 `--only`/`--skip` 中的未知 collector ID 会在采集前拒绝启动并返回**退出码 4**（不静默忽略拼写错误）。

---

## 3. 55 个采集器 ID 清单（`--only` / `--skip` 使用）

命名与 WinInfoSC 风格一致；标记「可」为默认关闭可选项，需显式 `--only` 启用。

### P1 易失快照（16 项，quick 除标注外均默认开）
- `volatile.system`（系统/内核/os-release/boot_id/uptime/容器上下文/preflight 环境 IOC 记录；另输出 `machine/imds.json` 可选只读 IMDS 元数据，受 `--imds auto|off` 与 `--sensitive` 控制，见第 6 节）
- `volatile.time_sync`（`clock_adjtime` 时钟状态、时区偏移、chrony/timesyncd 配置）
- `volatile.dmesg`（`klogctl READ_ALL` 内核 ring buffer 原文，受限记 NA；`tainted` 文件）
- `volatile.processes`（全量进程详细字段、fd 软链样本、可疑可执行 maps、exe inode/dev 与路径 inode/dev 对账、白名单 env）
- `volatile.process_tree`（进程树文本/JSON、可执行镜像 SHA-256 去重缓存、`process_modules.csv`；仅 standard/strict）
- `volatile.pid_hidden_check`（readdir 与数值 PID 直探两轮复核的客观差集记录）
- `volatile.network_sockets`（`/proc/net` 原始留存 + `proc_net`/`sock_diag` 双源合并视图，附 `sources` 来源数组；unix socket `unix_diag`；跨 netns `/proc/<pid>/net` 摘要）
- `volatile.network_config`（rtnetlink 接口/MAC/XDP 属性/地址/邻居/IPv4+IPv6 路由 + `resolv.conf` 真身与软链关系、`hosts`、`nsswitch` 等）
- `volatile.packet_sockets`（`/proc/net/packet` 原始与解析清单）
- `volatile.services`（`/run/systemd/units` 运行时状态与 OpenRC `/run/openrc` 状态目录）
- `volatile.login_sessions`（当前 utmp 活动会话 + `/run/systemd/sessions` 常规文件读取，自动跳过 `.ref` FIFO）
- `volatile.kernel_modules`（`/proc/modules` + `/sys/module` sections 剔除 builtin + `/proc/kallsyms` 模块标签三视角合并与 `.ko` 预建索引 SHA-256）
- `volatile.ebpf`（`bpf()` syscall 枚举已加载 prog/map/link 与 bpffs pinned 清单；受内核/权限限制如实记 note）
- `volatile.kernel_stacks`（`/proc/<pid>/stack` 内核栈原文，仅 standard/strict）
- `volatile.audit`（audit netlink `AUDIT_GET` 状态与 `AUDIT_LIST_RULES` 原始规则帧 hex 留存）
- `volatile.firewall`（nf_tables netlink 表/链原始帧留存、iptables `/proc` 名表、ufw/firewalld 配置镜像）

### P2 配置、认证与基线（8 项 + 1 个默认关可选项在 P7 段列出 `config.full_etc`）
- `config.sysctl`（运行时安全 sysctl 值与 `/etc/sysctl*` 配置原样复制）
- `config.security_policy`（SELinux/AppArmor 状态、`/etc/security`、fapolicyd、麒麟 kysec 配置）
- `config.pam`（`/etc/pam.d` 镜像 + 行结构化 + 各架构 `security/pam_*.so` 模块 SHA-256 清单）
- `config.ssh`（系统 sshd/ssh 配置与 `.d` 镜像、Include 展开与 OpenSSH first-match/Match 块隔离离线视图、主机公钥与主机私钥分级处理）
- `config.sudo`（sudoers 与 `.d` 镜像、续行/别名/include/ NOPASSWD 与 sudo 是否忽略含点文件名的客观标注、doas.conf）
- `config.accounts`（passwd/group 镜像与解析、shadow 密码状态分类（full 才复制哈希原文并标 secrets）、SSSD 配置与 `.ldb` 缓存留存——**绝不 dlopen NSS `.so`**）
- `baseline.packages`（dpkg / rpm(BDB Hash 含内联项 + SQLite B-tree) / pacman / apk 四系：`installed_packages.jsonl` 全量已装包清单 + 系统二进制与 PAM/openssh 关键库摘要校验 `tampered_files.jsonl`/`missing_files.jsonl`；原始 rpmdb/status 文件同时复制）
- `baseline.capabilities`（SUID/SGID + `security.capability` 文件 capabilities v1/v2 解析 + 关键文件 `FS_IOC_GETFLAGS` immutable/append-only 标志）

### P3 日志与云代理（7 项）
- `logs.auditd`（audit 日志与轮转原样复制 + `/etc/audit` 规则/配置/audisp 远程外发配置 + `_STATUS.txt`）
- `logs.journal`（**同时采 `/var/log/journal` 与 `/run/log/journal`**，整文件不截断；超预算 `LOG_BUDGET` 写清单）
- `logs.syslog`（`auth.log`/`secure`/`syslog`/`messages` 等及轮转 `.gz` 整文件不截断 + `/var/log` 全量 mtime/大小清单发现日志空洞；**v0.3.0 起并入 Web 日志采集**：扫描 `/var/log/nginx`、`/var/log/apache2`、`/var/log/httpd`，解析 Nginx/Apache 配置绝对路径日志指令，并从在线进程 `-Dcatalina.base=` 发现 Tomcat 日志目录；产出 `logs/web_logs_inventory.jsonl` 与 `logs/web_logs_summary.json`，`inventory` 只写清单、`budget` 按独立预算份额最新优先复制、超预算记 `LOG_BUDGET`）
- `logs.pkg_history`（apt/dpkg/yum/dnf/zypp/pacman 安装历史与 cloud-init 日志；**v0.3.0 起补采 `/etc/cloud` 镜像与 `/var/lib/cloud` 文本树**，脚本与 `user-data.txt` 原样复制标 `contains_secrets=true`，`sem/` 与 `obj.pkl` 跳过并列 `logs/cloud_init_lib_listing.tsv`）
- `logs.login_raw`（`wtmp`/`btmp`/`lastlog`/`faillog` 原始二进制复制 + 384B utmp 派生 JSONL，原始文件为权威）
- `logs.cloud_agents`（云安全/监控代理 P0/P1/P2 采集与 `_presence.txt`；目录 >200MB 防爆包只取日志文本+全量文件清单；**v0.3.0 起补 14 组云带外运维文本树**：阿里 `aliyun-assist`、腾讯 `tat_agent`、AWS SSM 配置与任务目录、Azure `/var/lib/waagent` 与 `/var/log/azure`、GCP guest agent 等，脚本/日志复制，二进制与大文件只写 `cloud_agents/<tag>_listing.tsv` 逐文件处置清单）
- `logs.sysstat`（`/var/log/sa` 历史性能文件，仅 strict）

### P4 容器与运行时（2 项）
- `runtime.containers`（零 exec、零 socket API 直读 `/var/lib/docker/containers/*` 及 `daemon.json` 自定义 `data-root` 下的 `config.v2.json`/`hostconfig.json` 与 `hostname`/`hosts`/`resolv.conf` 原样复制并提取 state/mounts/privileged/binds/pid 存活对账，整文件日志按 `LOG_BUDGET` 预算复制不截断；另含 image `repositories.json`、containerd 运行 task bundle 配置、Podman 容器配置、CRI `/var/log/containers` 链接清单与 docker/containerd/iSulad/crictl 配置；无运行时记 `NOT_APPLICABLE`，目录无权限读记 `CAP_MISSING`）
- `runtime.kubernetes`（`/etc/kubernetes` 或 `/var/lib/kubelet` 或 `/etc/rancher` 或 `/var/lib/rancher` 任一存在即触发，不再因缺 `/etc/kubernetes` 跳过 k3s/托管节点；`/etc/kubernetes/manifests` 静态 Pod 复制、k3s/RKE2 manifest 目录与 `config.yaml`、kubelet 配置、kubeconfig 按敏感策略、pki 元数据清单；主机侧 `/var/run/secrets/kubernetes.io/serviceaccount` 复制非密 `namespace`/`ca.crt`，`token` 仅 `--sensitive full` 时复制）

### P5 用户与浏览器（6 项）
- `user.shell_history`（多用户 bash/zsh/python/mysql/psql/redis/vim 等历史原样复制，标 PII）
- `user.ssh_artifacts`（用户 known_hosts/config/authorized_keys/rc；私钥默认只元数据；`~/.ssh/config` 中 `ProxyCommand`/`LocalCommand`/`Match exec` 客观提取）
- `user.recent_docs`（GTK `recently-used.xbel`、gvfs-metadata 等）
- `user.browser`（Chrome/Chromium/Edge/Brave 等 Chromium 同源布局与 Firefox profile 的 History/Cookies/Login Data/places/login 数据库及 WAL/SHM/Local State，排除缓存，预算封顶；另输出 `user/browser_integrations.jsonl` 纯静态集成清单：Chromium `Preferences`/`Secure Preferences` 扩展设置、Firefox `extensions.json`、`pkcs11.txt` PKCS#11 原生模块路径、系统与用户 native-messaging 宿主 manifest 的 `path`/`allowed_origins`、企业策略 `ExtensionInstallForcelist`/`ExtensionSettings` 与外部扩展注册 JSON；并补全 Chrome/Edge/Brave/Chromium 策略目录、`/usr/lib64/mozilla/native-messaging-hosts`、Firefox 策略 JSON 原样复制）
- `user.remote_access`（远控/内网穿透配置与日志文本扩展名筛选，排除二进制与安装包，仅 strict）
- `sensitive.credentials`（kubeconfig/docker config/云 CLI 配置（`.aws`、`.aliyun`、`.ossutilconfig`、`.s3cfg`、`.obsutilconfig`、`.tccli`、`.config/gcloud`、`.azure` 等）/npmrc/netrc/WireGuard/OpenVPN 凭据清单，默认只元数据，`full` 才复制内容标 secrets，仅 strict）

### P6 持久化与恢复（9 项）
- `persistence.systemd`（按 principal 区分 system 与各用户 unit 作用域，覆盖 `/run` 运行态 unit 与用户 `/run/user/<uid>/systemd/user`、`~/.local/share/systemd/user` 等目录；完整 drop-in 优先级链 `service.d` → 前缀 `foo-.service.d` → 模板 `foo@.service.d` → `<unit>.d` 及同文件名跨目录覆盖和 `/dev/null` mask 解析；多 `ExecStart` 空值重置/追加语义、`ExecCondition`/`ExecStartPre`/`ExecStart`/`ExecStartPost` 命令 argv0 静态提取及客观 `target_state`/`target_exists`/`target_executable`；模板实例展开、timer/socket/path/automount → service 间接触发关联、`masked` 标记；`generators` 原样复制、`wants/requires` 软链、`linger`；另附 `mount_autofs_hooks.json` 解析 `autofs` master/可执行程序映射、`fstab` `x-systemd.*` 关系与已挂载介质 `.autorun`/`autoopen` 标记优先级及目标静态校验）
- `persistence.cron_at`（crontab/cron.d/anacron/at spool/incron 镜像与行提取；`cron_run_parts_jobs.json` 单列 `hourly/daily/weekly/monthly` 及 `/etc/crontab` 中 `run-parts` 自定义目录候选脚本的可执行位、文件名是否含 `.`、符号链接目标与默认 `run-parts` 执行约定标记，避免把 `.bak`/`.dpkg-dist` 等非执行文件误当有效任务）
- `persistence.init_openrc`（SysV `init.d`/`rc.local`/`rc*.d` 软链 + OpenRC runlevel 软链与 `conf.d`；另镜像并解析网络状态切换钩子 `network_hook_files.json`：NetworkManager `dispatcher.d`（含 `pre-up`/`pre-down`/`no-wait` 子目录）、`if-up.d`/`if-down.d`、DHCP enter/exit hooks、PPP ip-up/down hooks，附可执行位与软链信息，不执行脚本）
- `persistence.shell_xdg`（系统与用户 profile/rc、X11 `Xsession.d`/`xprofile`/`xinitrc`、MOTD 脚本、XDG autostart 原样复制与 `Exec=` 提取；`xdg_autostart_effective.json` 计算同名 `.desktop` 用户覆盖与 `Hidden=true` 遮蔽关系、`OnlyShowIn`/`NoDisplay` 客观字段，并扫描 `/usr/share/applications` 与 `/usr/local/share/applications` 的 `.desktop` `Exec=`（含 `--load-extension` 参数提取））
- `persistence.kernel_hooks`（modprobe.d `install`/`remove` 指令、modules-load 模块行计数；udev 覆盖全部 5 个目录含 `/run`、`/usr/local/lib`，按文件名跨目录优先级与空文件/`/dev/null` mask 判定后输出 `udev_effective_actions.jsonl` 解析 `RUN{program}`/`RUN{builtin}`/`IMPORT{program}`/`PROGRAM`/`WANTS` 并支持续行；`ld_so_config_summary.json` 解析 `ld.so.preload` 条目、`ld.so.conf` 及 `ld.so.conf.d` 递归 `include` glob 根内展开防环与搜索目录；`alternatives_symlinks.json` 列出 `/etc/alternatives` 软链词法根内解析目标及目标存在性）
- `persistence.dbus_polkit`（DBus system-services `Exec=` 激活配置与 polkit rules/actions，仅 strict）
- `persistence.web`（nginx/apache/lighttpd 配置文件与站点配置，排除日志与大缓存，仅 strict；无 Web 服务记 NA）
- `fidelity.orphan_exe`（已 unlink 活进程二进制与 memfd 本体救援，单文件硬上限 100 MiB 精确截断到上限不越界多写，lite 只记元数据）
- `fidelity.deleted_open`（`lsof +L1` 原生等价：普通已删打开文件与 memfd fd 句柄直读恢复，按 inode 去重、单文件 64 MiB/总 512 MiB 预算，仅 strict）

### P7 清单与元数据（3 项核心 + 4 项默认关闭可选项）
- `inventory.volumes`（mountinfo 解析与网络 FS 标记、`statvfs` 空间（跳过网络 FS 防卡）、块设备容量/型号/序列号、`/dev/disk/by-uuid`/`by-id` 链接清单）
- `inventory.index`（L0 全盘元数据并发队列 walker，分批 `getdents` 处理、`statx` 元数据+btime、**仅对 SUID/SGID 文件读取 `security.capability` xattr，不读取/不哈希普通文件内容**；启动时预计算输出目录规范/绝对路径做纯前缀排除（v0.3.0 起移除逐条 `canonicalize` 系统调用开销）、默认排除 `/proc`/`/sys`/`/dev`/`/run` 与网络文件系统挂载点、`xdev` 不跨其他本地挂载点，`index.jsonl`（权威）+ `index.efu`（Everything 合成盘符派生视图，流式顺序写入不排序）双写导出）
- `inventory.kernel_meta`（BTF vmlinux 与模块 BTF、`/proc/kallsyms`、`/proc/version`、`/sys/kernel/notes` build-id 及地址掩码统计）
- 默认关闭可选 4 项（`--only` 启用）：
  - `config.full_etc`（全 `/etc` 镜像，metadata-only 模式下自动跳过 shadow/SSH 私钥/kubeconfig 凭据文件名并记录跳过数）
  - `filesystem.user_xattr`（`user.*` 扩展属性，含 `user.xdg.origin.url` 下载来源标记）
  - `filesystem.ext_raw`（实验性 ext4 原始 inode 表 + extent 块目录项扫描与路径重建映射，需要 `--raw-device`）
  - `inventory.recursive`（强制递归 CSV 清单兜底）

---

## 4. 输出目录结构与契约

默认在 `--out` 下生成 `Forensic_<IP>_<主机名>/`，启用 zip 时同级生成 `Forensic_<IP>_<主机名>.zip` 和同名前缀 `.custody.json`（如 `Forensic_1.2.3.4_h.custody.json`）以及证据根内 `custody.json`。

核心文件：

- `manifest.jsonl`：权威产物记录，每行一个 JSON。路径字段 `path` 是包内 POSIX 相对路径（状态行/NA 项 `path=""` 不占 closure），关键字段：`collector`、`status`（`collected`/`partial`/`skipped`/`failed`/`not_applicable`/`inventory_only`）、`skip_reason`（如 `TIMEOUT`、`LOG_BUDGET`、`CAP_MISSING`）、`size`/`source_size`、`sha256`/`hash_status`、`source_mtime_ns`、`source_changed`、`in_archive`/`zip_entry`、`contains_secrets`、`contains_pii`、`note`。
- `errors.jsonl`：`severity`（info/warn/error/fatal）、`action`（`miss`/`degraded`/`skipped`/`failed`/`note`）、`reason_code`、`errno`、`source_path`、`message`。同 key 降级可累计 `count`。
- `summary.json` / `summary.txt`：运行汇总（固定字段顺序 summary.txt 方便 diff）、退出码、按状态计数、逐 collector 状态与耗时、`timed_out` 标志、归档校验摘要、`integrity`（manifest/errors/collection.log SHA-256 与 `evidence_root_sha256`）。
- `manifest_root.json`：三个元数据文件哈希与 `evidence_root_sha256`（定义为所有证据载荷 `<sha256>  <包内相对路径>\n` 排序后拼接串的 SHA-256）。
- `raw_meta.jsonl`：复制文件的原始权限、uid/gid、ctime/mtime/atime、ACL xattr hex、SELinux context、file capabilities 解码。
- `machine/`、`capability` 相关文件、`raw/` 按原绝对路径镜像的原始证据、`readable/` 客观文本视图。
- `collection.log`：UTC 时间戳逐行 flush 的人类可读过程日志。

### 兼容五件套

| 文件 | 格式与说明 |
|---|---|
| `_COLLECTION_TIME.txt` | 开始/结束时间、IANA 时区、UTC 偏移、UID/GID、CapsEff、SELinux、boot_id、容器标记；非 root 末尾写「非 root 采集,覆盖受限」 |
| `_COLLECT_FOOTPRINT.txt` | `时间<TAB>[NATIVE] 动作` 原生模块/采集行为记录（隔离 worker 起止、打包、收尾） |
| `_COLLECT_ERRORS.log` | 只把 `action=failed` 投影为 `[YYYY-MM-DD HH:MM:SS] FAIL (exit=N) collector: msg`，`miss` → `MISS`，其余 → `NOTE`，兼容旧的 `grep -c '] FAIL '` 统计 |
| `_HASH_MANIFEST.txt` | 纯证据载荷行 `<sha256>  <绝对路径>`（双空格，兼容 sha256sum 解析）+ 分隔线 + `MANIFEST_ROOT_SHA256=<hash>` |
| `_SYMLINKS.txt` | 链接关系 `link -> target` 清单（复制文件时已尽力捕获持久化与配置软链） |

### 根哈希精确定义与手工复核

`MANIFEST_ROOT_SHA256` 的精确含义：写完所有 `<sha256>  <绝对路径>` 行之后、追加末尾分隔行和 `MANIFEST_ROOT_SHA256=` 行**之前**，`_HASH_MANIFEST.txt` 完整字节内容的 SHA-256。用下面两行 Python 在分析机复算即可（取最后一次 48 字节 `=` 分隔线的起点之前切片 `b[:sep]`）：

```python
import hashlib
b = open('_HASH_MANIFEST.txt', 'rb').read()
sep = b.rfind(b'================================================')
print('computed:', hashlib.sha256(b[:sep]).hexdigest())
print('claimed :', [l for l in b.decode().splitlines() if l.startswith('MANIFEST_ROOT_SHA256=')][0])
```

本公式已在 Ubuntu VM 的 2404 行真实清单上验证一致。

`custody.json` 记录：运行/主机/工具版本信息、zip 路径名、归档总大小、`archive_sha256`（写 zip 后计算，不存在循环引用，因为 custody 放在 zip 外面）、逐文件 `artifact_id`/`path`/`size`/`compressed_size`/`sha256`/`crc32`/`method`、closure 对账（`expected/actual/missing/extra/duplicate/verified`）、`manifest_root_sha256`（此处记录的是最终 `manifest.jsonl` 文件 SHA-256 供追溯）与 `evidence_root_sha256`。

---

## 5. 归档打包、`verify` 与签名交接建议

1. 现场执行 `strict`（默认 `--zip`）或显式 `--zip`；zip 放在证据目录同级避免把自己打进自己。
2. 打包后立即自动执行一次快速 closure + CRC32 对账并把结果写进 `custody.json`；任何打包/closure 失败返回**退出码 5** 并保留证据目录。
3. 交接时把 `.zip` 与同名前缀 `.custody.json` **一起拷贝**。若需防抵赖/防篡改：
   - 证据在干净中转/分析机解包验真后重新打包，或直接在干净机对回收的证据包归档计算签名：在干净机 `linuxinfosc keygen --out mykey`，再 `linuxinfosc sign Forensic_xxx.zip --key mykey.priv.pem`（私钥绝不上失陷机！）；
   - 把 `mykey.pub.pem` **通过独立可信渠道**交给复核人；
   - 复核人执行 `linuxinfosc verify Forensic_xxx.zip --deep --pub mykey.pub.pem`——同时校验签名与逐文件 SHA-256，退出码 0 且 `"verified": true` 才算通过。
4. `verify` 不带 `--pub` 时若 `<zip>.pub.pem` 存在会验 TOFU 签名并在 stderr 明确打印 `WARNING: ... TOFU` 提示；没有公钥却有 `.sig` 时拒绝判通过（退出码 5）。

---

## 6. `--sensitive` 策略明细

| 数据类别 | `metadata-only`（默认） | `full` |
|---|---|---|
| `/etc/shadow`、`gshadow` | 只解析内存中的密码状态分类（`set/empty/locked/nologin-hash`）与天数/元数据，不复制文件、不落哈希字符串 | 复制原文件进 `raw/etc/`，`contains_secrets=true` |
| 用户与系统 SSH 私钥、WireGuard 密钥、`~/.ssh` 未知私密文件 | 只记元数据（路径/大小/权限/mtime），公钥和配置正常复制 | 复制私钥内容并标 `contains_secrets=true` |
| kubeconfig（`kubelet.conf`/`admin.conf`/`~/.kube/config`）、`~/.docker/config.json`、云 CLI 凭据、`.netrc` 等 | 只写 `sensitive/credentials_inventory.json` 清单（`content_collected:false`） | 复制内容并标 secrets |
| 容器 `config.v2.json`（含 `Env` 环境变量数组） | **始终复制但标 `contains_secrets=true`**（容器配置是核心取证证据，其 Env 可能含口令，交接时注意保密） | 同左 |
| 云助手/云扩展下发脚本、`cloud-init` 脚本与 `user-data.txt` | **默认复制原文并标 `contains_secrets=true`**（脚本正文是排查带外入侵与引导后门的直接证据，脚本可能内嵌口令；二进制与私钥扩展名跳过） | 同左 |
| IMDS 探测（`machine/imds.json`） | 只写实例 ID、region/AZ、VPC、角色名与 STS 的 **AccessKeyId + Expiration**；Secret/Token 原文不落盘，绝不请求 `user-data` 或 OAuth Token 端点 | 角色凭证完整 JSON 另存 `machine/imds_*_credentials_full.json` 并标 `contains_secrets=true` |

所有 `contains_secrets=true` 的文件在严格档打包后都在同一个 zip 内——严格档 zip 含高敏感原始材料，请勿未授权外传。

---

## 7. 超时、磁盘安全线与退出码

### 7.1 超时档

- `T-S` 默认 30s，`T-M` 默认 120s，`T-L` 默认 600s，`T-XL` 默认 1800s；ETW/trace 单独用 `--duration` 控制时长。
- 所有 job **默认都在独立 worker 子进程**中运行（通过 `/proc/self/exe` exec 自身 `__worker`，不启动 `/bin/sh` 或任何外部工具）。
- 到超时阈值主进程向 worker 发 `SIGTERM`，2 秒内未退出再发 `SIGKILL`；worker 在被杀前已通过流式 sink 写入记录且落盘的文件全部保留并并入 `manifest.jsonl`，另外写一条 `status=skipped, skip_reason=TIMEOUT` 记录，`summary.collectors[id].timed_out=true`。
- 非零失败但有部分证据保留时退出码为 `1`（`--on-timeout abort` 触发全局取消则为退出码 `3`）。单纯 `not_applicable`（正常无此功能/文件不存在）不会导致退出码 1。

### 7.2 磁盘安全线

- 阈值：`max(输出卷总容量的 10%, 2 GiB)`。
- 启动检查：低于安全线默认拒绝启动，返回**退出码 2** 并在 stdout 输出 `exit_reason` 含 `DISK_LOW` 的 `summary` JSON（`--ack-disk-low` 明确确认后可继续）。
- 运行中：每次启动新 job 前和运行隔离 worker 期间都复查空间；跌破安全线（或确认后跌破 2 GiB 硬底线）停止启动新 job / 终止当前 worker，收尾写 `summary.json` 并以退出码 `1` 结束，`disk_low_stopped=true`、`exit_reason=DISK_LOW`。
- 打包前再次检查磁盘空间（低于 2 GiB 硬底线跳过打包并标 `archive.skipped_reason=DISK_LOW`，不删证据目录）。

### 7.3 退出码总表

| 退出码 | 含义 |
|---|---|
| 0 | 全部正常完成（`not_applicable` 不计失败） |
| 1 | 部分完成：有 `skipped`（超时/预算跳过）或 `failed` 记录 |
| 2 | 致命启动或输出错误：输出目录不可创建、启动时低磁盘未确认、I/O 致命异常 |
| 3 | 用户中止（Ctrl-C/SIGINT/SIGTERM）或 `--on-timeout abort` 触发收尾，已完成证据已写入清单 |
| 4 | 参数配置错误（未知参数、无效档位、`--only` 写了不存在的 collector ID、参数缺值） |
| 5 | 归档打包/closure/深度校验失败或签名验证失败；证据目录和原 zip 一律保留 |

---

## 8. 离线 Live USB / 云磁盘快照底层采集

1. 用可信只读 Live Linux U 盘启动目标机（使原系统里的 LKM/eBPF rootkit 不在当前内核运行）。
2. 先用块只读保护或严格只读无日志重放方式挂载目标盘（二选一或在客户授权下组合）：
   - 在 Live 系统上用系统自带工具对块设备设置只读（如 `blockdev --setro /dev/sdXN`）；本采集器 `filesystem.ext_raw` 以 `O_RDONLY` 打开，不执行写操作；
   - 挂载时用 `mount -o ro,noload /dev/sdXN /mnt/target`（**`noload` 必须加**，防止 ext4 挂载 `ro` 时仍重放日志写入目标盘！）。
3. 采集挂载目录中的逻辑证据：
   `./linuxinfosc collect --profile standard --offline-root /mnt/target --out /mnt/usb_out --no-zip`
   - 安全细节：离线根内符号链接采用根内容纳解析，不会跟随绝对软链读到 Live USB 本机 `/etc`；同时所有证据输出目录权限为 `0700`、证据文件为 `0600`（防止 root 采集的敏感证据被失陷机普通本地用户读取），写入临时文件拒绝跟随符号链接；CSV 清单导出对公式前缀字符做转义（`.efu` 保持 Everything 原格式不改动）。
4. 对整块 ext4 分区/快照做原始 inode 扫描（绕过 VFS 挂载遮蔽与目录项隐藏，找未复用已删 inode）：
   `./linuxinfosc collect --profile custom --only filesystem.ext_raw --raw-device /dev/sdXN --out /mnt/usb_out_raw --no-zip`
5. 云主机免重启方案：优先在原机跑 `standard`/`quick` 多源快照，再在云控制台由客户对系统盘/数据盘打**磁盘快照**并挂载到干净分析机，在干净机上对挂载根用 `--offline-root` 或对原始卷文件用 `--raw-device` 分析（VM 内存快照用 hypervisor dump/云内存快照，离线交给 Volatility 3 或 mquire，配合现场已采的 `kernel_meta/` BTF 与 `raw/proc/kallsyms` 辅助 KASLR 定位）。

---

## 9. Legacy 脚本使用与不可信标记

`LinuxInfoSC-Legacy.sh` 默认输出 `<输出基目录>/LinuxSC_<IP>_<主机名>/`（同名加时间后缀）。常用参数：`--profile quick|lite|standard|strict`、`--out <基目录>`、`--only proc,network,...`、`--skip ...`、`-Hash`（严格 `sha256sum` 清单，目标缺 `sha256sum` 时如实记 MISS 并降级声明 `Mode=DEFAULT_NO_HASH`）。

读取优先级说明：
- `/proc` 进程 status/cmdline/environ/maps/stack、网络 `/proc/net/tcp*` 十六进制解析：用 **bash 内建**完成，即使 `ps`/`ss`/`cat`/`grep`/`awk`/`date` 全被替换或删除也能产出 `ProcInfo/proc_builtin_table.tsv` 和 `Network/proc_net_builtin_parsed.tsv`。
- 软链目标（`readlink`）、二进制原样复制（`cp -a`）、`stat`、`sha256sum` 等 bash 内建无法替代的动作用外部命令：全部通过 `ext_cp`/`ext_run` 写 `_COLLECT_FOOTPRINT.txt` 与 `_EXTERNAL_CMD_USAGE.txt`（标注 `untrusted_tool_source=true`）。分析人员对这些外部工具产出的列（如 `*_untrusted.txt`、ps 参考表）按「目标机工具视角，可信度待交叉验证」对待。
- Legacy 脚本兼容 bash 4.2（CentOS 7），不在 `/tmp` 建临时文件，**绝不执行 `rm` 删除任何文件**，命令 stderr 原文保留在 `_work_stderr/` 并纳入严格哈希清单。
