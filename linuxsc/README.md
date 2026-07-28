# LinuxSC —— Linux 应急响应采集脚本

WinInfoSC.bat（Windows 采集端）的 Linux 姊妹篇。纯 POSIX bash 单文件、无外部依赖（只用系统自带命令），只读取向、按易失序采集，与分析端摄取管线零适配对接。

> **测试状态声明（诚实标注）**：本脚本已在 **Windows Git Bash 降级路径**完成实测（绝大多数 Linux 命令不存在，恰好验证「command -v 探测 + 错误日志 + 不中止」健壮性与四个契约文件格式）；`bash -n` 语法检查通过；shellcheck 本机不可用未跑。**真实 Linux 发行版测试待补——Ubuntu / CentOS / 麒麟**。

## 用法

```bash
chmod +x LinuxSC.sh
sudo ./LinuxSC.sh [输出基目录]   # 默认当前目录；建议挂载 U 盘后指定到 U 盘
```

产物：`<输出基目录>/LinuxSC_<IP>_<主机名>/`

## 无 root 降级说明

- 非 root 运行时给出警告但**继续降级跑**，绝不退出
- 受限范围：`/proc` 他进程数据、`/var/spool`（cron/at spool 权限）、conntrack、iptables/nft、dmesg、部分 `/var/log`、`dd` 样本恢复、debugfs/xfs_db 直读
- `_COLLECTION_TIME.txt` 末尾注明「非 root 采集，覆盖受限」；每个受限点逐条记入 `_COLLECT_ERRORS.log`（零静默缺口）

## 产物清单（输出目录内）

| 文件/目录 | 内容 |
|---|---|
| `_COLLECTION_TIME.txt` | 采集开始时刻（`date '+%Y/%m/%d %A %H:%M:%S'`）+ 时区（timedatectl，无则 `date %Z%z` 退化）|
| `_COLLECT_FOOTPRINT.txt` | 逐命令足迹：`YYYY-MM-DD HH:MM:SS<TAB>命令行`（固证哈希循环只记一条汇总；`/proc` 逐进程提取循环记一条逻辑命令，循环内 `dd` 恢复逐条另记）|
| `_COLLECT_ERRORS.log` | `[时刻] FAIL (exit=N) 命令`（附 stderr 摘要）+ `[时刻] MISS 说明`（路径不存在/工具缺失等缺口，与失败区分）|
| `_HASH_MANIFEST.txt` | 全产物 SHA256：`<hash>  <绝对路径>`（双空格，sha256sum 契约格式）+ `MANIFEST_ROOT_SHA256` 根哈希锚点 |
| `ProcInfo/` | /proc：exe 软链清单与 (deleted) 过滤、memfd fd、maps 可疑可执行段、environ LD_PRELOAD（空 environ 标 IOC）、cmdline/comm/exe 三方对比表、status 全量、ps PID vs /proc PID 差集、shm/tmp 列示、lsof +L1、core_pattern、ptrace_scope、ps auxwwf、pstree |
| `Network/` | `ss -tuanp` + `netstat -tuanp` 双采、`/proc/net/{tcp,tcp6,udp,udp6,packet,unix}` 原始留存、conntrack -L、iptables-save、iptables -t nat -L -n、nft ruleset、resolv.conf、:53 归属 |
| `Kernel/` | dmesg、dmesg taint、tainted、lsmod//proc/modules//sys/module 三源 + 差集（隐藏模块） |
| `Persistence/` | spec §二 持久化全表镜像复制（cron/at/systemd/shell 配置/ld.so/SSH keys/RC/内核模块/udev/motd/PAM/XDG autostart/sshrc），含 crontab 逐用户、atq、systemctl 清单、pam_exec 行 |
| `Logs/` | /var/log 全量列示 + auth.log/secure/messages/syslog/wtmp/btmp/audit/journal 复制、journalctl -xe 与全量 short-iso 双导出、sshd 单元日志、last/lastb/lastlog |
| `SSH/` | sshd_config(+ .d)、`sshd -T` 生效配置、ldd sshd、sshrc、逐用户 ~/.ssh 权限列示 + authorized_keys{,2}/rc 复制 |
| `SystemInfo/` | uname/os-release/hostnamectl/uptime、passwd/group 复制、shadow/gshadow **仅行数+mtime 元数据**（安全纪律：绝不复制，不取哈希材料）|
| `RootkitHunt/` | P1 专项：`grep packet_recvmsg /proc/*/stack`、/proc/net/packet、packet socket fd 对照、rpm -Va / debsums（无 debsums 记缺口 + dpkg -V 兜底）、Ebury 特征库列示、bpftool prog/map/link/net、/sys/fs/bpf、ip -d link、debugfs/xfs_db 直读 ld.so.preload |
| `RecoveredBinaries/` | deleted exe / memfd fd 的 `dd` 恢复样本（单样本限 20MB：bs=1M count=20）|
| `Containers/` | P2：docker/podman 存在时 images/ps -a/inspect 摘要 |

## 与 WinInfoSC.bat 的契约一致性

- 同四契约文件：`_HASH_MANIFEST.txt` / `_COLLECTION_TIME.txt` / `_COLLECT_ERRORS.log` / `_COLLECT_FOOTPRINT.txt`
- manifest 行格式 `<hash>  <绝对路径>`（手工拼双空格，不依赖 sha256sum 平台相关模式标记）+ `MANIFEST_ROOT_SHA256=` 根哈希，与 Windows 端 certutil 清单同构
- 足迹格式 `YYYY-MM-DD HH:MM:SS<TAB>命令行`，固证循环只记一条汇总——与 bat 的 `:fp`/certutil 纪律一致
- 失败日志 `[时刻] FAIL (exit=N) 命令` 与 bat 的 `:fail` 同格式；Linux 端增加 `MISS` 记录类型区分「路径不存在（常态）」与「命令失败」
- 同哲学：只读取向、易失序、不安装任何东西、逐命令可见、零静默、单点失败不中止

## 与 spec（LINUXSC_SPEC.md §三）对账

- **P0 全覆盖**：/proc 关键数据、ss/netstat 双采 + /proc/net 原始、conntrack/iptables/nft、dmesg/tainted/模块三源、持久化 §二全表、/var/log 关键日志 + journal 双导出 + last/lastb、SSH 全套、系统信息、ps/pstree
- **P1 全覆盖**：packet_recvmsg stack、包完整性校验（rpm -Va / debsums，debsums 缺失记缺口并以 dpkg -V 兜底）、bpftool 四项 + /sys/fs/bpf + ip -d link、dd 恢复（20MB 上限）、debugfs/xfs_db 直读
  - P1-6 avml 内存转储：spec 注明「不进默认档」，按规格未做
- **P2**：容器项已做（docker/podman images/ps/inspect 摘要）；云代理日志、auditd 规则、XDG GUI 会话细项、ESXi/IoT 变体未做（任务范围只要求容器项）

## 已知限制

1. **未在真实 Linux 实测**——Git Bash 的 `/proc` 为 MSYS 模拟，/proc 相关采集逻辑（逐进程循环、dd 恢复、debugfs 设备定位）需在 Ubuntu/CentOS/麒麟上补测
2. shellcheck 未跑（本机不可用），仅 `bash -n` 通过
3. 非 GNU 环境（busybox/alpine）：`cp -a`、`stat -c`、`ps auxwwf`、`find -print0` 等 GNU 扩展语法可能退化——失败会逐条进 `_COLLECT_ERRORS.log`，不会中止
4. xfs_db 直读仅做 /etc 目录项列示对照（xfs 文件内容提取不保证），ext 系 debugfs 可完整 cat
5. 容器 inspect 用 `--format` 摘要而非全量 JSON（控制产物体积）
6. 时区退化路径（无 timedatectl）在极小系统上 `%Z` 可能为空，仅剩 `%z` 偏移

## v1.1(2026-07-28, 五样本实测修复)

- `/proc` 扫描误报 FAIL:ls/grep 遇 PID 竞态消失 exit=2 属「部分可达快照」非失败,
  新增 runshp 容忍(rc∈0/1/2 记 MISS,rc≥3 才 FAIL),coredumpctl 无转储 exit=1 同理
- 老 systemd 无 `timedatectl show -p`(hw/CentOS 实测):退化链 全文提取→date %Z(%z),
  Timezone 行必出
- PATH 补 /usr/sbin:/sbin(deb 系 sudo 环境 sshd/iptables 探测不再误报)
- 新增 `_SYMLINKS.txt`(link→target 全清单):修 find -type f 的 symlink 契约盲区,
  manifest 头注明「type l 不参与哈希固证」

## v1.2(2026-07-28, CloudAgents 云代理采集)

- 新增 `CloudAgents/` 采集段(依据 CLOUD_AGENTS.md 调研):P0 必采(aegis/YunJing/
  hostguard/青藤/安全狗/深信服/亚信/MDE/osquery/Wazuh/AWS-SSM)、P1 有则采(Azure/GCP
  缓冲/falco/uniagent/barad 等)、P2 只记存在性(cloudmonitor/zabbix 等)
- 单目录 >200MB 防爆包:只采 *.log/*.txt/*.json + 全量列清单留证
- `CloudAgents/_presence.txt` 逐代理 FOUND/MISSING 登记(代理存在性本身是证据:
  代理被杀/禁用即 IOC);全无时如实记 MISSING,不静默
