#!/bin/bash
# ===============================================================
#                    L I N U X S C
#         Linux Host Forensic Collector (应急响应采集端)
#         姊妹篇: WinInfoSC.bat (Windows 采集端)
#  编写依据: LINUXSC_SPEC.md (采集规格书 §一/§二/§三/§四)
#  用法: chmod +x LinuxSC.sh && sudo ./LinuxSC.sh [输出基目录]
#  可选环境变量: LINUXSC_RPM_VA_ALL=1 — 追加全量 rpm -Va (分钟级, 默认只校关键包)
#  输出: <基目录>/LinuxSC_<IP>_<主机名>/
#  契约文件(与分析端摄取管线零适配对接, 格式对齐 WinInfoSC.bat):
#    _COLLECTION_TIME.txt    采集开始时刻 + 时区
#    _COLLECT_FOOTPRINT.txt  逐命令足迹 (时间<TAB>命令行)
#    _COLLECT_ERRORS.log     失败/缺口清单 (零静默)
#    _HASH_MANIFEST.txt      全产物 SHA256 固证清单
#  纪律: 只读取向, 按易失序采集; 不安装任何东西; 单命令失败不中止
# ===============================================================

# set -u: 未定义变量即报错(防拼写事故); 不用 set -e: 单点失败绝不中止
set -u

SCRIPT_VER="1.4"

# v1.4 增补: 持久化清单加 /etc/ss5 /etc/openvpn /etc/sysconfig(代理/VPN/
# 隧道类服务配置面; sysconfig 为 RHEL 系目录, deb 系无则 MISS 如实记)

# v1.1 修复: 补 sbin 路径——sshd/iptables/vipw 等在 /usr/sbin|/sbin,
# deb 系最小 PATH(尤其 sudo 环境)常不含, 致 sshd -T 等探测误报「不存在」
PATH="$PATH:/usr/sbin:/sbin"
export PATH

# ================================================================
# 全局状态
# ================================================================
BASE_DIR="${1:-$PWD}"            # 输出基目录: 参数1 或 当前目录(建议挂载 U 盘)
OUTDIR=""                        # 实际输出目录(建目录后确定)
FPLOG=""                         # 足迹文件(先放基目录, 建好输出目录后移入)
FAILLOG=""                       # 失败日志
ERRTMP=""                        # 单条命令 stderr 暂存
IS_ROOT=0
[ "$(id -u 2>/dev/null || echo 9999)" = "0" ] && IS_ROOT=1

# ================================================================
# 函数: now —— 统一时间戳 (YYYY-MM-DD HH:MM:SS, 本地时间)
# ================================================================
now() {
    date '+%Y-%m-%d %H:%M:%S'
}

# ================================================================
# 函数: fp —— 采集足迹自报告: 每条命令执行前记 时间<TAB>命令行
#   与分析端 collector footprint 标注对接; 固证哈希循环只记一条汇总
#   注: 对 /proc/[0-9]* 的逐进程提取循环, 循环体本身作为一条逻辑命令记录
#       (循环内若产生 dd 恢复等实质性固证动作, 仍逐条记录)
# ================================================================
fp() {
    printf '%s\t%s\n' "$(now)" "$1" >> "$FPLOG"
}

# ================================================================
# 函数: logfail —— 失败命令进 _COLLECT_ERRORS.log
#   格式: [时刻] FAIL (exit=N) 命令  (对齐 WinInfoSC.bat :fail)
#   附 stderr 摘要(缩进), 便于离线诊断, 零静默
# ================================================================
logfail() {
    local rc="$1"; shift
    printf '[%s] FAIL (exit=%s) %s\n' "$(now)" "$rc" "$1" >> "$FAILLOG"
    if [ -s "$ERRTMP" ]; then
        sed 's/^/    stderr: /' "$ERRTMP" | head -5 >> "$FAILLOG"
    fi
    : > "$ERRTMP"
}

# ================================================================
# 函数: logmiss —— 缺口/不存在记录(非命令失败, 属常态或环境缺口)
#   格式: [时刻] MISS 说明  —— 与 FAIL 区分, 供分析端识别覆盖缺口
#   例: 持久化路径不存在(常态)、debsums 未安装(校验缺口)、非 root 受限
# ================================================================
logmiss() {
    printf '[%s] MISS %s\n' "$(now)" "$1" >> "$FAILLOG"
}

# ================================================================
# 函数: run —— 探测 + 执行一条简单命令(argv 形式), 输出重定向到文件
#   用法: run <输出文件> <命令> [参数...]
#   执行前 fp 记足迹; command -v 探测, 缺失记 FAIL(exit=127) 跳过;
#   非零退出记 FAIL; 绝不中止脚本
# ================================================================
run() {
    local out="$1"; shift
    local cmdline="$*"
    fp "$cmdline"
    if ! command -v "$1" >/dev/null 2>&1; then
        logfail 127 "$cmdline (探测: 命令 '$1' 不存在)"
        return 1
    fi
    "$@" > "$out" 2> "$ERRTMP"
    local rc=$?
    if [ $rc -ne 0 ]; then
        logfail "$rc" "$cmdline"
        return $rc
    fi
    : > "$ERRTMP"
    return 0
}

# ================================================================
# 函数: runap —— 同 run, 但输出为追加模式(>>)
# ================================================================
runap() {
    local out="$1"; shift
    local cmdline="$*"
    fp "$cmdline"
    if ! command -v "$1" >/dev/null 2>&1; then
        logfail 127 "$cmdline (探测: 命令 '$1' 不存在)"
        return 1
    fi
    "$@" >> "$out" 2> "$ERRTMP"
    local rc=$?
    if [ $rc -ne 0 ]; then
        logfail "$rc" "$cmdline"
        return $rc
    fi
    : > "$ERRTMP"
    return 0
}

# ================================================================
# 函数: runsh —— 探测 + 执行一条 shell 命令串(含管道/glob/重定向)
#   用法: runsh <输出文件> <探测命令名> <shell命令串>
#   足迹记录的就是实际执行的命令串(bash -c 原样执行, 所见即所跑)
# ================================================================
runsh() {
    local out="$1" probe="$2" cmdline="$3"
    fp "$cmdline"
    if ! command -v "$probe" >/dev/null 2>&1; then
        logfail 127 "$cmdline (探测: 命令 '$probe' 不存在)"
        return 1
    fi
    bash -c "$cmdline" > "$out" 2> "$ERRTMP"
    local rc=$?
    if [ $rc -ne 0 ]; then
        logfail "$rc" "$cmdline"
        return $rc
    fi
    : > "$ERRTMP"
    return 0
}

# ================================================================
# 函数: runshf —— runsh 的过滤型变体(grep 过滤采集专用)
#   grep 无命中返回 exit=1 属"无发现"而非失败, 不记 FAIL;
#   exit>=2 (真错误: 文件不可读/参数错等) 仍记 FAIL, 零静默
# ================================================================
runshf() {
    local out="$1" probe="$2" cmdline="$3"
    fp "$cmdline"
    if ! command -v "$probe" >/dev/null 2>&1; then
        logfail 127 "$cmdline (探测: 命令 '$probe' 不存在)"
        return 1
    fi
    bash -c "$cmdline" > "$out" 2> "$ERRTMP"
    local rc=$?
    if [ $rc -ge 2 ]; then
        logfail "$rc" "$cmdline"
        return $rc
    fi
    : > "$ERRTMP"
    return 0
}

# ================================================================
# 函数: runshp —— runsh 的 /proc 竞态容忍变体(v1.1)
#   扫描 /proc/[0-9]* 时 PID 边扫边消失是常态(ls 对消失项报 exit=2、
#   grep 对可读性竞态报 exit=2), 数据实为「部分可达快照」而非失败。
#   rc∈{0,1,2} 均视为完成, rc>0 时记一条 MISS 说明(不污染 FAIL 语义);
#   rc>=3 仍是真错误记 FAIL。其余场景请用 runsh/runshf。
# ================================================================
runshp() {
    local out="$1" probe="$2" cmdline="$3"
    fp "$cmdline"
    if ! command -v "$probe" >/dev/null 2>&1; then
        logfail 127 "$cmdline (探测: 命令 '$probe' 不存在)"
        return 1
    fi
    bash -c "$cmdline" > "$out" 2> "$ERRTMP"
    local rc=$?
    if [ $rc -ge 3 ]; then
        logfail "$rc" "$cmdline"
        return $rc
    fi
    [ $rc -gt 0 ] && logmiss "/proc 竞态非零退出(exit=$rc, 数据为部分可达快照): $cmdline"
    : > "$ERRTMP"
    return 0
}

# ================================================================
# 函数: copy_src —— 持久化/日志文件级打包复制(镜像目录树)
#   用法: copy_src <镜像根> <源路径>
#   源不存在 → MISS 记录(常态, 非失败); 权限不足等复制失败 → FAIL
#   保持源路径结构, 便于分析端按原路径对照
# ================================================================
copy_src() {
    local mirror="$1" src="$2"
    if [ ! -e "$src" ]; then
        logmiss "路径不存在(常态,跳过复制): $src"
        return 0
    fi
    local dest="$mirror$(dirname "$src")"
    mkdir -p "$dest"
    fp "cp -a $src → $dest/"
    cp -a "$src" "$dest"/ 2> "$ERRTMP"
    local rc=$?
    if [ $rc -ne 0 ]; then
        logfail "$rc" "cp -a $src $dest/"
        return $rc
    fi
    : > "$ERRTMP"
    return 0
}

# ===============================================================
# 横幅 + 权限检查(非 root 警告但降级继续, 对齐 spec §四)
# ===============================================================
echo "***************************************************************"
echo ""
echo "                       L I N U X S C"
echo "             Linux Host Forensic Collector v${SCRIPT_VER}"
echo "                       by ye-mengwen"
echo ""
echo "***************************************************************"
echo ""

if [ $IS_ROOT -eq 0 ]; then
    echo "[!] 警告: 当前非 root 运行, 采集将降级执行"
    echo "    受限范围: /proc 他进程数据、/var/spool、conntrack、iptables、"
    echo "              dmesg、部分日志、dd 样本恢复、debugfs 直读 等"
    echo "    脚本会继续跑, 缺口逐条记入 _COLLECT_ERRORS.log"
    echo ""
fi

# ===============================================================
# 确定输出目录名: LinuxSC_<IP>_<主机名>/
# IP 取主用网卡地址; 取不到则 noip (对齐 WinInfoSC.bat 命名逻辑)
# ===============================================================
HOSTNAME_SHORT="$(hostname 2>/dev/null || echo unknown)"
IP_ADDR=""
if command -v hostname >/dev/null 2>&1; then
    IP_ADDR="$(hostname -I 2>/dev/null | awk '{print $1}')"
fi
if [ -z "$IP_ADDR" ] && command -v ip >/dev/null 2>&1; then
    IP_ADDR="$(ip -4 route get 1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1)}' | head -1)"
fi
[ -z "$IP_ADDR" ] && IP_ADDR="noip"

mkdir -p "$BASE_DIR"
OUTDIR="$BASE_DIR/LinuxSC_${IP_ADDR}_${HOSTNAME_SHORT}"
mkdir -p "$OUTDIR"
# 绝对路径化, 保证 manifest 中路径为绝对路径(契约要求)
OUTDIR="$(cd "$OUTDIR" && pwd)"

FPLOG="$OUTDIR/_COLLECT_FOOTPRINT.txt"
FAILLOG="$OUTDIR/_COLLECT_ERRORS.log"
ERRTMP="$OUTDIR/.linuxsc_stderr.tmp"
: > "$ERRTMP"

# 足迹文件头(对齐 WinInfoSC.bat 头部格式)
{
    echo "LinuxSC Collector Footprint v${SCRIPT_VER} - 采集端执行命令自报告"
    echo "Format: YYYY-MM-DD HH:MM:SS [TAB] CommandLine"
    echo "Host=${HOSTNAME_SHORT} IP=${IP_ADDR} Generated=$(now)"
} > "$FPLOG"

# 失败日志头(对齐 WinInfoSC.bat 头部格式)
{
    echo "LinuxSC Forensic Collection - Failed Commands Log"
    echo "Host=${HOSTNAME_SHORT} IP=${IP_ADDR} Generated=$(now)"
    echo "============================================================"
    if [ $IS_ROOT -eq 0 ]; then
        logmiss "非 root 采集: /proc 他进程、/var/spool、conntrack、iptables、dmesg 等覆盖受限(降级运行)"
    fi
} > "$FAILLOG"

# ===============================================================
# 采集时刻 + 时区(_COLLECTION_TIME.txt, 契约文件)
# 格式对齐 WinInfoSC.bat: 开始时刻 + 时区信息
# ===============================================================
{
    echo "LinuxSC Collection Started: $(date '+%Y/%m/%d %A %H:%M:%S')"
} > "$OUTDIR/_COLLECTION_TIME.txt"
if command -v timedatectl >/dev/null 2>&1; then
    fp "timedatectl show -p Timezone"
    if timedatectl show -p Timezone >> "$OUTDIR/_COLLECTION_TIME.txt" 2> "$ERRTMP"; then
        :
    else
        # v1.1 修复: 老 systemd 无 show -p 子命令(hw/CentOS 实测 exit=1)——
        # 退化链: timedatectl 全文 grep → date %Z(%z), 保证 Timezone 行必出
        logmiss "timedatectl show -p 不支持(老 systemd), 退化 timedatectl 全文提取"
        fp "timedatectl | grep 'Time zone' (老 systemd 退化)"
        tz_old="$(timedatectl 2>/dev/null | sed -n 's/.*[Tt]ime *[Zz]one[:：] *\([^ ]*\).*/\1/p' | head -1)"
        if [ -n "$tz_old" ]; then
            echo "Timezone=$tz_old" >> "$OUTDIR/_COLLECTION_TIME.txt"
        else
            logmiss "timedatectl 全文无时区行, 时区退化为 date %Z%z"
            date '+Timezone=%Z(%z)' >> "$OUTDIR/_COLLECTION_TIME.txt" 2>/dev/null
        fi
    fi
    : > "$ERRTMP"
else
    logmiss "timedatectl 不存在, 时区退化为 date %Z%z"
    fp "date +%Z(%z) (时区退化)"
    date '+Timezone=%Z(%z)' >> "$OUTDIR/_COLLECTION_TIME.txt" 2>/dev/null
fi

# 子目录骨架
mkdir -p "$OUTDIR/ProcInfo" "$OUTDIR/Network" "$OUTDIR/Kernel" \
         "$OUTDIR/Persistence" "$OUTDIR/Logs" "$OUTDIR/SSH" \
         "$OUTDIR/SystemInfo" "$OUTDIR/RootkitHunt" \
         "$OUTDIR/RecoveredBinaries" "$OUTDIR/Containers"

echo "[*] Start gathering info, please wait......"
echo "[*] 输出目录: $OUTDIR"
echo ""

# ===============================================================
# 【P0-1 易失态最先】/proc 关键数据 → 内存马/伪装/注入
#   spec §一 1.1: exe/fd 软链清单、maps 可疑可执行段、environ LD_PRELOAD、
#                 cmdline/comm/exe 三方对比、status
# ===============================================================
echo "[*] [P0] /proc 进程态采集(易失, 最先)..."

# exe 软链全量清单 + (deleted) 过滤(BPFDoor /dev/shm 自删除模式)
runshp "$OUTDIR/ProcInfo/proc_exe_links.txt" ls \
    "ls -l /proc/[0-9]*/exe 2>/dev/null"
runshp "$OUTDIR/ProcInfo/proc_exe_deleted.txt" grep \
    "ls -l /proc/[0-9]*/exe 2>/dev/null | grep '(deleted)'"

# fd 软链清单 + memfd(deleted) 过滤(memfd_create 匿名内存马)
runshp "$OUTDIR/ProcInfo/proc_fd_memfd.txt" grep \
    "ls -l /proc/[0-9]*/fd/* 2>/dev/null | grep -E 'memfd.*\(deleted\)'"

# maps 中可疑可执行段: rwxp/r-xp 且路径含 deleted/memfd//dev/shm/anon
runshp "$OUTDIR/ProcInfo/proc_maps_suspicious_exec.txt" grep \
    "grep -E '(rwxp|r-xp).*(deleted|memfd|/dev/shm|anon)' /proc/[0-9]*/maps 2>/dev/null"

# environ 中 LD_PRELOAD/LD_LIBRARY_PATH 提取(逐进程循环, 记一条汇总足迹)
# 空 environ 本身是 IOC(BPFDoor 清 environ), 一并标注
fp "for p in /proc/[0-9]*: tr '\\0' '\\n' < \$p/environ | grep -E 'LD_PRELOAD|LD_LIBRARY_PATH'; 空 environ 标注 IOC"
: > "$OUTDIR/ProcInfo/proc_environ_LD.txt"
for p in /proc/[0-9]*; do
    [ -e "$p" ] || continue
    if [ ! -s "$p/environ" ]; then
        printf '== %s == [IOC] environ 为空 (BPFDoor 类清环境变量特征)\n' "$p" \
            >> "$OUTDIR/ProcInfo/proc_environ_LD.txt" 2>/dev/null
        continue
    fi
    ldhit="$(tr '\0' '\n' < "$p/environ" 2>/dev/null | grep -E 'LD_PRELOAD|LD_LIBRARY_PATH')"
    if [ -n "$ldhit" ]; then
        printf '== %s ==\n%s\n' "$p" "$ldhit" >> "$OUTDIR/ProcInfo/proc_environ_LD.txt"
    fi
done

# cmdline vs comm vs exe 三方对比表(argv[0] 伪装检测: 三者不一致即伪装)
fp "for p in /proc/[0-9]*: 对比 \$p/cmdline(tr '\\0' ' ') vs \$p/comm vs readlink \$p/exe"
{
    printf 'PID\tCOMM\tCMDLINE\tEXE\n'
    for p in /proc/[0-9]*; do
        [ -e "$p" ] || continue
        pid="${p#/proc/}"
        comm_v="$(cat "$p/comm" 2>/dev/null)"
        cmdline_v="$(tr '\0' ' ' < "$p/cmdline" 2>/dev/null)"
        exe_v="$(readlink "$p/exe" 2>/dev/null)"
        printf '%s\t%s\t%s\t%s\n' "$pid" "$comm_v" "$cmdline_v" "$exe_v"
    done
} > "$OUTDIR/ProcInfo/proc_cmdline_comm_exe_compare.txt" 2>/dev/null

# status 全量(含 CapEff/Uid/PPid 等)
runsh "$OUTDIR/ProcInfo/proc_status_all.txt" cat \
    "for p in /proc/[0-9]*/status; do echo \"== \$p ==\"; cat \"\$p\"; done 2>/dev/null"

# ps PID 集 vs /proc PID 集对比(进程隐藏检测: readdir 钩子/LKM)
runsh "$OUTDIR/ProcInfo/proc_ps_pid_diff.txt" ps \
    "ps -eo pid --no-headers 2>/dev/null | awk '{print \$1}' | sort -n > /tmp/.linuxsc_ps_pids.\$\$; ls -d /proc/[0-9]* 2>/dev/null | sed 's|/proc/||' | sort -n > /tmp/.linuxsc_proc_pids.\$\$; echo '--- 仅存在于 /proc (ps 不可见, 疑似进程隐藏) ---'; comm -13 /tmp/.linuxsc_ps_pids.\$\$ /tmp/.linuxsc_proc_pids.\$\$; echo '--- 仅存在于 ps (/proc 不可见, 罕见) ---'; comm -23 /tmp/.linuxsc_ps_pids.\$\$ /tmp/.linuxsc_proc_pids.\$\$; rm -f /tmp/.linuxsc_ps_pids.\$\$ /tmp/.linuxsc_proc_pids.\$\$"

# fileless 暂存区时间戳(/dev/shm /run/shm /tmp /var/tmp, 注意异常老时间戳)
# 部分目录不存在属常态(如 /run/shm), 错误内联进输出, 不算命令失败
runsh "$OUTDIR/ProcInfo/shm_tmp_listing.txt" ls \
    "for d in /dev/shm /run/shm /tmp /var/tmp; do echo \"== \$d ==\"; ls -la \"\$d\" 2>&1; done; true"

# deleted-but-open 文件(lsof +L1, 与 /proc/fd 互补; lsof 非必装, 缺失记 FAIL)
runsh "$OUTDIR/ProcInfo/lsof_deleted_open.txt" lsof \
    "lsof +L1 2>/dev/null"

# coredump 证据(core_pattern 被改也是 IOC) + ptrace_scope(注入面)
run "$OUTDIR/ProcInfo/core_pattern.txt" cat /proc/sys/kernel/core_pattern
# yama/ptrace_scope 仅部分发行版存在, 缺失记 MISS 而非 FAIL
fp "cat /proc/sys/kernel/yama/ptrace_scope"
if [ -e /proc/sys/kernel/yama/ptrace_scope ]; then
    cat /proc/sys/kernel/yama/ptrace_scope > "$OUTDIR/ProcInfo/ptrace_scope.txt" 2>/dev/null
else
    logmiss "/proc/sys/kernel/yama/ptrace_scope 不存在(内核无 yama 或未启用): ptrace 注入面配置缺口"
fi
runshp "$OUTDIR/ProcInfo/coredumpctl_list.txt" coredumpctl \
    "coredumpctl list --no-pager 2>/dev/null"
runshp "$OUTDIR/ProcInfo/coredump_dir.txt" ls \
    "ls -la /var/lib/systemd/coredump/ 2>/dev/null"

# ps / pstree 全量(进程树快照, 易失)
run "$OUTDIR/ProcInfo/ps_auxwwf.txt" ps auxwwf
run "$OUTDIR/ProcInfo/pstree.txt" pstree -p

# ===============================================================
# 【P0-2 易失态】网络连接: ss/netstat 双采 + /proc/net 原始留存
#   spec §一 1.3: 与 ss 输出离线对比找隐藏 socket(Symbiote hook 过滤)
# ===============================================================
echo "[*] [P0] 网络连接态采集(ss/netstat 双采 + /proc/net 原始)..."

run "$OUTDIR/Network/ss_tuanp.txt" ss -tuanp
run "$OUTDIR/Network/netstat_tuanp.txt" netstat -tuanp

# /proc/net 原始留存(tcp/tcp6/udp/udp6/packet/unix) —— 多源交叉锚点
runsh "$OUTDIR/Network/proc_net_raw.txt" cat \
    "for f in tcp tcp6 udp udp6 packet unix; do echo \"== /proc/net/\$f ==\"; cat /proc/net/\$f 2>/dev/null; done"

# resolv.conf + :53 归属(DNS 隧道主机侧线索)
copy_src "$OUTDIR/Network" /etc/resolv.conf
runshf "$OUTDIR/Network/dns_port53_owner.txt" ss \
    "(ss -uanp 2>/dev/null || netstat -uanp 2>/dev/null) | grep ':53'"

# ===============================================================
# 【P0-3 易失态】conntrack + 防火墙规则(BPFDoor 重定向/短连接痕迹)
#   conntrack 为 UAC 盲区, 差异化采集点
# ===============================================================
echo "[*] [P0] conntrack/iptables/nft 采集..."

run "$OUTDIR/Network/conntrack_L.txt" conntrack -L
run "$OUTDIR/Network/iptables_save.txt" iptables-save
run "$OUTDIR/Network/iptables_nat.txt" iptables -t nat -L -n
run "$OUTDIR/Network/nft_ruleset.txt" nft list ruleset

# ===============================================================
# 【P0-4 易失态】内核态: dmesg/tainted/模块三源(LKM rootkit)
#   /sys/module 有而 lsmod 无 = 隐藏模块(Diamorphine/REPTILE)
# ===============================================================
echo "[*] [P0] 内核态采集(dmesg/tainted/模块三源)..."

run "$OUTDIR/Kernel/dmesg.txt" dmesg
runshf "$OUTDIR/Kernel/dmesg_taint.txt" dmesg \
    "dmesg 2>/dev/null | grep -i taint"
run "$OUTDIR/Kernel/tainted.txt" cat /proc/sys/kernel/tainted
run "$OUTDIR/Kernel/lsmod.txt" lsmod
run "$OUTDIR/Kernel/proc_modules.txt" cat /proc/modules
run "$OUTDIR/Kernel/sys_module_list.txt" ls -la /sys/module
# 三源 diff 速查: /sys/module 与 lsmod 集合差
runsh "$OUTDIR/Kernel/module_source_diff.txt" lsmod \
    "lsmod 2>/dev/null | awk 'NR>1{print \$1}' | sort > /tmp/.linuxsc_lsmod.\$\$; ls /sys/module 2>/dev/null | sort > /tmp/.linuxsc_sysmod.\$\$; echo '--- /sys/module 有而 lsmod 无 (疑似 LKM rootkit 隐藏模块) ---'; comm -13 /tmp/.linuxsc_lsmod.\$\$ /tmp/.linuxsc_sysmod.\$\$; rm -f /tmp/.linuxsc_lsmod.\$\$ /tmp/.linuxsc_sysmod.\$\$"

# ===============================================================
# 【P0】系统信息(uname/os-release/hostnamectl/uptime)
# ===============================================================
echo "[*] [P0] 系统信息..."

run "$OUTDIR/SystemInfo/uname_a.txt" uname -a
run "$OUTDIR/SystemInfo/os_release.txt" cat /etc/os-release
run "$OUTDIR/SystemInfo/hostnamectl.txt" hostnamectl
run "$OUTDIR/SystemInfo/uptime.txt" uptime

# 账户元数据(安全纪律: shadow/gshadow 绝不复制 —— 与 AnyDesk 私钥同原则)
# 只取行数与最近修改时间(metadata), 不取哈希材料
copy_src "$OUTDIR/SystemInfo" /etc/passwd
copy_src "$OUTDIR/SystemInfo" /etc/group
runsh "$OUTDIR/SystemInfo/passwd_shadow_metadata.txt" stat \
    "wc -l /etc/passwd /etc/shadow /etc/gshadow 2>/dev/null; stat -c '%n mtime=%y' /etc/passwd /etc/shadow /etc/gshadow 2>/dev/null"

# ===============================================================
# 【P0-7】SSH 全套(authorized_keys 全系 / sshd_config + sshd -T /
#         ~/.ssh 权限列示 / ldd sshd / 登录执行点)
#   spec §一 1.2: 攻击者公钥植入、PermitRootLogin 被改、sshrc/rc 执行点
# ===============================================================
echo "[*] [P0] SSH 全套采集..."

copy_src "$OUTDIR/SSH" /etc/ssh/sshd_config
if [ -d /etc/ssh/sshd_config.d ]; then
    copy_src "$OUTDIR/SSH" /etc/ssh/sshd_config.d
fi
# sshd -T 需 root; 输出生效配置全量(含 AuthorizedKeysFile 实际指向)
run "$OUTDIR/SSH/sshd_T_effective_config.txt" sshd -T
# sshd 动态库依赖(Ebury 特征库排查入口)
runsh "$OUTDIR/SSH/ldd_sshd.txt" ldd \
    "ldd \"\$(command -v sshd)\" 2>/dev/null"
# 登录执行点
copy_src "$OUTDIR/SSH" /etc/ssh/sshrc

# 逐用户 SSH 目录: /root + /home/*(权限列示 + authorized_keys 复制 + rc)
fp "for home in /root /home/*: ls -la \$home/.ssh; 复制 authorized_keys/authorized_keys2/rc"
{
    for home in /root /home/*; do
        [ -d "$home" ] || continue
        echo "===== $home ====="
        ls -la "$home/.ssh" 2>/dev/null || echo "(无 .ssh 目录或不可读)"
    done
} > "$OUTDIR/SSH/user_ssh_dir_permissions.txt" 2>/dev/null
for home in /root /home/*; do
    [ -d "$home/.ssh" ] || continue
    for keyf in "$home/.ssh/authorized_keys" "$home/.ssh/authorized_keys2" "$home/.ssh/rc"; do
        [ -e "$keyf" ] && copy_src "$OUTDIR/SSH" "$keyf"
    done
done

# ===============================================================
# 【P0-6】日志: /var/log 关键日志 + journal 导出 + last/lastb
#   spec §一 1.2: 日志空洞(Ebury 活动期停 sshd/auditd 日志)亦属证据
# ===============================================================
echo "[*] [P0] 日志采集(/var/log 关键日志 + journal + last/lastb)..."

# /var/log 全量文件清单(含 mtime, 供发现日志空洞/缺失)
run "$OUTDIR/Logs/var_log_listing.txt" ls -laR /var/log

for logf in /var/log/auth.log /var/log/secure /var/log/messages /var/log/syslog \
            /var/log/wtmp /var/log/btmp /var/log/faillog /var/log/lastlog \
            /var/log/audit; do
    copy_src "$OUTDIR/Logs" "$logf"
done
# journal 持久化目录(systemd-journald 落盘日志)
copy_src "$OUTDIR/Logs" /var/log/journal

# journal 导出: -xe 摘要 + 全量 short-iso(双份, 对齐 spec "journal 导出")
run "$OUTDIR/Logs/journalctl_xe.txt" journalctl -xe --no-pager
run "$OUTDIR/Logs/journalctl_full_shortiso.txt" journalctl --no-pager -o short-iso
# sshd 单元日志(Ebury 异常登录源专项)
run "$OUTDIR/Logs/journalctl_sshd_unit.txt" journalctl --no-pager -u sshd -u ssh

run "$OUTDIR/Logs/last.txt" last -F
run "$OUTDIR/Logs/lastb.txt" lastb -F
run "$OUTDIR/Logs/lastlog.txt" lastlog

# ===============================================================
# 【P0-5】持久化全清单(spec §二 权威清单逐条, 文件级打包复制)
#   镜像到 Persistence/ 下并保持原路径结构
# ===============================================================
echo "[*] [P0] 持久化清单采集(spec 第二节全表)..."

P="$OUTDIR/Persistence"

# --- T1053.003 cron 系统级 ---
for p in /etc/crontab /etc/cron.d /etc/cron.hourly /etc/cron.daily \
         /etc/cron.weekly /etc/cron.monthly /etc/anacrontab \
         /var/spool/cron /var/spool/anacron; do
    copy_src "$P" "$p"
done

# --- T1053.003 cron 用户级(crontab -l 逐用户: root + /home/*) ---
fp "for user in root /home/*: crontab -l -u \$user"
{
    for home in /root /home/*; do
        [ -d "$home" ] || continue
        user="$(basename "$home")"
        echo "===== $user ====="
        if command -v crontab >/dev/null 2>&1; then
            crontab -l -u "$user" 2>&1
        else
            echo "(crontab 命令不存在)"
        fi
    done
} > "$P/crontab_all_users.txt" 2>/dev/null

# --- T1053.001 at ---
for p in /var/spool/at /var/spool/cron/atjobs; do
    copy_src "$P" "$p"
done
run "$P/atq.txt" atq

# --- T1543.002 systemd 系统级/用户级/触发器 ---
for p in /etc/systemd/system /usr/lib/systemd/system /lib/systemd/system \
         /run/systemd/system /etc/systemd/user \
         /etc/systemd/system-generators /run/systemd/transient; do
    copy_src "$P" "$p"
done
for home in /root /home/*; do
    [ -d "$home/.config/systemd/user" ] && copy_src "$P" "$home/.config/systemd/user"
done
run "$P/systemctl_list_units_all.txt" systemctl list-units --all --no-pager
run "$P/systemctl_list_unit_files.txt" systemctl list-unit-files --no-pager
# *.wants/ 符号链接列示(持久化触发器)
runsh "$P/systemd_wants_links.txt" ls \
    "ls -laR /etc/systemd/system/*.wants /etc/systemd/system/*.requires /usr/lib/systemd/system/*.wants 2>/dev/null"

# --- T1546.004 shell 配置 系统级 + 用户级 ---
for p in /etc/profile /etc/profile.d /etc/bashrc /etc/bash.bashrc \
         /etc/zshrc /etc/zsh /etc/zprofile; do
    copy_src "$P" "$p"
done
for home in /root /home/*; do
    [ -d "$home" ] || continue
    for rcf in "$home/.bashrc" "$home/.bash_profile" "$home/.bash_login" \
               "$home/.profile" "$home/.bash_logout" "$home/.zshrc"; do
        [ -e "$rcf" ] && copy_src "$P" "$rcf"
    done
done

# --- T1574.006 动态链接器(LD_PRELOAD 全局注入, Symbiote) ---
for p in /etc/ld.so.preload /etc/ld.so.conf /etc/ld.so.conf.d; do
    copy_src "$P" "$p"
done

# --- T1037.004 RC 脚本 ---
for p in /etc/rc.local /etc/rc.d/rc.local /etc/init.d; do
    copy_src "$P" "$p"
done
# /etc/rc*.d/ 逐个复制(glob 展开)
for p in /etc/rc*.d; do
    [ -e "$p" ] && copy_src "$P" "$p"
done

# --- 代理/VPN/隧道类服务配置(ss5/openvpn 等持久回连通道) ---
# /etc/sysconfig 是 RHEL 系服务配置目录(deb 系没有,logmiss 如实记缺口)
for p in /etc/ss5 /etc/openvpn /etc/sysconfig; do
    copy_src "$P" "$p"
done

# --- T1547.006 内核模块持久化 ---
for p in /etc/modules-load.d /etc/modprobe.d /etc/modules; do
    copy_src "$P" "$p"
done

# --- udev 规则(RUN+= 触发) ---
for p in /etc/udev/rules.d /usr/lib/udev/rules.d /lib/udev/rules.d; do
    copy_src "$P" "$p"
done

# --- motd/PAM 会话钩子(pam_exec 行) ---
for p in /etc/update-motd.d /etc/motd.d /etc/pam.d; do
    copy_src "$P" "$p"
done
runshf "$P/pam_exec_lines.txt" grep \
    "grep -r 'pam_exec' /etc/pam.d/ 2>/dev/null"

# --- XDG autostart ---
copy_src "$P" /etc/xdg/autostart
for home in /root /home/*; do
    [ -d "$home/.config/autostart" ] && copy_src "$P" "$home/.config/autostart"
done

# ===============================================================
# 【P1-1】cBPF 嗅探后门检测(UAC 盲区, 差异化)
#   packet_recvmsg/wait_for_more_packets 出现在 /proc/*/stack = BPFDoor 类
#   需 root 且内核未锁 kptr_restrict
# ===============================================================
echo "[*] [P1] cBPF 嗅探后门检测(/proc/*/stack)..."

runshp "$OUTDIR/RootkitHunt/proc_stack_packet_recvmsg.txt" grep \
    "grep -E 'packet_recvmsg|wait_for_more_packets' /proc/[0-9]*/stack 2>/dev/null"
# /proc/net/packet 原始留存(P0 已合并采集, 此处单独再留一份便于专项比对)
run "$OUTDIR/RootkitHunt/proc_net_packet.txt" cat /proc/net/packet
# packet socket fd 对照: 找出持有 packet socket 的进程
runshp "$OUTDIR/RootkitHunt/packet_socket_fd.txt" ls \
    "ls -l /proc/[0-9]*/fd 2>/dev/null | grep -i 'socket' | head -500"

# ===============================================================
# 【P1-2】软件包完整性校验(UAC 盲区, Ebury/PAM 后门)
#   rpm 系: rpm -Va openssh-server pam keyutils-libs
#           可选全量: LINUXSC_RPM_VA_ALL=1 ./LinuxSC.sh 追加 rpm -Va 全量
#           (分钟级慢, 默认关; 产物 rpm_Va_all.txt, 分析端同格式消费)
#   deb 系: debsums -s openssh-server libpam-modules libkeyutils1
#           (debsums 非默认安装, 缺失则记缺口 + dpkg -V 兜底)
# ===============================================================
echo "[*] [P1] 软件包完整性校验(openssh/pam/keyutils)..."

if command -v rpm >/dev/null 2>&1; then
    run "$OUTDIR/RootkitHunt/rpm_Va_keypkgs.txt" rpm -Va openssh-server pam keyutils-libs
    if [ "${LINUXSC_RPM_VA_ALL:-0}" = "1" ]; then
        echo "[*] [P1] 全量 rpm -Va (分钟级, 请耐心等待)..."
        run "$OUTDIR/RootkitHunt/rpm_Va_all.txt" rpm -Va
    else
        logmiss "全量 rpm -Va 未开启(分钟级慢; 需要时以 LINUXSC_RPM_VA_ALL=1 重采)"
    fi
elif command -v dpkg >/dev/null 2>&1; then
    if command -v debsums >/dev/null 2>&1; then
        run "$OUTDIR/RootkitHunt/debsums_keypkgs.txt" debsums -s openssh-server libpam-modules libkeyutils1
    else
        logmiss "debsums 未安装: deb 系关键包 MD5 校验存在缺口(spec §三 P1-2), 以 dpkg -V 兜底"
        run "$OUTDIR/RootkitHunt/dpkg_V_keypkgs.txt" dpkg -V openssh-server libpam-modules libkeyutils1
    fi
else
    logmiss "rpm/dpkg 均不存在: 软件包完整性校验不适用(非发行版包管理环境)"
fi

# Ebury 特征库: libkeyutils/libns2 落盘文件列示(无命中即无 IOC, 非失败)
runsh "$OUTDIR/RootkitHunt/ebury_ioc_libs.txt" ls \
    "for f in /lib*/libkeyutils.so* /usr/lib*/libkeyutils.so* /lib*/libns2.so* /usr/lib*/libns2.so* /lib/*/libkeyutils.so* /usr/lib/*/libkeyutils.so* /lib/*/libns2.so* /usr/lib/*/libns2.so*; do [ -e \"\$f\" ] && ls -la \"\$f\"; done; true"

# ===============================================================
# 【P1-3】eBPF rootkit 检测(TripleCross/Boopkit)
#   bpftool prog/map/link/net list(后三项为 UAC 缺口)
#   无 bpftool 时 /sys/fs/bpf + ip -d link 兜底
# ===============================================================
echo "[*] [P1] eBPF 采集(bpftool/sysfs/ip -d link)..."

if command -v bpftool >/dev/null 2>&1; then
    run "$OUTDIR/RootkitHunt/bpftool_prog_list.txt" bpftool prog list
    run "$OUTDIR/RootkitHunt/bpftool_map_list.txt" bpftool map list
    run "$OUTDIR/RootkitHunt/bpftool_link_list.txt" bpftool link list
    run "$OUTDIR/RootkitHunt/bpftool_net_list.txt" bpftool net list
else
    logmiss "bpftool 不存在: eBPF prog/map/link/net 清单缺口, 以 /sys/fs/bpf + ip -d link 兜底"
fi
run "$OUTDIR/RootkitHunt/sys_fs_bpf.txt" ls -laR /sys/fs/bpf
run "$OUTDIR/RootkitHunt/ip_d_link.txt" ip -d link

# ===============================================================
# 【P1-4】deleted exe / memfd fd 的 dd 恢复(拿内存马样本)
#   单样本限 20MB(bs=1M count=20), 恢复目录 RecoveredBinaries/
#   循环扫描记一条汇总足迹; 每次 dd 为实质固证动作, 逐条记足迹
# ===============================================================
echo "[*] [P1] deleted/memfd 样本恢复(单样本≤20MB)..."

fp "for p in /proc/[0-9]*: 扫描 exe/fd 软链中 (deleted)/memfd → dd if=\$src of=RecoveredBinaries/... bs=1M count=20"
RECOVER_COUNT=0
for p in /proc/[0-9]*; do
    [ -e "$p" ] || continue
    pid="${p#/proc/}"
    # 1) 主程序 exe 已删除(自删除二进制)
    exe_link="$(readlink "$p/exe" 2>/dev/null)" || exe_link=""
    case "$exe_link" in
        *"(deleted)"*)
            base="$(basename "${exe_link% (deleted)}" 2>/dev/null | tr '/ ' '__')"
            rfile="$OUTDIR/RecoveredBinaries/pid${pid}_exe_${base}.bin"
            fp "dd if=$p/exe of=$rfile bs=1M count=20"
            dd if="$p/exe" of="$rfile" bs=1M count=20 2> "$ERRTMP"
            rc=$?
            if [ $rc -ne 0 ]; then
                logfail "$rc" "dd if=$p/exe of=$rfile bs=1M count=20"
            else
                : > "$ERRTMP"
                RECOVER_COUNT=$((RECOVER_COUNT+1))
            fi
            ;;
    esac
    # 2) memfd_create 匿名内存马 fd
    for fd in "$p"/fd/*; do
        [ -e "$fd" ] || continue
        fd_link="$(readlink "$fd" 2>/dev/null)" || continue
        case "$fd_link" in
            *memfd:*"(deleted)"*)
                fdnum="$(basename "$fd")"
                rfile="$OUTDIR/RecoveredBinaries/pid${pid}_fd${fdnum}_memfd.bin"
                fp "dd if=$fd of=$rfile bs=1M count=20"
                dd if="$fd" of="$rfile" bs=1M count=20 2> "$ERRTMP"
                rc=$?
                if [ $rc -ne 0 ]; then
                    logfail "$rc" "dd if=$fd of=$rfile bs=1M count=20"
                else
                    : > "$ERRTMP"
                    RECOVER_COUNT=$((RECOVER_COUNT+1))
                fi
                ;;
        esac
    done
done
[ "$RECOVER_COUNT" -eq 0 ] && \
    echo "(无 deleted exe / memfd fd 命中, 未发现可恢复样本)" > "$OUTDIR/RecoveredBinaries/_no_hits.txt"

# ===============================================================
# 【P1-5】debugfs/xfs_db 直读 /etc/ld.so.preload(抗 readdir 隐藏)
#   Symbiote 类可 hook readdir 隐藏 preload 文件, 绕过 VFS 直读块设备
#   有工具才做; 需 root
# ===============================================================
echo "[*] [P1] 块设备直读 /etc/ld.so.preload(debugfs/xfs_db)..."

ROOTDEV="$(df /etc 2>/dev/null | awk 'NR==2{print $1}')"
FSTYPE=""
if command -v blkid >/dev/null 2>&1 && [ -n "$ROOTDEV" ]; then
    FSTYPE="$(blkid -o value -s TYPE "$ROOTDEV" 2>/dev/null)"
fi
if [ -z "$ROOTDEV" ] || [ ! -b "$ROOTDEV" ]; then
    logmiss "无法定位 /etc 所在块设备(ROOTDEV='${ROOTDEV}'): debugfs/xfs_db 直读跳过"
else
    case "$FSTYPE" in
        ext2|ext3|ext4)
            if command -v debugfs >/dev/null 2>&1; then
                runsh "$OUTDIR/RootkitHunt/debugfs_ldso_preload.txt" debugfs \
                    "debugfs -R 'stat /etc/ld.so.preload' '$ROOTDEV' 2>/dev/null; echo '-----'; debugfs -R 'cat /etc/ld.so.preload' '$ROOTDEV' 2>/dev/null"
            else
                logmiss "debugfs 不存在: ext 直读 /etc/ld.so.preload 缺口"
            fi
            ;;
        xfs)
            if command -v xfs_db >/dev/null 2>&1; then
                runsh "$OUTDIR/RootkitHunt/xfsdb_etc_listing.txt" xfs_db \
                    "xfs_db -r -c 'ls -l /etc' '$ROOTDEV' 2>/dev/null"
                logmiss "xfs 仅列示 /etc 目录项(xfs_db 文件内容提取不保证): 与 VFS 层对照判断隐藏"
            else
                logmiss "xfs_db 不存在: xfs 直读缺口"
            fi
            ;;
        *)
            logmiss "/etc 所在文件系统类型 '${FSTYPE:-未知}' 非 ext/xfs 或无法识别: 直读跳过"
            ;;
    esac
fi

# ===============================================================
# 【P2】容器项(docker/podman 存在时: images/ps/inspect 摘要)
# ===============================================================
echo "[*] [P2] 容器采集(docker/podman)..."

if command -v docker >/dev/null 2>&1; then
    run "$OUTDIR/Containers/docker_images.txt" docker images
    run "$OUTDIR/Containers/docker_ps_a.txt" docker ps -a
    runsh "$OUTDIR/Containers/docker_inspect_summary.txt" docker \
        "for c in \$(docker ps -aq 2>/dev/null); do echo \"===== \$c =====\"; docker inspect --format 'Name={{.Name}} Image={{.Config.Image}} State={{.State.Status}} Pid={{.State.Pid}} Mounts={{json .Mounts}} NetMode={{.HostConfig.NetworkMode}} Privileged={{.HostConfig.Privileged}}' \"\$c\" 2>/dev/null; done"
else
    logmiss "docker 不存在: 跳过 docker 采集"
fi
if command -v podman >/dev/null 2>&1; then
    run "$OUTDIR/Containers/podman_images.txt" podman images
    run "$OUTDIR/Containers/podman_ps_a.txt" podman ps -a
    runsh "$OUTDIR/Containers/podman_inspect_summary.txt" podman \
        "for c in \$(podman ps -aq 2>/dev/null); do echo \"===== \$c =====\"; podman inspect --format 'Name={{.Name}} Image={{.Config.Image}} State={{.State.Status}} Pid={{.State.Pid}}' \"\$c\" 2>/dev/null; done"
else
    logmiss "podman 不存在: 跳过 podman 采集"
fi

# ===============================================================
# 【v1.2】CloudAgents/ 云监控与安全代理采集(CLOUD_AGENTS.md 编写依据)
#   云厂商/安全厂商的主机安全代理 = 预装 EDR, 本地日志/缓存/隔离区是高价值证据
#   (实证: 阿里安骑士日志完整捕获内存马执行命令)。
#   三档: P0 检出即打包 / P1 有则采 / P2 只记存在性(见 CLOUD_AGENTS.md §五)。
#   大目录防爆包: 单目录 >200MB 时只采 *.log/*.txt/*.json + 全量列清单留证。
# ===============================================================
echo "[*] [v1.2] 云代理采集(CloudAgents)..."
mkdir -p "$OUTDIR/CloudAgents"
PRESENCE="$OUTDIR/CloudAgents/_presence.txt"
: > "$PRESENCE"

# 代理目录复制(带防爆包上限): $1=源目录 $2=代理名
cloud_copy() {
    local src="$1" name="$2"
    if [ ! -d "$src" ]; then
        printf 'MISSING\t%s\t%s\n' "$name" "$src" >> "$PRESENCE"
        return 0
    fi
    printf 'FOUND\t%s\t%s\n' "$name" "$src" >> "$PRESENCE"
    local size_mb
    size_mb="$(du -sm "$src" 2>/dev/null | awk '{print $1}')"
    if [ -n "$size_mb" ] && [ "$size_mb" -gt 200 ]; then
        logmiss "$name($src) 体积 ${size_mb}MB 超 200MB 上限: 只采日志文本+列清单"
        fp "find $src -type f 全量列清单(超上限留存)"
        find "$src" -type f -printf '%s\t%p\n' 2>/dev/null \
            > "$OUTDIR/CloudAgents/$(basename "$src")_listing.txt"
        find "$src" -type f \( -name '*.log' -o -name '*.txt' -o -name '*.json' \
            -o -name '*.log.*' \) 2>/dev/null | while read -r f; do
            copy_src "$OUTDIR/CloudAgents" "$f"
        done
    else
        copy_src "$OUTDIR/CloudAgents" "$src"
    fi
}

# ---- P0 必采(安全告警/行为记录) ----
for spec in \
    "/usr/local/aegis:阿里安骑士(aegis)" \
    "/usr/local/qcloud/YunJing:腾讯云镜(CWP)" \
    "/usr/local/hostguard:华为HSS(hostguard)" \
    "/opt/qingteng:青藤云" \
    "/usr/local/safedog:安全狗(safedog)" \
    "/etc/safedog:安全狗监控(etc)" \
    "/Sangfor/EDR:深信服EDR" \
    "/sf/edr:深信服EDR(sf)" \
    "/opt/ds_agent:亚信DeepSecurity" \
    "/var/opt/ds_agent:亚信日志与隔离区" \
    "/var/log/microsoft/mdatp:微软MDE" \
    "/var/log/osquery:osquery" \
    "/var/ossec:Wazuh" \
    "/var/log/amazon/ssm:AWS-SSM"; do
    cloud_copy "${spec%%:*}" "${spec#*:}"
done

# ---- P1 有则采(缓存/队列/专项) ----
for spec in \
    "/var/opt/microsoft/azuremonitoragent:Azure-AMA" \
    "/var/opt/microsoft/omsagent:Azure-OMS(旧)" \
    "/var/log/google-cloud-ops-agent:GCP-OpsAgent日志" \
    "/var/lib/google-cloud-ops-agent:GCP-OpsAgent缓冲" \
    "/etc/falco:Falco配置" \
    "/usr/local/yunsuo_agent:云锁" \
    "/usr/local/uniagent:华为UniAgent" \
    "/usr/local/qcloud/stargate:腾讯stargate" \
    "/usr/local/qcloud/monitor/barad:腾讯barad" \
    "/usr/local/hosteye:百度HOSTEYE(未核实路径)" \
    "/usr/local/jcloud-agent:京东JCS(未核实路径)" \
    "/usr/local/uhids:UCloud-UHIDS(未核实路径)"; do
    cloud_copy "${spec%%:*}" "${spec#*:}"
done

# falco 事件日志(文件形态不固定, glob 兼容)
for f in /var/log/falco_events.log /var/log/falco.log; do
    [ -e "$f" ] && { printf 'FOUND\t%s\t%s\n' "Falco事件日志" "$f" >> "$PRESENCE"
        copy_src "$OUTDIR/CloudAgents" "$f"; }
done

# ---- P2 简记(只记存在性与目录清单, 不采数据) ----
for spec in \
    "/usr/local/cloudmonitor:阿里云监控(cloudmonitor)" \
    "/opt/aws/amazon-cloudwatch-agent:AWS-CloudWatch" \
    "/var/log/zabbix:Zabbix" \
    "/var/log/datadog:Datadog" \
    "/var/log/newrelic-infra:NewRelic" \
    "/opt/node_exporter:node_exporter" \
    "/usr/local/qcloud:腾讯云(根目录)"; do
    src="${spec%%:*}"; name="${spec#*:}"
    if [ -d "$src" ]; then
        printf 'P2_FOUND\t%s\t%s\n' "$name" "$src" >> "$PRESENCE"
        fp "ls $src (P2 存在性简记)"
        ls -la "$src" > "$OUTDIR/CloudAgents/p2_$(basename "$src")_ls.txt" 2>/dev/null
    else
        printf 'MISSING\t%s\t%s\n' "$name" "$src" >> "$PRESENCE"
    fi
done

# ===============================================================
# 收尾: 非 root 覆盖声明写入 _COLLECTION_TIME.txt 末尾(契约要求)
# ===============================================================
if [ $IS_ROOT -eq 0 ]; then
    echo "非 root 采集,覆盖受限(详见 _COLLECT_ERRORS.log 中 MISS/FAIL 记录)" \
        >> "$OUTDIR/_COLLECTION_TIME.txt"
fi

# ===============================================================
# 固证: 全产物 SHA256 清单(_HASH_MANIFEST.txt, 契约文件)
#   格式: <hash>  <绝对路径>  (sha256sum 原生输出, 双空格分隔)
#   足迹纪律: 固证循环只记一条汇总(逐文件明细即本清单)
#   末尾附 MANIFEST_ROOT_SHA256 单一完整性锚点(对齐 WinInfoSC.bat)
# ===============================================================
echo ""
echo "[*] Computing SHA256 chain-of-custody manifest... please wait"

MANIFEST="$OUTDIR/_HASH_MANIFEST.txt"
rm -f "$ERRTMP"

# v1.1 修复: 符号链接契约盲区——find -type f 不匹配 symlink(type l),
# systemd .wants/rc.d/alternatives 等持久化链接证据会整批漏出清单。
# 链接关系本身就是证据: 固证前产 _SYMLINKS.txt(link -> target 全清单),
# 该文件随后与其他产物一起进 manifest 被固证
fp "find -type l 符号链接清单 → _SYMLINKS.txt"
if find "$OUTDIR" -type l -printf '%p -> %l\n' > "$OUTDIR/_SYMLINKS.txt" 2>/dev/null; then
    :
else
    # busybox 等无 -printf 的环境退化用 ls -l 列示
    logmiss "find -printf 不可用(busybox?), _SYMLINKS.txt 退化为 ls -l 列示"
    find "$OUTDIR" -type l -exec ls -l {} + > "$OUTDIR/_SYMLINKS.txt" 2>/dev/null
fi
SYMLINK_COUNT="$(wc -l < "$OUTDIR/_SYMLINKS.txt" 2>/dev/null | tr -d ' ')"

FILECOUNT="$(find "$OUTDIR" -type f ! -name '_HASH_MANIFEST.txt' | wc -l)"
fp "sha256sum 批量固证 ${FILECOUNT} 个文件 (逐文件SHA256明细见 _HASH_MANIFEST.txt)"

{
    echo "LinuxSC Forensic Collection - SHA256 Manifest"
    echo "Host=${HOSTNAME_SHORT} IP=${IP_ADDR} Generated=$(now)"
    echo "# 符号链接(type l)不参与哈希固证, 全清单见 _SYMLINKS.txt (共 ${SYMLINK_COUNT} 条)"
    echo "================================================"
} > "$MANIFEST"

# 逐文件固证: 手工拼 "<hash>  <绝对路径>"(双空格), 不依赖 sha256sum 的
# 平台相关模式标记(GNU/Linux 输出双空格, 部分平台输出 " *"), 保证契约格式恒定
find "$OUTDIR" -type f ! -name '_HASH_MANIFEST.txt' -print0 2>/dev/null \
    | sort -z \
    | while IFS= read -r -d '' f; do
        h="$(sha256sum "$f" 2>/dev/null | awk '{print $1}')"
        [ -n "$h" ] && printf '%s  %s\n' "$h" "$f"
    done >> "$MANIFEST"

# 清单根哈希(单一完整性锚点)
ROOT_HASH="$(sha256sum "$MANIFEST" 2>/dev/null | awk '{print $1}')"
{
    echo "================================================"
    echo "MANIFEST_ROOT_SHA256=${ROOT_HASH}"
} >> "$MANIFEST"

# ===============================================================
# 汇总输出(对齐 WinInfoSC.bat 收尾风格)
# ===============================================================
FAILCOUNT="$(grep -c '] FAIL ' "$FAILLOG" 2>/dev/null || echo 0)"
MISSCOUNT="$(grep -c '] MISS ' "$FAILLOG" 2>/dev/null || echo 0)"

echo ""
echo "[*] Info gathering finished."
echo "[*] Chain-of-custody manifest: _HASH_MANIFEST.txt (root SHA256=${ROOT_HASH})"
if [ "$FAILCOUNT" -gt 0 ] || [ "$MISSCOUNT" -gt 0 ]; then
    echo "[!] ${FAILCOUNT} 条命令执行失败, ${MISSCOUNT} 条缺口/常态跳过, 详见 _COLLECT_ERRORS.log"
else
    echo "[*] 全部命令执行成功, 无失败记录。"
fi
echo ""
echo "请查看文件中的取证信息: $OUTDIR"
echo "Thank you~ Bye...."
exit 0
