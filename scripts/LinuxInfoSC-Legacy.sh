#!/bin/bash
# ============================================================================
# LinuxInfoSC-Legacy.sh — 纯原生 Bash 独立兜底采集脚本
# 定位: Rust ELF 无法执行(fapolicyd/IMA/noexec/架构不符/二进制缺失/需可逐行审计)时的保底采集
# 纪律:
#   - bash >= 4.2 兼容 (适配 CentOS 7 bash 4.2.46, 不用 mapfile -d / EPOCHSECONDS)
#   - 绝不使用 set -e / set -u (bash <4.4 空数组 + set -u 会杀整个脚本)
#   - 单点失败绝不中止, 非 root 降级继续跑, 不联网、不安装包
#   - 优先使用 Bash 内建 (printf -v '%(...)T' 取时间、while read、[[ =~ ]]、参数展开、算术扩展)
#     读取 /proc 与配置文件, 不依赖 ps/ss/netstat/cat/grep/awk/sed/date/tr
#   - 内建做不到的外部命令(readlink/stat/sha256sum/cp/dd 等)经 ext_run 包装:
#       * command -v 探测, 缺失记 MISS 而不是 FAIL
#       * 足迹完整记录, 产物记入 _EXTERNAL_CMD_USAGE.txt 标记 untrusted_tool_source=true
#   - 不在 /tmp 写任何临时文件; 不 rm 任何文件; stderr 原始证据保留在 _work_stderr/ 下
# ============================================================================

if [ -n "${BASH_VERSINFO:-}" ]; then
    BASH_MAJOR=${BASH_VERSINFO[0]:-0}
    BASH_MINOR=${BASH_VERSINFO[1]:-0}
else
    echo "LinuxInfoSC-Legacy.sh 必须由 bash 解释器执行" >&2
    exit 2
fi
if [ "$BASH_MAJOR" -lt 4 ] || { [ "$BASH_MAJOR" -eq 4 ] && [ "$BASH_MINOR" -lt 2 ]; }; then
    echo "需要 bash >= 4.2, 当前 bash $BASH_MAJOR.$BASH_MINOR" >&2
    exit 4
fi

export LC_ALL=C
umask 077
PATH="$PATH:/usr/sbin:/sbin"

PROFILE="standard"
OUT_BASE="$PWD"
HASH_MODE=0
SENSITIVE_MODE="metadata-only"
ONLY=""
SKIP=""

usage() {
    cat <<'EOF'
LinuxInfoSC-Legacy.sh [选项] [输出基目录]
  --profile <quick|lite|standard|strict>   档位 (默认 standard)
  --out <目录>                            输出基目录 (默认当前目录, 也可作最后一个位置参数)
  --only <tag1,tag2>                      只跑指定标签子集 (proc,network,kernel,persistence,logs,ssh,account,rootkit,cloud,history)
  --skip <tag1,tag2>                      跳过指定标签
  --sensitive <metadata-only|full>        敏感内容策略(默认 metadata-only, 永不复制 shadow 哈希与 SSH 私钥)
  -Hash / --hash                          严格逐文件 SHA-256 清单(用 sha256sum; 缺失时如实记 MISS)
  --lite / /lite / --quick / --strict     档位兼容参数
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --profile)
            [ $# -ge 2 ] || { echo "缺少 --profile 的值" >&2; exit 4; }
            PROFILE="$2"; shift 2; continue ;;
        --profile=*)
            PROFILE="${1#--profile=}" ;;
        --out)
            [ $# -ge 2 ] || { echo "缺少 --out 的值" >&2; exit 4; }
            OUT_BASE="$2"; shift 2; continue ;;
        --out=*)
            OUT_BASE="${1#--out=}" ;;
        --only)
            [ $# -ge 2 ] || { echo "缺少 --only 的值" >&2; exit 4; }
            ONLY="$2"; shift 2; continue ;;
        --skip)
            [ $# -ge 2 ] || { echo "缺少 --skip 的值" >&2; exit 4; }
            SKIP="$2"; shift 2; continue ;;
        --sensitive)
            [ $# -ge 2 ] || { echo "缺少 --sensitive 的值" >&2; exit 4; }
            SENSITIVE_MODE="$2"; shift 2; continue ;;
        -Hash|--hash|--hash-all)
            HASH_MODE=1 ;;
        --lite|/lite)
            PROFILE="lite" ;;
        --quick|/quick)
            PROFILE="quick" ;;
        --strict|/strict)
            PROFILE="strict" ;;
        -h|--help)
            usage; exit 0 ;;
        --*)
            echo "[Legacy] 未知参数: $1" >&2; exit 4 ;;
        *)
            OUT_BASE="$1" ;;
    esac
    shift
done

case "$PROFILE" in
    quick|lite|standard|strict) ;;
    *) echo "[Legacy] 无效 profile: $PROFILE" >&2; exit 4 ;;
esac
case "$SENSITIVE_MODE" in
    metadata-only|full) ;;
    *) echo "[Legacy] 无效 --sensitive: $SENSITIVE_MODE" >&2; exit 4 ;;
esac

# ---- 纯 Bash 内建工具函数 ----
stamp() { printf -v "$1" '%(%Y-%m-%d %H:%M:%S)T' -1; }

NOW_S=""
IS_ROOT=0
[ "$(id -u 2>/dev/null)" = "0" ] && IS_ROOT=1
# id 不存在时用 EUID 内建变量判断, 消除对 id 的依赖
if [ "${EUID:-9999}" = "0" ]; then IS_ROOT=1; else IS_ROOT=0; fi

HOST_SHORT="${HOSTNAME:-unknown}"
if [ -r /proc/sys/kernel/hostname ]; then
    IFS= read -r HOST_SHORT < /proc/sys/kernel/hostname || true
fi

fp() {
    stamp NOW_S
    printf '%s\t%s\n' "$NOW_S" "$1" >> "$FPLOG"
}

logfail() {
    local rc="$1"; shift
    stamp NOW_S
    printf '[%s] FAIL (exit=%s) %s\n' "$NOW_S" "$rc" "$*" >> "$FAILLOG"
    FAIL_COUNT=$((FAIL_COUNT + 1))
}

logmiss() {
    stamp NOW_S
    printf '[%s] MISS %s\n' "$NOW_S" "$*" >> "$FAILLOG"
    MISS_COUNT=$((MISS_COUNT + 1))
}

in_only_skip() {
    local tag="$1"
    if [ -n "$ONLY" ]; then
        case ",$ONLY," in *",$tag,"*) ;; *) return 1 ;; esac
    fi
    if [ -n "$SKIP" ]; then
        case ",$SKIP," in *",$tag,"*) return 1 ;; esac
    fi
    case "$tag" in
        proc|network|kernel) return 0 ;;
    esac
    if [ "$PROFILE" = "quick" ] && [ -z "$ONLY" ]; then
        return 1
    fi
    if [ "$PROFILE" = "lite" ]; then
        case "$tag" in cloud) return 1 ;; esac
    fi
    return 0
}

# 目录创建内建替代 mkdir 外部依赖(通常有 mkdir, 直接用外部但记足迹)
ensure_dir() {
    mkdir -p -- "$1" 2>/dev/null || true
}

# 防 FIFO 阻塞: -f 只对普通文件为真(含指向普通文件的软链), FIFO/套接字一律拒绝
is_regular_file() {
    [ -f "$1" ] && [ ! -p "$1" ]
}

# 纯内建文本行复制(保留末尾是否有换行的精确字节)
builtin_copy_text() {
    local src="$1" dst="$2"
    is_regular_file "$src" || return 1
    : > "$dst" || return 1
    local line ok
    while :; do
        IFS= read -r line
        ok=$?
        if [ $ok -eq 0 ]; then
            printf '%s\n' "$line" >> "$dst"
        else
            if [ -n "$line" ]; then printf '%s' "$line" >> "$dst"; fi
            break
        fi
    done < "$src"
    return 0
}

# 外部命令包装: 缺失记 MISS, 非零退出记 FAIL(stderr 保留在 _work_stderr), 标记 untrusted 来源
CMD_SEQ=0
ext_run() {
    local out="$1" label="$2"
    shift 2
    fp "$*"
    local tool="$1"
    if ! command -v "$tool" >/dev/null 2>&1; then
        logmiss "工具缺失(跳过外部命令): $*"
        return 127
    fi
    CMD_SEQ=$((CMD_SEQ + 1))
    local ef="$WORK_DIR/cmd_${CMD_SEQ}.stderr"
    "$@" > "$out" 2> "$ef"
    local rc=$?
    printf '%s\t%s\texit=%s\tuntrusted_tool_source=true\n' "$tool" "$*" "$rc" >> "$EXT_USAGE"
    if [ $rc -ne 0 ]; then
        logfail "$rc" "$*"
        if [ -s "$ef" ]; then
            local l n=0
            while IFS= read -r l && [ $n -lt 3 ]; do
                printf '    stderr: %s\n' "$l" >> "$FAILLOG"
                n=$((n + 1))
            done < "$ef"
        fi
        return $rc
    fi
    return 0
}

ext_cp() {
    local src="$1" dst="$2"
    fp "cp -a $src -> $dst"
    if ! command -v cp >/dev/null 2>&1; then
        logmiss "cp 命令缺失: $src"
        return 127
    fi
    CMD_SEQ=$((CMD_SEQ + 1))
    local ef="$WORK_DIR/cp_${CMD_SEQ}.stderr"
    cp -a "$src" "$dst" 2> "$ef"
    local rc=$?
    printf 'cp	cp -a %s -> %s	exit=%s	untrusted_tool_source=true
' "$src" "$dst" "$rc" >> "$EXT_USAGE"
    if [ $rc -ne 0 ]; then logfail "$rc" "cp -a $src $dst"; return $rc; fi
    return 0
}

ext_cp_tree() {
    local src="$1" dst="$2"
    fp "cp -a $src/. -> $dst/"
    if ! command -v cp >/dev/null 2>&1; then
        logmiss "cp 命令缺失: $src"
        return 127
    fi
    CMD_SEQ=$((CMD_SEQ + 1))
    local ef="$WORK_DIR/cptree_${CMD_SEQ}.stderr"
    cp -a "$src/." "$dst/" 2> "$ef"
    local rc=$?
    printf 'cp	cp -a %s/. -> %s/	exit=%s	untrusted_tool_source=true
' "$src" "$dst" "$rc" >> "$EXT_USAGE"
    if [ $rc -ne 0 ]; then logfail "$rc" "cp -a $src/. $dst/"; return $rc; fi
    return 0
}

# 复制普通文件到证据目录: 优先 cp -a (保持权限/时间), 没有 cp 时文本走内建复制、二进制记 MISS
copy_src() {
    local src="$1" subroot="$2"
    local logical="$src"
    local resolved="$src"
    if [ "$FORCE_ROOT_PREFIX" != "/" ]; then
        resolved="${FORCE_ROOT_PREFIX%/}${src}"
    fi
    if [ ! -e "$resolved" ] && [ ! -L "$resolved" ]; then
        logmiss "路径不存在(常态): $logical"
        return 1
    fi
    local rel_dest="$OUTDIR/${subroot}${logical}"
    if [ -L "$resolved" ]; then
        if command -v readlink >/dev/null 2>&1; then
            fp "readlink $logical"
            local tgt
            tgt=$(readlink "$resolved" 2>/dev/null || echo "")
            printf '%s -> %s
' "$logical" "$tgt" >> "$OUTDIR/_SYMLINKS.txt"
        fi
    fi
    ensure_dir "${rel_dest%/*}"
    if command -v cp >/dev/null 2>&1; then
        if [ -d "$resolved" ] && [ ! -L "$resolved" ]; then
            mkdir -p "$rel_dest" 2>/dev/null || true
            ext_cp_tree "$resolved" "$rel_dest" || return 1
        else
            ext_cp "$resolved" "$rel_dest" || return 1
        fi
        return 0
    fi
    if builtin_copy_text "$resolved" "$rel_dest"; then
        return 0
    fi
    logmiss "cp 不存在且内建文本复制不适用(二进制/权限): $logical"
    return 1
}

ext_untrusted_note_symlink() { :; }
date_tag_num() { printf '%s_%s' "$$" "$RANDOM"; }

# ---- 初始化输出目录(重名自动追加时分秒, 绝不覆盖旧证据) ----
ensure_dir "$OUT_BASE"
IP_ADDR="noip"
if [ -r /proc/net/route ]; then
    # 简单内建回退 IP 留 noip, 精确地址由 Rust 主轨负责
    IP_ADDR="noip"
fi
NAME_DIR="LinuxSC_${IP_ADDR}_${HOST_SHORT}"
OUTDIR="$OUT_BASE/$NAME_DIR"
if [ -e "$OUTDIR" ]; then
    stamp NOW_S
    TDS="${NOW_S//[^0-9]/}"
    OUTDIR="${OUT_BASE}/${NAME_DIR}_${TDS}"
fi
if [ -e "$OUTDIR" ]; then
    OUTDIR="${OUTDIR}_$$"
fi
mkdir -p -- "$OUTDIR" || { echo "无法创建输出目录 $OUTDIR" >&2; exit 2; }
OUTDIR="$(cd "$OUTDIR" && pwd)"

FPLOG="$OUTDIR/_COLLECT_FOOTPRINT.txt"
FAILLOG="$OUTDIR/_COLLECT_ERRORS.log"
EXT_USAGE="$OUTDIR/_EXTERNAL_CMD_USAGE.txt"
WORK_DIR="$OUTDIR/_work_stderr"
FAIL_COUNT=0
MISS_COUNT=0
FORCE_ROOT_PREFIX="/"
[ -n "${LINUXSC_ROOT_PREFIX:-}" ] && FORCE_ROOT_PREFIX="$LINUXSC_ROOT_PREFIX"
mkdir -p -- "$WORK_DIR"
mkdir -p -- "$OUTDIR/ProcInfo" "$OUTDIR/Network" "$OUTDIR/Kernel" "$OUTDIR/Persistence" \
            "$OUTDIR/Logs" "$OUTDIR/SSH" "$OUTDIR/SystemInfo" "$OUTDIR/RootkitHunt" \
            "$OUTDIR/RecoveredBinaries" "$OUTDIR/CloudAgents" "$OUTDIR/UserHistory" || true

{
    printf 'LinuxSC Collector Footprint v2.0 (LinuxInfoSC-Legacy) - 采集端执行命令自报告\n'
    printf 'Format: YYYY-MM-DD HH:MM:SS [TAB] CommandLine\n'
    printf 'Mode=BashBuiltinPreferred\n'
} > "$FPLOG"

{
    printf 'LinuxInfoSC-Legacy Forensic Collection - Errors & Misses Log\n'
    printf 'Host=%s Mode=%s\n' "$HOST_SHORT" "$PROFILE"
    printf '============================================================\n'
} > "$FAILLOG"

: > "$EXT_USAGE"
printf '# 符号链接关系 link -> target (仅含显式捕获项; 完整遍历见 Rust 主轨)
' > "$OUTDIR/_SYMLINKS.txt"

if [ "$IS_ROOT" -eq 0 ]; then
    logmiss "非 root 采集: 他进程 /proc 数据、shadow/sudoers、audit、内核日志等受限, 降级继续运行"
fi

echo "[*] LinuxInfoSC-Legacy v2.0 开始采集, profile=$PROFILE 输出: $OUTDIR"

# 采集时刻与时区(内建时间戳 + timedatectl 参考副本)
{
    date_str=""
    stamp NOW_S
    printf 'LinuxInfoSC-Legacy Collection Started: %s\n' "$NOW_S"
    if [ -r /etc/timezone ]; then
        IFS= read -r TZV < /etc/timezone || true
        printf 'Timezone=%s\n' "${TZV:-unknown}"
    else
        printf 'Timezone=%s\n' "${TZ:-unknown}"
    fi
} > "$OUTDIR/_COLLECTION_TIME.txt"
fp "builtin timestamp + read /etc/timezone"

# 内建遍历 /proc: 读取普通文件状态行(防 PID 竞态消失)
proc_read_line() {
    local f="$1" var="$2"
    if [ -f "$f" ] && [ ! -p "$f" ]; then
        IFS= read -r "$var" < "$f" 2>/dev/null || true
        return 0
    fi
    printf -v "$var" '%s' ""
    return 1
}

# ============================================================================
# [proc] 易失进程快照 (纯 Bash 内建解析 status/comm/cmdline/environ/maps/stack)
# ============================================================================
if in_only_skip proc; then
    echo "[*] [易失] /proc 内建解析..."
    fp "builtin loop /proc/[0-9]*/status,comm,cmdline,environ,maps"
    printf 'PID\tCOMM\tPPID\tUID\tSTATE\tCMDLINE\n' > "$OUTDIR/ProcInfo/proc_builtin_table.tsv"
    : > "$OUTDIR/ProcInfo/proc_environ_ld.txt"
    : > "$OUTDIR/ProcInfo/proc_maps_suspicious.txt"
    : > "$OUTDIR/ProcInfo/proc_stack_packet_recvmsg.txt"

    for p in /proc/[0-9]*; do
        [ -d "$p" ] || continue
        local_pid="${p#/proc/}"
        comm=""; ppid=""; uid_v=""; state_v=""
        if is_regular_file "$p/status" && { exec 3< "$p/status"; } 2>/dev/null; then
            while IFS= read -r ln <&3; do
                case "$ln" in
                    Name:*) comm="${ln#Name:}"; comm="${comm# }" ;;
                    PPid:*) ppid="${ln#PPid:}"; ppid="${ppid# }" ;;
                    State:*) state_v="${ln#State:}"; state_v="${state_v# }" ;;
                    Uid:*) uid_v="${ln#Uid:}" ;;
                esac
            done
            exec 3<&-
        fi
        cmdline=""
        if is_regular_file "$p/cmdline" && { exec 3< "$p/cmdline"; } 2>/dev/null; then
            while IFS= read -r -d '' arg <&3; do
                cmdline="${cmdline}${cmdline:+ }${arg}"
            done
            exec 3<&-
        fi
        comm_clean="${comm//$'\t'/ }"
        cmd_clean="${cmdline//$'\t'/ }"
        printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$local_pid" "$comm_clean" "$ppid" "$uid_v" "$state_v" "$cmd_clean" >> "$OUTDIR/ProcInfo/proc_builtin_table.tsv"

        # environ 中 LD_PRELOAD 内建过滤
        if is_regular_file "$p/environ" && { exec 3< "$p/environ"; } 2>/dev/null; then
            ld_hit=""
            while IFS= read -r -d '' kv <&3 2>/dev/null; do
                case "$kv" in LD_PRELOAD=*|LD_LIBRARY_PATH=*) ld_hit="${ld_hit} ${kv}" ;; esac
            done
            exec 3<&-
            if [ -n "$ld_hit" ]; then
                printf '%s (pid=%s):%s\n' "$p" "$local_pid" "$ld_hit" >> "$OUTDIR/ProcInfo/proc_environ_ld.txt"
            fi
        fi
        # maps 可执行可疑段
        if is_regular_file "$p/maps" && { exec 3< "$p/maps"; } 2>/dev/null; then
            while IFS= read -r ml <&3 2>/dev/null; do
                case "$ml" in
                    *rwxp*|*r-xp*) case "$ml" in *deleted*|*memfd*|*/dev/shm/*|*/tmp/*) printf '%s: %s\n' "$p" "$ml" >> "$OUTDIR/ProcInfo/proc_maps_suspicious.txt" ;; esac ;;
                esac
            done
            exec 3<&-
        fi
        # 内核栈 cBPF 特征 (root 可读时内建 [[ =~ ]])
        if [ -r "$p/stack" ] && [ -f "$p/stack" ] && { exec 3< "$p/stack"; } 2>/dev/null; then
            stack_txt=""
            while IFS= read -r sl <&3 2>/dev/null; do stack_txt="${stack_txt} $sl"; done
            exec 3<&-
            if [[ "$stack_txt" =~ packet_recvmsg|wait_for_more_packets ]]; then
                printf 'pid=%s %s\n' "$local_pid" "$stack_txt" >> "$OUTDIR/RootkitHunt/proc_stack_packet_recvmsg.txt"
            fi
        fi
    done

    # exe 软链外部补充(打不可信来源标签)
    if command -v readlink >/dev/null 2>&1; then
        : > "$OUTDIR/ProcInfo/proc_exe_readlink_untrusted.tsv"
        for p in /proc/[0-9]*; do
            [ -d "$p" ] || continue
            t=$(readlink "$p/exe" 2>/dev/null || true)
            [ -n "$t" ] && printf '%s\t%s\n' "${p#/proc/}" "$t" >> "$OUTDIR/ProcInfo/proc_exe_readlink_untrusted.tsv"
        done
        fp "external readlink loop over /proc/*/exe (tagged untrusted_tool_source)"
        printf 'readlink\treadlink loop /proc/*/exe\tuntrusted_tool_source=true\n' >> "$EXT_USAGE"
    else
        logmiss "readlink 缺失: /proc/<pid>/exe 目标软链值缺失(内建无法读软链)"
    fi

    # ps 外部参考视图(非主数据源, 打不可信标签)
    ext_run "$OUTDIR/ProcInfo/ps_auxwwf_untrusted.txt" "ps reference" ps auxwwf || true
    ext_run "$OUTDIR/ProcInfo/ps_pids_untrusted.txt" "ps pids" ps -eo pid || true
fi

# ============================================================================
# [network] 网络: /proc/net 原始内建复制 + 内建十六进制解析 + ss/netstat 参考
# ============================================================================
if in_only_skip network; then
    echo "[*] [易失] 网络连接与 /proc/net..."
    fp "builtin parse /proc/net/{tcp,tcp6,udp,udp6}"
    printf 'PROTO\tLOCAL_IP\tLOCAL_PORT\tREMOTE_IP\tREMOTE_PORT\tSTATE_HEX\tUID\tINODE\n' > "$OUTDIR/Network/proc_net_builtin_parsed.tsv"
    for pair in "tcp:0" "tcp6:1" "udp:0" "udp6:1"; do
        f="/proc/net/${pair%%:*}"
        v6="${pair##*:}"
        is_regular_file "$f" || continue
        first=1
        while IFS= read -r ln || [ -n "$ln" ]; do
            if [ $first -eq 1 ]; then first=0; continue; fi
            set -- $ln
            [ $# -ge 10 ] || continue
            la="$2"; lp="${la##*:}"; lah="${la%%:*}"
            ra="$3"; rp="${ra##*:}"; rah="${ra%%:*}"
            st="$4"
            uval="${8:-0}"; ino="${10:-0}"
            if [ "$v6" = "0" ] && [ ${#lah} -ge 8 ]; then
                b0="${lah:0:2}"; b1="${lah:2:2}"; b2="${lah:4:2}"; b3="${lah:6:2}"
                lip="$((16#$b3)).$((16#$b2)).$((16#$b1)).$((16#$b0))"
                r0="${rah:0:2}"; r1="${rah:2:2}"; r2="${rah:4:2}"; r3="${rah:6:2}"
                rip="$((16#$r3)).$((16#$r2)).$((16#$r1)).$((16#$r0))"
            else
                lip="$lah"; rip="$rah"
            fi
            lpd=$((16#$lp)); rpd=$((16#$rp))
            proto="${pair%%:*}"; [ "$v6" = "1" ] && proto="${proto}6"
            printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$proto" "$lip" "$lpd" "$rip" "$rpd" "$st" "$uval" "$ino" >> "$OUTDIR/Network/proc_net_builtin_parsed.tsv"
        done < "$f"
        # 原始留存
        builtin_copy_text "$f" "$OUTDIR/Network/$(basename "$f")_raw.txt" || true
    done
    builtin_copy_text /proc/net/arp "$OUTDIR/Network/arp_raw.txt" || true
    builtin_copy_text /proc/net/route "$OUTDIR/Network/route_raw.txt" || true
    builtin_copy_text /proc/net/packet "$OUTDIR/Network/packet_raw.txt" || true
    copy_src /etc/resolv.conf "Network" || true
    copy_src /etc/hosts "Network" || true
    copy_src /etc/nsswitch.conf "Network" || true

    ext_run "$OUTDIR/Network/ss_tuanp_untrusted.txt" "ss reference" ss -tuanp || true
    ext_run "$OUTDIR/Network/netstat_tuanp_untrusted.txt" "netstat reference" netstat -tuanp || true
    ext_run "$OUTDIR/Network/conntrack_untrusted.txt" "conntrack" conntrack -L || true
    ext_run "$OUTDIR/Network/iptables_save_untrusted.txt" "iptables-save" iptables-save || true
    ext_run "$OUTDIR/Network/nft_ruleset_untrusted.txt" "nft" nft list ruleset || true
fi

# ============================================================================
# [kernel] 内核与模块
# ============================================================================
if in_only_skip kernel; then
    echo "[*] [内核] 模块三视角与系统信息..."
    builtin_copy_text /proc/modules "$OUTDIR/Kernel/proc_modules_raw.txt" || true
    builtin_copy_text /proc/sys/kernel/tainted "$OUTDIR/Kernel/tainted.txt" || true
    builtin_copy_text /proc/sys/kernel/core_pattern "$OUTDIR/SystemInfo/core_pattern.txt" || true
    builtin_copy_text /etc/os-release "$OUTDIR/SystemInfo/os-release.txt" || true
    : > "$OUTDIR/Kernel/sys_module_names.txt"
    for m in /sys/module/*; do
        [ -d "$m" ] || continue
        n="${m#/sys/module/}"
        has_sec="builtin_or_no_sections"
        [ -d "$m/sections" ] && has_sec="loadable_sections"
        printf '%s\t%s\n' "$n" "$has_sec" >> "$OUTDIR/Kernel/sys_module_names.txt"
    done
    ext_run "$OUTDIR/Kernel/dmesg_untrusted.txt" "dmesg" dmesg || true
    ext_run "$OUTDIR/SystemInfo/uname_untrusted.txt" "uname" uname -a || true
fi

# ============================================================================
# [account] 账户与 SSH (shadow 绝不复制内容, 内建行数+mtime)
# ============================================================================
if in_only_skip account || in_only_skip ssh; then
    if in_only_skip account; then
        echo "[*] [认证] 账号与密码元数据..."
        builtin_copy_text /etc/passwd "$OUTDIR/SystemInfo/passwd" || true
        builtin_copy_text /etc/group "$OUTDIR/SystemInfo/group" || true
        {
            for sf in /etc/shadow /etc/gshadow; do
                p_resolved="${FORCE_ROOT_PREFIX%/}${sf}"
                if [ -r "$p_resolved" ] && is_regular_file "$p_resolved"; then
                    n=0
                    while IFS= read -r _; do n=$((n + 1)); done < "$p_resolved"
                    printf '%s lines=%s (内容未采集, 安全纪律)\n' "$sf" "$n"
                else
                    printf '%s unreadable (元数据不可读)\n' "$sf"
                    logmiss "$sf 不可读(非 root 常态降级): 密码面缺口"
                fi
            done
        } > "$OUTDIR/SystemInfo/shadow_linecount_metadata.txt"
        ext_run "$OUTDIR/SystemInfo/shadow_stat_untrusted.txt" "stat shadow" stat -c '%n mtime=%y mode=%a' /etc/shadow /etc/passwd || true
        copy_src /etc/sudoers "SystemInfo" || true
        for sd in /etc/sudoers.d /etc/pam.d /etc/sysctl.d /etc/modprobe.d /etc/modules-load.d; do
            if [ -d "${FORCE_ROOT_PREFIX%/}${sd}" ]; then
                ensure_dir "$OUTDIR/Persistence${sd}"
                ext_cp_tree "${FORCE_ROOT_PREFIX%/}${sd}" "$OUTDIR/Persistence${sd}" || true
            else
                logmiss "目录不存在(常态): $sd"
            fi
        done
    fi
    if in_only_skip ssh; then
        echo "[*] [认证] SSH 配置与公钥(不采私钥)..."
        copy_src /etc/ssh/sshd_config "SSH" || true
        copy_src /etc/ssh/ssh_config "SSH" || true
        copy_src /etc/ssh/sshrc "SSH" || true
        for sd in /etc/ssh/sshd_config.d; do
            if [ -d "${FORCE_ROOT_PREFIX%/}${sd}" ]; then
                ensure_dir "$OUTDIR/SSH${sd}"
                ext_cp_tree "${FORCE_ROOT_PREFIX%/}${sd}" "$OUTDIR/SSH${sd}" || true
            fi
        done
        ext_run "$OUTDIR/SSH/sshd_T_untrusted.txt" "sshd -T reference" sshd -T || true
        for home in /root /home/*; do
            [ -d "$home" ] || continue
            if [ -d "$home/.ssh" ]; then
                mkdir -p "$OUTDIR/SSH/keys_${home#/}" 2>/dev/null || true
                for kf in authorized_keys authorized_keys2 rc; do
                    [ -f "$home/.ssh/$kf" ] && cp -a "$home/.ssh/$kf" "$OUTDIR/SSH/keys_${home#/}/" 2>/dev/null || true
                done
            fi
        done
    fi
fi

# ============================================================================
# [persistence] 持久化配置镜像 (排除私钥, 保留软链关系)
# ============================================================================
if in_only_skip persistence; then
    echo "[*] [持久化] 配置文件镜像复制..."
    mkdir -p "$OUTDIR/Persistence/mirror" 2>/dev/null || true
    PERSIST_TARGETS="/etc/crontab /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /etc/anacrontab /etc/systemd/system /usr/lib/systemd/system /lib/systemd/system /etc/rc.local /etc/init.d /etc/ld.so.preload /etc/ld.so.conf /etc/profile /etc/profile.d /etc/bashrc /etc/bash.bashrc /etc/xdg/autostart /etc/update-motd.d /etc/modules-load.d /etc/modprobe.d /etc/udev/rules.d"
    for t in $PERSIST_TARGETS; do
        copy_src "$t" "Persistence/mirror" || true
    done
    # 用户级 rc/history/autostart/linger
    for home in /root /home/*; do
        [ -d "$home" ] || continue
        ubn="${home#/}"
        for rcf in .bashrc .bash_profile .profile .bash_logout .zshrc; do
            [ -f "$home/$rcf" ] && mkdir -p "$OUTDIR/Persistence/users/$ubn" && ext_cp "$home/$rcf" "$OUTDIR/Persistence/users/$ubn/" >/dev/null || true
        done
        if in_only_skip history; then :; fi
        for hf in .bash_history .zsh_history .python_history .mysql_history .rediscli_history .viminfo; do
            if [ -f "$home/$hf" ]; then
                mkdir -p "$OUTDIR/UserHistory/$ubn" 2>/dev/null || true
                ext_cp "$home/$hf" "$OUTDIR/UserHistory/$ubn/" || true
            fi
        done
    done
    if [ -d "${FORCE_ROOT_PREFIX%/}/var/lib/systemd/linger" ]; then
        mkdir -p "$OUTDIR/Persistence/linger" 2>/dev/null || true
        cp -a "${FORCE_ROOT_PREFIX%/}/var/lib/systemd/linger/." "$OUTDIR/Persistence/linger/" 2>/dev/null || true
    fi
fi

# ============================================================================
# [logs] 日志: /var/log 关键日志 + 轮转 + journal(/var + /run) + auditd + 云代理
# ============================================================================
if in_only_skip logs; then
    echo "[*] [日志] 关键日志、journal 与 auditd..."
    fp "builtin list /var/log and copy key logs"
    : > "$OUTDIR/Logs/var_log_listing.txt"
    shopt -s nullglob
    for lf in /var/log/*; do
        if [ -f "$lf" ]; then
            printf '%s\n' "${lf}" >> "$OUTDIR/Logs/var_log_listing.txt"
        elif [ -d "$lf" ]; then
            printf '%s/\n' "$lf" >> "$OUTDIR/Logs/var_log_listing.txt"
        fi
    done
    shopt -u nullglob
    for lg in auth.log secure messages syslog cron auth.log.1 secure-20260101 wtmp btmp lastlog faillog dpkg.log yum.log dnf.log; do
        copy_src "/var/log/$lg" "Logs" || true
    done
    # 通配轮转日志与 .gz
    shopt -s nullglob
    for lg in /var/log/auth.log* /var/log/secure* /var/log/messages* /var/log/syslog* /var/log/wtmp* /var/log/btmp* /var/log/dnf.log*; do
        [ -f "$lg" ] || continue
        bn="$(basename "$lg")"
        [ -e "$OUTDIR/Logs/raw/var/log/$bn" ] || cp -a "$lg" "$OUTDIR/Logs/raw/var/log/" 2>/dev/null || true
    done
    shopt -u nullglob
    for jdir in /var/log/journal /run/log/journal; do
        if [ -d "${FORCE_ROOT_PREFIX%/}${jdir}" ]; then
            mkdir -p "$OUTDIR/Logs${jdir}" 2>/dev/null || true
            ext_cp_tree "${FORCE_ROOT_PREFIX%/}${jdir}" "$OUTDIR/Logs${jdir}" || true
        else
            logmiss "journal 目录不存在: $jdir"
        fi
    done
    if [ -d "${FORCE_ROOT_PREFIX%/}/var/log/audit" ]; then
        mkdir -p "$OUTDIR/Logs/var/log/audit" 2>/dev/null || true
        cp -a "${FORCE_ROOT_PREFIX%/}/var/log/audit/." "$OUTDIR/Logs/var/log/audit/" 2>/dev/null || true
    fi
    copy_src /etc/audit/auditd.conf "Logs" || true
    copy_src /etc/audit/audit.rules "Logs" || true
    if [ -d "${FORCE_ROOT_PREFIX%/}/etc/audit/rules.d" ]; then
        mkdir -p "$OUTDIR/Logs/etc/audit/rules.d" 2>/dev/null || true
        cp -a "${FORCE_ROOT_PREFIX%/}/etc/audit/rules.d/." "$OUTDIR/Logs/etc/audit/rules.d/" 2>/dev/null || true
    fi
fi

# ============================================================================
# [rootkit] Rootkit 专项与包基线外部参考 (BTF 小体积直接复制)
# ============================================================================
if in_only_skip rootkit; then
    echo "[*] [Rootkit] 专项采集与 BTF 留存..."
    builtin_copy_text /proc/net/packet "$OUTDIR/RootkitHunt/proc_net_packet.txt" || true
    copy_src /proc/sys/kernel/kptr_restrict "RootkitHunt" || true
    if [ -f /sys/kernel/btf/vmlinux ]; then
        mkdir -p "$OUTDIR/RootkitHunt/btf" 2>/dev/null || true
        cp -a /sys/kernel/btf/vmlinux "$OUTDIR/RootkitHunt/btf/vmlinux" 2>/dev/null || logmiss "BTF vmlinux 复制失败"
    fi
    ext_run "$OUTDIR/RootkitHunt/bpftool_prog_untrusted.txt" "bpftool prog" bpftool prog list || true
    ext_run "$OUTDIR/RootkitHunt/bpftool_map_untrusted.txt" "bpftool map" bpftool map list || true
    if [ "${LINUXSC_PKG_VA_ALL:-0}" = "1" ]; then
        ext_run "$OUTDIR/RootkitHunt/rpm_Va_untrusted.txt" "rpm -Va all" rpm -Va || true
        ext_run "$OUTDIR/RootkitHunt/dpkg_V_untrusted.txt" "dpkg -V all" dpkg -V || true
    else
        ext_run "$OUTDIR/RootkitHunt/rpm_Va_untrusted.txt" "rpm -Va keypkgs" rpm -Va openssh-server pam keyutils-libs || true
        ext_run "$OUTDIR/RootkitHunt/dpkg_V_untrusted.txt" "dpkg -V keypkgs" dpkg -V openssh-server libpam-modules libkeyutils1 || true
    fi
fi

# 已删 exe 简单恢复(外部 dd 可用时, 单样本 20MB 上限)
if [ "$PROFILE" = "strict" ] && command -v dd >/dev/null 2>&1; then
    fp "recover deleted /proc/*/exe via dd cap 20MB"
    for p in /proc/[0-9]*; do
        [ -d "$p" ] || continue
        t=$(readlink "$p/exe" 2>/dev/null || echo "")
        case "$t" in
            *"(deleted)"*)
                pid="${p#/proc/}"
                out_bin="$OUTDIR/RecoveredBinaries/pid${pid}_deleted_exe.bin"
                fp "dd if=$p/exe of=$out_bin bs=1M count=20"
                dd if="$p/exe" of="$out_bin" bs=1M count=20 >/dev/null 2>&1 || logmiss "dd 恢复失败(进程退出竞态或权限): pid=$pid"
                ;;
        esac
    done
fi

# CloudAgents P0 存在性与采集(精简独立实现, 不依赖 grep/find)
if in_only_skip cloud; then
    PRES="$OUTDIR/CloudAgents/_presence.txt"
    : > "$PRES"
    for spec in "/usr/local/aegis:aegis" "/usr/local/qcloud/YunJing:yunjing" "/usr/local/hostguard:hss" "/opt/qingteng:qingteng" "/var/log/osquery:osquery" "/var/ossec:wazuh" "/var/log/microsoft/mdatp:mde"; do
        src="${spec%%:*}"; nm="${spec#*:}"
        if [ -d "${FORCE_ROOT_PREFIX%/}${src}" ]; then
            printf 'FOUND\t%s\t%s\n' "$nm" "$src" >> "$PRES"
            mkdir -p "$OUTDIR/CloudAgents/$nm" 2>/dev/null || true
            cp -a "${FORCE_ROOT_PREFIX%/}${src}" "$OUTDIR/CloudAgents/$nm/" 2>/dev/null || logmiss "云代理目录复制受限: $src"
        else
            printf 'MISSING\t%s\t%s\n' "$nm" "$src" >> "$PRES"
        fi
    done
fi

if [ "$IS_ROOT" -eq 0 ]; then
    printf '非 root 采集,覆盖受限(详见 _COLLECT_ERRORS.log)\n' >> "$OUTDIR/_COLLECTION_TIME.txt"
fi

# 收尾统计(纯内建计数)
FAIL_CNT_FINAL=0
MISS_CNT_FINAL=0
while IFS= read -r l; do
    case "$l" in
        *'] FAIL '*) FAIL_CNT_FINAL=$((FAIL_CNT_FINAL + 1)) ;;
        *'] MISS '*) MISS_CNT_FINAL=$((MISS_CNT_FINAL + 1)) ;;
    esac
done < "$FAILLOG"

# _HASH_MANIFEST.txt (默认声明平台侧哈希; -Hash 时用 sha256sum 内联逐文件哈希, 不调用 find)
MANIFEST="$OUTDIR/_HASH_MANIFEST.txt"
shopt -s nullglob globstar dotglob
ALL_FILES=("$OUTDIR"/**)
shopt -u dotglob

if [ "$HASH_MODE" -eq 1 ] && command -v sha256sum >/dev/null 2>&1; then
    {
        printf 'LinuxInfoSC-Legacy SHA256 Manifest\nMode=HASH_ALL\n================================================\n'
    } > "$MANIFEST"
    fp "sha256sum batch per-file hashing (strict -Hash mode, summary only)"
    for f in "${ALL_FILES[@]}"; do
        [ -f "$f" ] || continue
        case "$f" in "$MANIFEST") continue ;; esac
        hout=$(sha256sum "$f" 2>/dev/null || true)
        hline="${hout%% *}"
        if [ -n "$hline" ]; then
            printf '%s  %s\n' "$hline" "$f" >> "$MANIFEST"
        else
            logmiss "sha256sum 读取失败: $f"
        fi
    done
    rhout=$(sha256sum "$MANIFEST" 2>/dev/null || true)
    ROOT_HASH="${rhout%% *}"
    {
        printf '================================================\n'
        printf 'MANIFEST_ROOT_SHA256=%s\n' "$ROOT_HASH"
    } >> "$MANIFEST"
else
    {
        printf 'LinuxInfoSC Forensic Collection - Integrity Manifest\n'
        printf 'Host=%s Generated=%s\n' "$HOST_SHORT" "$NOW_S"
        printf 'Mode=DEFAULT_NO_HASH\n'
        printf '[NOT HASHED AT COLLECTION TIME - default mode]\n'
        printf 'File integrity SHA256 is computed by the analysis machine at ingest.\n'
        if [ "$HASH_MODE" -eq 1 ]; then
            printf 'NOTE: strict hash requested but sha256sum binary is unavailable (MISS).\n'
            logmiss "严格哈希档要求 sha256sum 但命令不存在, 降级为未哈希声明"
        fi
        printf '================================================\n'
    } > "$MANIFEST"
fi
shopt -u globstar nullglob

echo "[*] Legacy 采集完成: 退出 FAIL 记录 ${FAIL_CNT_FINAL} 条, MISS 缺口记录 ${MISS_CNT_FINAL} 条"
echo "[*] 输出目录: $OUTDIR"
echo "Thank you~ Bye...."
exit 0
