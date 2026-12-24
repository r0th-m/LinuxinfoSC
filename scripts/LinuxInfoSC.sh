#!/bin/sh
# LinuxInfoSC 瘦启动器 (POSIX sh / bash / busybox ash 兼容, 不依赖 PowerShell/Python)
# 设计目标:
#   1. 优先探测同目录静态 Rust 采集器 linuxinfosc 能否在本机真实执行(--version 实测, 而非仅 [ -x ])
#      -> 自动覆盖 noexec 挂载、fapolicyd/IMA 执行拦截、架构不符、ELF 损坏等场景
#   2. Rust ELF 不能运行时转交同目录 LinuxInfoSC-Legacy.sh (bash >= 4.2)
#   3. 无参数默认拉起 Rust standard 档纯采集; 带参数原样透传(Rust 端已兼容 /lite /quick /strict -Hash)
#   4. 绝不自动 sudo / 绝不自动改系统配置, 原样透传退出码 0-5

# 仅用 shell 参数展开求脚本目录, 不依赖外部 dirname
case "$0" in
    */*) SCRIPT_DIR_PART=${0%/*} ;;
    *)   SCRIPT_DIR_PART=. ;;
esac
ROOT_DIR=$(CDPATH= cd -- "$SCRIPT_DIR_PART" 2>/dev/null && pwd -P)
if [ -z "$ROOT_DIR" ]; then
    ROOT_DIR=$PWD
fi

RUST_BIN="$ROOT_DIR/linuxinfosc"
LEGACY_SH="$ROOT_DIR/LinuxInfoSC-Legacy.sh"

# 支持 --legacy / /legacy 或环境变量 LINUXSC_FORCE_LEGACY=1 强制走脚本兜底
FORCE_LEGACY=0
if [ "${LINUXSC_FORCE_LEGACY:-0}" = "1" ]; then
    FORCE_LEGACY=1
fi
if [ "${1:-}" = "--legacy" ] || [ "${1:-}" = "/legacy" ]; then
    FORCE_LEGACY=1
    shift
fi

run_legacy() {
    if [ ! -f "$LEGACY_SH" ]; then
        echo "[LinuxInfoSC] 错误: 找不到兜底脚本 $LEGACY_SH" >&2
        exit 2
    fi
    BASH_PATH=$(command -v bash 2>/dev/null || echo "")
    if [ -z "$BASH_PATH" ] && [ -x /bin/bash ]; then
        BASH_PATH=/bin/bash
    fi
    if [ -z "$BASH_PATH" ]; then
        echo "[LinuxInfoSC] 错误: Rust ELF 无法执行且系统缺少 bash(>=4.2) 运行 Legacy 兜底脚本。" >&2
        exit 2
    fi
    echo "[LinuxInfoSC] 进入纯原生 Bash 兜底采集模式 (LinuxInfoSC-Legacy.sh)..." >&2
    exec "$BASH_PATH" "$LEGACY_SH" "$@"
}

if [ "$FORCE_LEGACY" -eq 1 ]; then
    run_legacy "$@"
fi

if [ ! -f "$RUST_BIN" ]; then
    echo "[LinuxInfoSC] 未找到同目录 linuxinfosc 二进制, 尝试 Legacy 兜底..." >&2
    run_legacy "$@"
fi

# 实测二进制能否在当前内核/挂载/LSM 下真实启动
if ! "$RUST_BIN" --version >/dev/null 2>&1; then
    echo "[LinuxInfoSC] linuxinfosc 无法在本机启动(noexec/fapolicyd/IMA/架构不符?), 转 Legacy 兜底..." >&2
    run_legacy "$@"
fi

if [ "$#" -eq 0 ]; then
    exec "$RUST_BIN" collect --profile standard
else
    exec "$RUST_BIN" "$@"
fi
