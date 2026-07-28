# Strata eBPF — bytecode 编译 (一次性 build-time 依赖, 与运行时无关)
#
# 依赖:
#   - clang  (>=12 推荐, BPF target)
#   - llvm-strip
#   - bpftool (验证用, 非必需)
#   - linux-headers-$(uname -r) 提供 asm/types.h 等
#
# 产物:
#   ../internal/collector/ebpf/bytecode/*.bpf.o
#   走 embed.FS 嵌入 strata 二进制, 部署机零依赖

CLANG       ?= clang
LLVM_STRIP  ?= llvm-strip
BPFTOOL     ?= bpftool

# 内核架构 macro (BPF target 需要 __TARGET_ARCH_x86 等)
UNAME_M     := $(shell uname -m)
ifeq ($(UNAME_M),x86_64)
ARCH_DEFINE := -D__TARGET_ARCH_x86 -D__x86_64__
else ifeq ($(UNAME_M),aarch64)
ARCH_DEFINE := -D__TARGET_ARCH_arm64 -D__aarch64__
else
$(error 未支持的架构: $(UNAME_M))
endif

CFLAGS := -O2 -g -Wall -Werror \
          -target bpf \
          $(ARCH_DEFINE) \
          -I. \
          -nostdinc

SRCS := trace_exec.bpf.c trace_net.bpf.c
OUT_DIR := ../internal/collector/ebpf/bytecode
OBJS := $(SRCS:%.c=$(OUT_DIR)/%.o)

.PHONY: all clean verify check-tools

all: check-tools $(OBJS)

check-tools:
	@command -v $(CLANG)      >/dev/null 2>&1 || { echo >&2 "缺 clang (sudo apt install clang)"; exit 1; }
	@command -v $(LLVM_STRIP) >/dev/null 2>&1 || { echo >&2 "缺 llvm-strip (sudo apt install llvm)"; exit 1; }

$(OUT_DIR)/%.o: %.c common.h vmlinux_min.h
	@mkdir -p $(OUT_DIR)
	$(CLANG) $(CFLAGS) -c $< -o $@.unstripped
	$(LLVM_STRIP) -g $@.unstripped -o $@
	@rm -f $@.unstripped
	@echo "  ✓ $@"

# 可选: 用 bpftool 验证 bytecode 与 dump 程序
verify: $(OBJS)
	@for o in $(OBJS); do \
	    echo "=== $$o ==="; \
	    $(BPFTOOL) prog dump xlated file $$o 2>&1 | head -20 || true; \
	    echo; \
	done

clean:
	rm -f $(OUT_DIR)/*.o $(OUT_DIR)/*.unstripped
