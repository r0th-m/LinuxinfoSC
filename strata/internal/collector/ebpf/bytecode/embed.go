// Package bytecode — 嵌入预编译的 BPF 字节码 (.bpf.o ELF)
//
// 重新生成:
//   cd bpf && make
//   (产物落在本目录, 走 //go:embed 进二进制, 部署机零依赖)
//
// 注意:
//   - 这些 .o 是 clang -target bpf 产物, 仅供 syscall.SYS_BPF 加载
//   - .o 不含通用 x86/arm 指令; 跨架构差异在编译时 -D__TARGET_ARCH_* 已处理
//   - 加载失败的常见原因: 内核 <5.8 (无 ringbuf) / 缺 CAP_PERFMON
package bytecode

import (
	"embed"
	"fmt"
)

// 仓库 commit 时已含真 .bpf.o (跑过 cd bpf && make 的产物), 故 //go:embed 总匹配.
// 若 make clean 删了 .o, 重跑 make 再 go build.
//
//go:embed *.bpf.o
var FS embed.FS

// Programs — 我们维护的 BPF 程序清单 (与 bpf/*.bpf.c 一一对应)
type Program struct {
	Name string // 短名, 用于日志
	File string // embed FS 路径
}

var Programs = []Program{
	{Name: "exec", File: "trace_exec.bpf.o"},
	{Name: "net", File: "trace_net.bpf.o"},
}

// Load — 读出一个程序的 ELF 字节
func Load(name string) ([]byte, error) {
	for _, p := range Programs {
		if p.Name == name {
			return FS.ReadFile(p.File)
		}
	}
	return nil, fmt.Errorf("未知 BPF 程序: %s (可选: exec / net)", name)
}

// HaveBytecode — 编译时是否真嵌入了字节码
// (跑 make 前只有占位 .placeholder; 跑 make 后才有真 .bpf.o)
func HaveBytecode() bool {
	for _, p := range Programs {
		data, err := FS.ReadFile(p.File)
		if err != nil {
			return false
		}
		// 真 ELF 至少 64 字节且开头 \x7fELF
		if len(data) < 64 || string(data[:4]) != "\x7fELF" {
			return false
		}
	}
	return true
}
