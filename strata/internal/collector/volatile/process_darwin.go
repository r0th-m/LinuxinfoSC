//go:build darwin

// macOS 进程采集 — sysctl 风格, 不调 ps
//
// 关键差异 vs Linux:
//   - 无 /proc, 改 sysctl({CTL_KERN, KERN_PROC, KERN_PROC_ALL}) 取 kinfo_proc 数组
//   - cmdline + exe + env 走 sysctl({CTL_KERN, KERN_PROCARGS2, pid})
//   - 受 SIP/csrutil 限制, 其他用户的 env 拿不到, 与 Linux 非 root 受限等价
//
// 边界声明: 在 Linux 开发环境无法实测; 仅保证 GOOS=darwin go build 编译通过, 实际行为待 macOS 用户验证
package volatile

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"
	"syscall"
	"unsafe"
)

// macOS sysctl 节点常量(对应 sys/sysctl.h 与 sys/proc.h)
const (
	ctlKern          = 1
	kernProc         = 14
	kernProcAll      = 0
	kernProcArgs2    = 49
	kernProcPathname = 12
	sysSysctl        = 202 // darwin syscall number for __sysctl
)

// kinfo_proc 跨 macOS 版本的偏移
// 这两个字段在 10.7 ~ 14.x 都没变, 是稳定的:
//   kp_proc.p_pid  : int32 @ offset 40
//   kp_proc.p_comm : char[17] @ offset 243 (实际 16+1 nul)
// 整结构体大小 macOS 10.x-13.x 是 648 (arm64 与 amd64 一致)
const (
	kinfoProcSize  = 648
	offsetPID      = 40
	offsetCommBase = 243
	offsetCommLen  = 16
)

// CollectProcesses — macOS 实现
func CollectProcesses() ([]Process, []string) {
	var errs []string

	// 拿全量 kinfo_proc 数组
	mib := [3]int32{ctlKern, kernProc, kernProcAll}
	data, err := sysctlMIB(mib[:])
	if err != nil {
		return nil, []string{"sysctl KERN_PROC_ALL: " + err.Error()}
	}

	// 探测 stride: 通常是 648, 若不能整除则尝试附近常见值
	stride := kinfoProcSize
	if len(data)%stride != 0 {
		ok := false
		for try := 600; try <= 720; try++ {
			if len(data)%try == 0 {
				stride = try
				ok = true
				break
			}
		}
		if !ok {
			return nil, []string{fmt.Sprintf("KERN_PROC_ALL 返回 %d bytes 无法对齐已知 stride", len(data))}
		}
	}

	envKeys := make(map[string]struct{}, len(ProcessEnvKeys))
	for _, k := range ProcessEnvKeys {
		envKeys[k] = struct{}{}
	}

	var out []Process
	count := len(data) / stride
	for i := 0; i < count; i++ {
		buf := data[i*stride : (i+1)*stride]
		if len(buf) < offsetCommBase+offsetCommLen {
			continue
		}
		pid := int(int32(binary.LittleEndian.Uint32(buf[offsetPID : offsetPID+4])))
		if pid <= 0 {
			continue
		}
		comm := cstr(buf[offsetCommBase : offsetCommBase+offsetCommLen])

		p := Process{
			PID: pid, Comm: comm, LoginUID: -1,
			NS: map[string]string{}, Env: map[string]string{},
		}

		// 二次 sysctl 取 cmdline+exe+env
		if cmdline, exe, env, err := procArgs2(pid); err == nil {
			p.Cmdline = cmdline
			p.Exe = exe
			for k, v := range env {
				if _, ok := envKeys[k]; ok {
					p.Env[k] = v
				}
			}
		}
		if p.Exe == "" {
			if exe, err := procPathname(pid); err == nil {
				p.Exe = exe
			}
		}
		out = append(out, p)
	}
	return out, errs
}

// procArgs2 — KERN_PROCARGS2 缓冲格式:
//
//	uint32 argc
//	exe \0
//	padding \0...
//	argv[0]\0 argv[1]\0 ... argv[argc-1]\0
//	env[0]\0 env[1]\0 ... \0
func procArgs2(pid int) (cmdline []string, exe string, env map[string]string, err error) {
	mib := []int32{ctlKern, kernProcArgs2, int32(pid)}
	data, err := sysctlMIB(mib)
	if err != nil {
		return nil, "", nil, err
	}
	if len(data) < 4 {
		return nil, "", nil, fmt.Errorf("PROCARGS2 too short")
	}
	argc := int(binary.LittleEndian.Uint32(data[:4]))
	rest := data[4:]
	nul := bytes.IndexByte(rest, 0)
	if nul < 0 {
		return nil, "", nil, fmt.Errorf("PROCARGS2 no exe nul")
	}
	exe = string(rest[:nul])
	rest = rest[nul+1:]
	for len(rest) > 0 && rest[0] == 0 {
		rest = rest[1:]
	}
	for i := 0; i < argc && len(rest) > 0; i++ {
		nul := bytes.IndexByte(rest, 0)
		if nul < 0 {
			break
		}
		cmdline = append(cmdline, string(rest[:nul]))
		rest = rest[nul+1:]
	}
	env = map[string]string{}
	for len(rest) > 0 {
		nul := bytes.IndexByte(rest, 0)
		if nul <= 0 {
			break
		}
		kv := string(rest[:nul])
		rest = rest[nul+1:]
		if i := strings.IndexByte(kv, '='); i > 0 {
			env[kv[:i]] = kv[i+1:]
		}
	}
	return
}

func procPathname(pid int) (string, error) {
	mib := []int32{ctlKern, kernProcPathname, int32(pid)}
	data, err := sysctlMIB(mib)
	if err != nil {
		return "", err
	}
	return cstr(data), nil
}

// sysctlMIB — 直接调 darwin SYS___SYSCTL, 接受 int32 mib 数组
// 两阶段:先 NULL 拿 size, 再分配 buffer 真取
func sysctlMIB(mib []int32) ([]byte, error) {
	if len(mib) == 0 {
		return nil, fmt.Errorf("empty mib")
	}
	var size uintptr
	// 阶段 1: 拿 size
	_, _, errno := syscall.Syscall6(
		sysSysctl,
		uintptr(unsafe.Pointer(&mib[0])),
		uintptr(len(mib)),
		0,
		uintptr(unsafe.Pointer(&size)),
		0,
		0,
	)
	if errno != 0 {
		return nil, errno
	}
	if size == 0 {
		return nil, nil
	}
	// 阶段 2: 分配并取
	buf := make([]byte, size)
	_, _, errno = syscall.Syscall6(
		sysSysctl,
		uintptr(unsafe.Pointer(&mib[0])),
		uintptr(len(mib)),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)),
		0,
		0,
	)
	if errno != 0 {
		return nil, errno
	}
	return buf[:size], nil
}

func cstr(buf []byte) string {
	i := bytes.IndexByte(buf, 0)
	if i < 0 {
		i = len(buf)
	}
	return strings.TrimSpace(string(buf[:i]))
}
