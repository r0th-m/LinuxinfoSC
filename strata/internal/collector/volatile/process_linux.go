//go:build linux

package volatile

import (
	"bufio"
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// CollectProcesses — 枚举 /proc/[pid], 不调 ps
func CollectProcesses() ([]Process, []string) {
	var procs []Process
	var errs []string

	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, []string{"读 /proc 失败: " + err.Error()}
	}
	envKeys := make(map[string]struct{}, len(ProcessEnvKeys))
	for _, k := range ProcessEnvKeys {
		envKeys[k] = struct{}{}
	}
	for _, e := range entries {
		name := e.Name()
		pid, err := strconv.Atoi(name)
		if err != nil || pid <= 0 {
			continue
		}
		p, err := readOneProc(pid, envKeys)
		if err != nil {
			// 短命进程已退出 = 正常, 不当错误; 其它情况上报
			if !os.IsNotExist(err) {
				errs = append(errs, name+": "+err.Error())
			}
			continue
		}
		procs = append(procs, *p)
	}
	return procs, errs
}

func readOneProc(pid int, envKeys map[string]struct{}) (*Process, error) {
	base := "/proc/" + strconv.Itoa(pid)
	p := &Process{PID: pid, NS: map[string]string{}, Env: map[string]string{}}

	// status: PPID/UID/GID/State/Name
	if data, err := os.ReadFile(base + "/status"); err == nil {
		parseStatus(data, p)
	} else {
		return nil, err
	}

	// cmdline
	if data, err := os.ReadFile(base + "/cmdline"); err == nil && len(data) > 0 {
		p.Cmdline = splitNul(data)
	}

	// comm (kthread 等无 cmdline 的回退)
	if data, err := os.ReadFile(base + "/comm"); err == nil {
		p.Comm = strings.TrimSpace(string(data))
	}

	// stat: 第 22 列 starttime (jiffies since boot)
	if data, err := os.ReadFile(base + "/stat"); err == nil {
		p.StartTime = parseStartTime(data)
	}

	// exe (软链), 检测 deleted
	if target, err := os.Readlink(base + "/exe"); err == nil {
		p.Exe = target
		if strings.HasSuffix(target, " (deleted)") {
			p.ExeDel = true
			p.Exe = strings.TrimSuffix(target, " (deleted)")
		}
	}

	// cwd / root
	if t, err := os.Readlink(base + "/cwd"); err == nil {
		p.Cwd = t
	}
	if t, err := os.Readlink(base + "/root"); err == nil {
		p.Root = t
	}

	// loginuid (audit, 用户登录身份); -1 = 未设
	p.LoginUID = -1
	if data, err := os.ReadFile(base + "/loginuid"); err == nil {
		s := strings.TrimSpace(string(data))
		if v, err := strconv.ParseInt(s, 10, 64); err == nil {
			p.LoginUID = normalizeLoginUID(v) // 哨兵 2^32-1 归一为 -1
		}
	}

	// ns/*
	if entries, err := os.ReadDir(base + "/ns"); err == nil {
		for _, e := range entries {
			if t, err := os.Readlink(filepath.Join(base, "ns", e.Name())); err == nil {
				p.NS[e.Name()] = t
			}
		}
	}

	// environ (白名单)
	if data, err := os.ReadFile(base + "/environ"); err == nil {
		for _, kv := range splitNul(data) {
			i := strings.IndexByte(kv, '=')
			if i <= 0 {
				continue
			}
			k := kv[:i]
			if _, ok := envKeys[k]; ok {
				p.Env[k] = kv[i+1:]
			}
		}
	}

	// 打开 fd 数
	if entries, err := os.ReadDir(base + "/fd"); err == nil {
		p.OpenFDs = len(entries)
	}

	// maps: 只挑可疑路径的可执行映射
	if f, err := os.Open(base + "/maps"); err == nil {
		scanner := bufio.NewScanner(f)
		buf := make([]byte, 0, 64*1024)
		scanner.Buffer(buf, 1024*1024)
		seen := map[string]struct{}{}
		for scanner.Scan() {
			line := scanner.Text()
			// addr perms offset dev inode pathname
			fields := strings.Fields(line)
			if len(fields) < 6 || !strings.Contains(fields[1], "x") {
				continue
			}
			path := fields[5]
			if isSuspiciousLibPath(path) {
				if _, ok := seen[path]; !ok {
					seen[path] = struct{}{}
					p.MapsLib = append(p.MapsLib, path)
				}
			}
		}
		f.Close()
	}

	return p, nil
}

func parseStatus(data []byte, p *Process) {
	s := bufio.NewScanner(bytes.NewReader(data))
	for s.Scan() {
		line := s.Text()
		switch {
		case strings.HasPrefix(line, "Name:"):
			if p.Comm == "" {
				p.Comm = strings.TrimSpace(strings.TrimPrefix(line, "Name:"))
			}
		case strings.HasPrefix(line, "PPid:"):
			if v, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "PPid:"))); err == nil {
				p.PPID = v
			}
		case strings.HasPrefix(line, "State:"):
			fs := strings.Fields(line)
			if len(fs) >= 2 {
				p.State = fs[1]
			}
		case strings.HasPrefix(line, "Uid:"):
			fs := strings.Fields(line)
			if len(fs) >= 2 {
				if v, err := strconv.ParseUint(fs[1], 10, 32); err == nil {
					p.UID = uint32(v)
				}
			}
		case strings.HasPrefix(line, "Gid:"):
			fs := strings.Fields(line)
			if len(fs) >= 2 {
				if v, err := strconv.ParseUint(fs[1], 10, 32); err == nil {
					p.GID = uint32(v)
				}
			}
		}
	}
}

// /proc/[pid]/stat 的格式: "pid (comm) state ..." 注意 comm 含括号且可能含空格
// starttime 是第 22 个字段
func parseStartTime(data []byte) uint64 {
	// 从最后一个 ')' 后切, 避免 comm 里的空格
	idx := bytes.LastIndexByte(data, ')')
	if idx < 0 {
		return 0
	}
	rest := string(data[idx+1:])
	fs := strings.Fields(rest)
	// rest 的第 1 个字段是 state, starttime 是 rest 的第 20 个 (22 - 2)
	if len(fs) < 20 {
		return 0
	}
	if v, err := strconv.ParseUint(fs[19], 10, 64); err == nil {
		return v
	}
	return 0
}

func splitNul(data []byte) []string {
	parts := bytes.Split(data, []byte{0})
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if len(p) > 0 {
			out = append(out, string(p))
		}
	}
	return out
}

func isSuspiciousLibPath(path string) bool {
	if path == "" || path == "[heap]" || path == "[stack]" || path == "[vdso]" || path == "[vsyscall]" {
		return false
	}
	switch {
	case strings.HasPrefix(path, "/tmp/"),
		strings.HasPrefix(path, "/dev/shm/"),
		strings.HasPrefix(path, "/var/tmp/"),
		strings.HasPrefix(path, "/run/user/"),
		strings.Contains(path, " (deleted)"):
		return true
	}
	return false
}
