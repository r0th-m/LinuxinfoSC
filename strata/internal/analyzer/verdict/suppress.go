package verdict

import (
	"strings"

	"strata/internal/collector/volatile"
)

// applySuppress — LinIR 风格误报抑制
// 原则: 不删 finding, 而是标 Suppressed=true, 给 SuppressedBy 留痕
// 这样保持透明性 — 分析师能看到"原本会报但被抑制"的全集
func applySuppress(findings []Finding, snap *volatile.Snapshot) {
	for i := range findings {
		f := &findings[i]
		switch f.Subject {
		case SubjFile:
			if reason := suppressFile(f); reason != "" {
				f.Suppressed = true
				f.SuppressedBy = reason
			}
		case SubjProcess:
			if reason := suppressProcess(f, snap); reason != "" {
				f.Suppressed = true
				f.SuppressedBy = reason
			}
		}
	}
}

// 文件 finding 抑制
func suppressFile(f *Finding) string {
	path := f.Target

	// 合法临时路径(systemd-private/snap/go-build/buildkit)
	for _, pref := range legitTempPrefixes {
		if strings.HasPrefix(path, pref) {
			return "legit-temp-path:" + pref
		}
	}

	// .git/hooks/*.sample — 这是 git 自带模板, 全是 .sh 在临时路径误命中 webshell
	if strings.Contains(path, "/.git/hooks/") && strings.HasSuffix(path, ".sample") {
		return "git-hook-template"
	}

	// 仅命中 webshell-candidate 且无 YARA — 单点低信号, 不抑制但降级
	// (实际项目里可挂自定义白名单文件; M4 简化版省略)

	return ""
}

var legitTempPrefixes = []string{
	"/tmp/systemd-private-",
	"/run/user/0/snap/",
	"/var/lib/snapd/",
	"/tmp/go-build",
	"/tmp/buildkit-",
	"/tmp/.X11-unix/",
	"/tmp/.ICE-unix/",
	"/tmp/.font-unix/",
}

// 进程 finding 抑制
func suppressProcess(f *Finding, snap *volatile.Snapshot) string {
	// 包管理器子进程: apt/dpkg/yum/dnf/zypper/pacman/apk — 它们经常 curl 下载, 不算后门
	// 解析 target "pid=X comm=Y" 出 pid, 查父链是否是包管理器
	pid := parsePID(f.Target)
	if pid <= 0 || snap == nil {
		return ""
	}
	for steps := 0; steps < 6; steps++ { // 最多回溯 6 层父
		p := findProc(snap, pid)
		if p == nil || p.PID <= 1 {
			break
		}
		if isPackageMgr(p.Comm) {
			return "package-mgr-descendant:" + p.Comm
		}
		pid = p.PPID
	}
	return ""
}

func parsePID(target string) int {
	// target 形如 "pid=123 comm=xxx"
	if !strings.HasPrefix(target, "pid=") {
		return 0
	}
	rest := target[4:]
	end := strings.IndexByte(rest, ' ')
	if end < 0 {
		end = len(rest)
	}
	n := 0
	for i := 0; i < end; i++ {
		c := rest[i]
		if c < '0' || c > '9' {
			return 0
		}
		n = n*10 + int(c-'0')
	}
	return n
}

func isPackageMgr(comm string) bool {
	switch comm {
	case "apt", "apt-get", "dpkg", "dpkg-deb", "yum", "dnf", "zypper",
		"pacman", "apk", "rpm", "snap", "flatpak":
		return true
	}
	return false
}
