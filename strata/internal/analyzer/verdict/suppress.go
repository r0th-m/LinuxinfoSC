package verdict

import (
	"strings"

	"strata/internal/analyzer/evidence"
	"strata/internal/collector/volatile"
)

// applySuppress — LinIR 风格误报抑制
// 原则: 不删 finding, 而是标 Suppressed=true, 给 SuppressedBy 留痕
// 这样保持透明性 — 分析师能看到"原本会报但被抑制"的全集
//
// 判据只对结构写, 不对样本写 (无机器名/进程名/条目式路径白名单):
//   - 合法临时路径形态 (systemd-private/snap/go-build 等固定命名 scheme)
//   - 包基线对账 (包管理器登记 + md5 复核一致 = 发行版原生)
//   - 采集器自产物形态 (工具输出契约, 与包管理器结构同级)
func applySuppress(findings []Finding, b *evidence.Bundle) {
	// 包基线对账集: md5 复核一致的路径 (baseline.json verified)
	var pkgVerified map[string]bool
	if b != nil && b.Baseline != nil && len(b.Baseline.Verified) > 0 {
		pkgVerified = make(map[string]bool, len(b.Baseline.Verified))
		for _, p := range b.Baseline.Verified {
			pkgVerified[p] = true
		}
	}
	var snap *volatile.Snapshot
	if b != nil {
		snap = b.Volatile
	}
	for i := range findings {
		f := &findings[i]
		switch f.Subject {
		case SubjFile:
			if reason := suppressFile(f, pkgVerified); reason != "" {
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
func suppressFile(f *Finding, pkgVerified map[string]bool) string {
	path := f.Target

	// 包基线对账: 文件被包管理器登记且 md5 与包记录一致 → 发行版原生,
	// suid/webshell/tamper 类元数据异常是结构性 FP (云监控代理等也由此获得正确出口)。
	// 内容级命中 (YARA) 不在此列 — 包对账解释的是元数据, 不解释内容签名。
	if pkgVerified[path] && !hasYaraHit(f) {
		return "pkg-baseline-verified"
	}

	// 采集器自产物 (自采自报): 证据包落盘后被 L0 索引/L1 深采又采回来
	if isCollectorArtefact(path) {
		return "collector-self-artefact"
	}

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

	return ""
}

// hasYaraHit — finding 是否带 YARA 内容命中 (tag 形如 "yara:<rule>")
func hasYaraHit(f *Finding) bool {
	for _, t := range f.Tags {
		if strings.HasPrefix(t, "yara:") {
			return true
		}
	}
	return false
}

// isCollectorArtefact — 采集器自身产物结构判定
// 对着采集器输出结构 (工具契约形态) 写, 不对具体机器路径写:
//
//	① 任一目录组件以 "LinuxSC_" 开头 — 采集器输出目录命名 scheme (LinuxSC_<ip>_<host>)
//	② 证据包契约文件 (manifest/签名/公钥/统一错误日志) 直接位于 evidence 输出目录下
func isCollectorArtefact(path string) bool {
	comps := strings.Split(strings.ReplaceAll(path, "\\", "/"), "/")
	for i, c := range comps {
		// ① 判目录组件 (i 非末位): 输出目录命名 scheme, 文件名撞前缀不算
		if i < len(comps)-1 && strings.HasPrefix(c, "LinuxSC_") {
			return true
		}
		if c == "evidence" && i == len(comps)-2 && collectorContractFiles[comps[len(comps)-1]] {
			return true
		}
	}
	return false
}

// 证据包契约文件形态 (采集器固定产出的监管链文件, 非条目式白名单)
var collectorContractFiles = map[string]bool{
	"manifest.json":        true,
	"manifest.sig":         true,
	"pubkey.ed25519.pem":   true,
	"_COLLECT_ERRORS.log":  true,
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
