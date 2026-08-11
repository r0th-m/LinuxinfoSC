package verdict

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"

	"strata/internal/analyzer/evidence"
	"strata/internal/collector/volatile"
)

// Run — 主入口(内嵌默认规则集): 吃 Bundle, 出 Verdict
func Run(b *evidence.Bundle) *Verdict {
	return RunWith(b, DefaultRuleSet())
}

// RunWith — 指定规则集的主入口; Verdict.RuleSetID 取自 rs.ID,
// 如实留痕实际所用规则集版本 ("同包不同规则重跑" 可辨)
func RunWith(b *evidence.Bundle, rs *RuleSet) *Verdict {
	v := &Verdict{
		BundleDir:   b.Dir,
		BundleHost:  b.Manifest.Host,
		BundlePhase: b.Manifest.Phase,
		BundleEnded: b.Manifest.EndedUTC,
		IntegrityOK: b.IntegrityOK,
		RuleSetID:   rs.ID,
	}

	if b.Volatile != nil {
		v.Findings = append(v.Findings, scoreProcesses(b.Volatile)...)
		v.Findings = append(v.Findings, scoreConnections(b.Volatile)...)
		v.Findings = append(v.Findings, scorePersistence(b.Volatile)...)
		v.Findings = append(v.Findings, scoreHost(b.Volatile)...)
	}
	if b.DeepScan != nil {
		v.Findings = append(v.Findings, scoreDeepScan(b.DeepScan)...)
	}
	// M7.2: 内存优先采集相关 finding
	v.Findings = append(v.Findings, scoreOrphanExes(b)...)
	v.Findings = append(v.Findings, scoreKmod(b)...)
	v.Findings = append(v.Findings, scoreSocketQueue(b)...)
	// P0-A: 账号 / 认证面
	if b.Accounts != nil {
		v.Findings = append(v.Findings, scoreAccounts(b.Accounts)...)
	}
	// P0-B: 登录历史 (rootremote 需对账 sshd 配置, 故传入)
	if b.LoginHist != nil {
		var sshd *volatile.SSHDConfig
		if b.Volatile != nil {
			sshd = b.Volatile.Persistence.SSHDConfig
		}
		v.Findings = append(v.Findings, scoreLoginHist(b.LoginHist, sshd, rs)...)
	}
	// P1-A: 完整性基线
	if b.Baseline != nil {
		v.Findings = append(v.Findings, scoreBaseline(b.Baseline)...)
	}
	// VShell C2 痕迹 (2026-08-11, 报告沉淀; 内部自守 nil/缺文件)
	v.Findings = append(v.Findings, scoreVShell(b)...)

	if rs.Suppression.Enabled {
		applySuppress(v.Findings, b)
	}
	v.Stats = summarize(v.Findings)
	return v
}

// ─── 进程维度 ───
func scoreProcesses(snap *volatile.Snapshot) []Finding {
	var out []Finding
	for _, p := range snap.Processes {
		score := 0
		var ev []Evidence
		var tags []string

		if p.ExeDel {
			score += 5
			ev = append(ev, Evidence{Source: "volatile.json", Locator: "pid=" + itoa(p.PID),
				Detail: "exe deleted: " + p.Exe})
			tags = append(tags, "exe-deleted")
		}
		if inTempPath(p.Exe) {
			score += 10
			ev = append(ev, Evidence{Source: "volatile.json", Locator: "pid=" + itoa(p.PID),
				Detail: "exe in temp dir: " + p.Exe})
			tags = append(tags, "exe-in-temp")
		}
		if len(p.MapsLib) > 0 {
			score += 10
			ev = append(ev, Evidence{Source: "volatile.json", Locator: "pid=" + itoa(p.PID),
				Detail: "suspicious maps: " + strings.Join(p.MapsLib, ", ")})
			tags = append(tags, "suspicious-maps")
		}
		if v := p.Env["LD_PRELOAD"]; v != "" {
			score += 15
			ev = append(ev, Evidence{Source: "volatile.json", Locator: "pid=" + itoa(p.PID),
				Detail: "LD_PRELOAD=" + v})
			tags = append(tags, "ld-preload-set")
		}

		joined := strings.Join(p.Cmdline, " ")
		low := strings.ToLower(joined)
		if strings.Contains(low, "/dev/tcp/") || strings.Contains(low, "/dev/udp/") {
			score += 25
			ev = append(ev, Evidence{Source: "volatile.json", Locator: "pid=" + itoa(p.PID),
				Detail: "reverse shell pattern in cmdline: " + joined})
			tags = append(tags, "reverse-shell")
		}
		if (strings.Contains(low, "curl ") || strings.Contains(low, "wget ")) &&
			(strings.Contains(low, "| sh") || strings.Contains(low, "|sh") ||
				strings.Contains(low, "| bash") || strings.Contains(low, "|bash")) {
			score += 20
			ev = append(ev, Evidence{Source: "volatile.json", Locator: "pid=" + itoa(p.PID),
				Detail: "curl|sh pattern: " + joined})
			tags = append(tags, "curl-pipe-sh")
		}
		if isShell(p.Comm) {
			if parent := findProc(snap, p.PPID); parent != nil && isWebDaemon(parent.Comm) {
				score += 25
				ev = append(ev, Evidence{Source: "volatile.json",
					Locator: "pid=" + itoa(p.PID) + " ppid=" + itoa(p.PPID),
					Detail:  "web daemon spawned shell: " + parent.Comm + " -> " + p.Comm})
				tags = append(tags, "webdaemon-spawned-shell")
			}
		}
		if p.UID == 0 && p.LoginUID > 0 && p.LoginUID != volatile.LoginUIDUnset && p.LoginUID != int64(p.UID) {
			// LoginUIDUnset 判空: 旧版采集器未归一的证据包里哨兵仍是 2^32-1 (内核常量), 不当 mismatch
			score += 5
			ev = append(ev, Evidence{Source: "volatile.json", Locator: "pid=" + itoa(p.PID),
				Detail: fmt.Sprintf("euid=0 but loginuid=%d", p.LoginUID)})
			tags = append(tags, "loginuid-mismatch")
		}

		if score == 0 {
			continue
		}
		out = append(out, Finding{
			ID:         makeID("proc", p.PID, p.Exe),
			Kind:       kindFromTags(procKindByTag, tags),
			Subject:    SubjProcess,
			Target:     fmt.Sprintf("pid=%d comm=%s", p.PID, p.Comm),
			Title:      describeProcessFinding(tags),
			Score:      score,
			Severity:   severityFromScore(score),
			Confidence: confidenceFromTags(tags),
			Evidence:   ev,
			Tags:       tags,
		})
	}
	return out
}

// procKindByTag — 进程类主 tag → 稳定 kind (与 describeProcessFinding 同一优先级)
// kind 是规则集属性: 只由"哪条规则命中"决定, 与机器/路径/时间无关
var procKindByTag = []struct{ tag, kind string }{
	{"webdaemon-spawned-shell", "proc-webdaemon-shell"},
	{"reverse-shell", "proc-reverse-shell"},
	{"curl-pipe-sh", "proc-curl-pipe-sh"},
	{"ld-preload-set", "proc-ld-preload"},
	{"suspicious-maps", "proc-suspicious-maps"},
	{"exe-in-temp", "proc-exe-in-temp"},
	{"exe-deleted", "proc-exe-deleted"},
	{"loginuid-mismatch", "proc-loginuid"},
}

// kindFromTags — 按优先级表取第一个命中的 tag 对应的 kind; 无命中回退域前缀
func kindFromTags(table []struct{ tag, kind string }, tags []string) string {
	set := map[string]bool{}
	for _, t := range tags {
		set[t] = true
	}
	for _, e := range table {
		if set[e.tag] {
			return e.kind
		}
	}
	if len(tags) > 0 {
		return tags[0]
	}
	return "unknown"
}

func describeProcessFinding(tags []string) string {
	priorities := []string{
		"webdaemon-spawned-shell", "reverse-shell", "curl-pipe-sh",
		"ld-preload-set", "suspicious-maps", "exe-in-temp",
		"exe-deleted", "loginuid-mismatch",
	}
	tagSet := map[string]bool{}
	for _, t := range tags {
		tagSet[t] = true
	}
	for _, p := range priorities {
		if tagSet[p] {
			return "进程: " + p
		}
	}
	if len(tags) > 0 {
		return "进程: " + tags[0]
	}
	return "进程异常"
}

func confidenceFromTags(tags []string) Confidence {
	for _, t := range tags {
		switch t {
		case "ld-preload-set", "reverse-shell", "curl-pipe-sh", "webdaemon-spawned-shell":
			return ConfHigh
		}
	}
	if len(tags) >= 2 {
		return ConfMedium
	}
	return ConfLow
}

// ─── 网络维度 ───
func scoreConnections(snap *volatile.Snapshot) []Finding {
	var out []Finding
	for _, c := range snap.Connections {
		score := 0
		var ev []Evidence
		var tags []string

		if c.State == "ESTABLISHED" && !isLocal(c.RemoteAddr) {
			if c.Exe != "" && strings.Contains(c.Exe, " (deleted)") {
				score += 25
				ev = append(ev, Evidence{Source: "volatile.json",
					Locator: fmt.Sprintf("%s %s:%d->%s:%d", c.Proto, c.LocalAddr, c.LocalPort, c.RemoteAddr, c.RemotePort),
					Detail:  "出站到非本地 + exe 已删除"})
				tags = append(tags, "outbound-deleted-exe")
			}
		}
		if c.State == "LISTEN" && c.PID == 0 && c.LocalPort > 10000 {
			score += 5
			ev = append(ev, Evidence{Source: "volatile.json",
				Locator: fmt.Sprintf("%s LISTEN %s:%d", c.Proto, c.LocalAddr, c.LocalPort),
				Detail:  "LISTEN 无属主进程"})
			tags = append(tags, "orphan-listen")
		}
		if c.State == "LISTEN" && c.LocalAddr == "0.0.0.0" &&
			c.LocalPort > 0 && c.LocalPort < 1024 && !isWellKnownPort(c.LocalPort) {
			score += 8
			ev = append(ev, Evidence{Source: "volatile.json",
				Locator: fmt.Sprintf("%s LISTEN 0.0.0.0:%d", c.Proto, c.LocalPort),
				Detail:  "非常见低端口 LISTEN"})
			tags = append(tags, "unusual-low-port-listen")
		}

		if score == 0 {
			continue
		}
		out = append(out, Finding{
			ID:         makeID("conn", int(c.Inode), c.LocalAddr+":"+itoa(c.LocalPort)),
			Kind:       "conn-" + tags[0],
			Subject:    SubjConnection,
			Target:     fmt.Sprintf("%s %s:%d->%s:%d", c.Proto, c.LocalAddr, c.LocalPort, c.RemoteAddr, c.RemotePort),
			Title:      "可疑网络连接: " + strings.Join(tags, ","),
			Score:      score,
			Severity:   severityFromScore(score),
			Confidence: confidenceFromTags(tags),
			Evidence:   ev,
			Tags:       tags,
		})
	}
	return out
}

// ─── 持久化维度 ───
func scorePersistence(snap *volatile.Snapshot) []Finding {
	var out []Finding
	p := snap.Persistence

	if p.LdSoPreload != "" {
		out = append(out, Finding{
			ID:         makeID("pers-ldso", 0, p.LdSoPreload),
			Kind:       "pers-ldso-preload",
			Subject:    SubjPersistence,
			Target:     "/etc/ld.so.preload",
			Title:      "系统级 LD_PRELOAD 劫持",
			Score:      30,
			Severity:   SevCritical,
			Confidence: ConfHigh,
			Evidence:   []Evidence{{Source: "volatile.json", Locator: "ld_so_preload", Detail: p.LdSoPreload}},
			Tags:       []string{"ld-so-preload"},
		})
	}
	for _, u := range p.SystemdUnits {
		if inTempPath(extractExecBin(u.ExecStart)) {
			out = append(out, Finding{
				ID:         makeID("pers-svc", 0, u.Path),
				Kind:       "pers-systemd-temp",
				Subject:    SubjPersistence,
				Target:     u.Path,
				Title:      "systemd 服务 ExecStart 在临时目录",
				Score:      20,
				Severity:   SevHigh,
				Confidence: ConfHigh,
				Evidence:   []Evidence{{Source: "volatile.json", Locator: u.Name, Detail: u.ExecStart}},
				Tags:       []string{"persistence-in-temp"},
			})
		}
	}
	for _, c := range p.Crontabs {
		low := strings.ToLower(c.Line)
		if strings.Contains(low, "/dev/tcp/") ||
			((strings.Contains(low, "curl ") || strings.Contains(low, "wget ")) &&
				(strings.Contains(low, "|sh") || strings.Contains(low, "| sh") ||
					strings.Contains(low, "|bash") || strings.Contains(low, "| bash"))) {
			out = append(out, Finding{
				ID:         makeID("pers-cron", 0, c.Source+c.Line),
				Kind:       "pers-cron-cmd",
				Subject:    SubjPersistence,
				Target:     c.Source,
				Title:      "cron 含可疑命令",
				Score:      25,
				Severity:   SevCritical,
				Confidence: ConfHigh,
				Evidence:   []Evidence{{Source: "volatile.json", Locator: c.Source, Detail: c.Line}},
				Tags:       []string{"cron-suspicious-cmd"},
			})
		}
	}
	for _, k := range p.SSHKeys {
		if strings.Contains(k.Line, "command=") {
			out = append(out, Finding{
				ID:         makeID("pers-sshcmd", 0, k.User+k.Line),
				Kind:       "pers-ssh-forced-command",
				Subject:    SubjPersistence,
				Target:     k.Path,
				Title:      "authorized_keys 含 command= 强制命令",
				Score:      12,
				Severity:   SevMedium,
				Confidence: ConfMedium,
				Evidence:   []Evidence{{Source: "volatile.json", Locator: "user=" + k.User, Detail: k.Line}},
				Tags:       []string{"ssh-forced-command"},
			})
		}
	}
	if p.SSHDConfig != nil && strings.EqualFold(p.SSHDConfig.PermitRootLogin, "yes") {
		out = append(out, Finding{
			ID:         makeID("pers-sshroot", 0, p.SSHDConfig.Path),
			Kind:       "pers-sshd-permit-root",
			Subject:    SubjPersistence,
			Target:     p.SSHDConfig.Path,
			Title:      "sshd 允许 root 直接登录",
			Score:      8,
			Severity:   SevMedium,
			Confidence: ConfHigh,
			Evidence:   []Evidence{{Source: "volatile.json", Locator: "PermitRootLogin", Detail: "yes"}},
			Tags:       []string{"sshd-permit-root"},
		})
	}
	return out
}

// ─── 主机/内核 ───
func scoreHost(snap *volatile.Snapshot) []Finding {
	var out []Finding
	if snap.KernelTaint != "" && snap.KernelTaint != "0" {
		val, _ := strconv.ParseUint(snap.KernelTaint, 10, 64)
		flags := decodeTaintBits(val)
		score := 5
		conf := ConfMedium
		for _, f := range flags {
			switch f {
			case "MACHINE_CHECK", "BAD_PAGE", "DIED":
				score += 10
				conf = ConfHigh
			}
		}
		out = append(out, Finding{
			ID:         makeID("host-taint", 0, snap.KernelTaint),
			Kind:       "host-kernel-taint",
			Subject:    SubjHost,
			Target:     "/proc/sys/kernel/tainted",
			Title:      "内核 taint: " + strings.Join(flags, ","),
			Score:      score,
			Severity:   severityFromScore(score),
			Confidence: conf,
			Evidence:   []Evidence{{Source: "volatile.json", Locator: "kernel_taint", Detail: snap.KernelTaint}},
			Tags:       []string{"kernel-tainted"},
		})
	}
	return out
}

func decodeTaintBits(v uint64) []string {
	names := []string{
		"PROPRIETARY", "FORCED_MODULE", "UNSAFE_SMP", "FORCED_RMMOD",
		"MACHINE_CHECK", "BAD_PAGE", "USER", "DIED",
		"OVERRIDE_ACPI", "WARNING", "CRAP", "FIRMWARE_WORKAROUND",
		"OOT_MODULE", "UNSIGNED_MODULE",
	}
	var out []string
	for i, n := range names {
		if v&(1<<uint(i)) != 0 {
			out = append(out, n)
		}
	}
	return out
}

// ─── deepscan ───
func scoreDeepScan(ds *evidence.DeepScanData) []Finding {
	var out []Finding
	for _, f := range ds.Findings {
		score := f.TriageScore
		var ev []Evidence
		tags := append([]string{}, f.Reasons...)

		ev = append(ev, Evidence{Source: "deepscan.jsonl", Locator: f.Path,
			Detail: fmt.Sprintf("triage_score=%d, reasons=%v", f.TriageScore, f.Reasons)})

		if len(f.YaraHits) > 0 {
			score += 15 * len(f.YaraHits)
			for _, y := range f.YaraHits {
				ev = append(ev, Evidence{Source: "deepscan.jsonl", Locator: f.Path,
					Detail: "YARA hit: " + y.Rule})
				tags = append(tags, "yara:"+y.Rule)
			}
		}
		if score == 0 {
			continue
		}
		conf := ConfMedium
		if len(f.YaraHits) > 0 {
			conf = ConfHigh
		}
		kind := "file-suspicious"
		if len(tags) > 0 {
			kind = "file-" + tags[0] // 主原因(triage reason)即规则名, 跨机器稳定
		}
		out = append(out, Finding{
			ID:         makeID("file", 0, f.Path),
			Kind:       kind,
			Subject:    SubjFile,
			Target:     f.Path,
			Title:      "可疑文件: " + strings.Join(tags, ","),
			Score:      score,
			Severity:   severityFromScore(score),
			Confidence: conf,
			Evidence:   ev,
			Tags:       tags,
		})
	}
	return out
}

// ─── 工具 ───
func itoa(n int) string { return strconv.Itoa(n) }

func makeID(kind string, num int, key string) string {
	h := sha256.Sum256([]byte(fmt.Sprintf("%s:%d:%s", kind, num, key)))
	return kind + "-" + hex.EncodeToString(h[:6])
}

func inTempPath(p string) bool {
	for _, pref := range []string{"/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/"} {
		if strings.HasPrefix(p, pref) {
			return true
		}
	}
	return false
}

func extractExecBin(execStart string) string {
	if i := strings.IndexAny(execStart, " \t"); i > 0 {
		return execStart[:i]
	}
	return execStart
}

func isLocal(addr string) bool {
	if addr == "" || addr == "127.0.0.1" || addr == "::1" {
		return true
	}
	for _, pref := range []string{"10.", "192.168.", "172.16.", "172.17.", "172.18.", "172.19.",
		"172.20.", "172.21.", "172.22.", "172.23.", "172.24.", "172.25.",
		"172.26.", "172.27.", "172.28.", "172.29.", "172.30.", "172.31."} {
		if strings.HasPrefix(addr, pref) {
			return true
		}
	}
	return false
}

func isWellKnownPort(p int) bool {
	switch p {
	case 22, 25, 53, 80, 110, 143, 443, 465, 587, 993, 995:
		return true
	}
	return false
}

func isShell(comm string) bool {
	switch comm {
	case "sh", "bash", "zsh", "dash", "ksh", "fish", "ash":
		return true
	}
	return false
}

func isWebDaemon(comm string) bool {
	switch comm {
	case "nginx", "apache2", "httpd", "php-fpm", "php-fpm7.4", "php-fpm8.0",
		"php-fpm8.1", "php-fpm8.2", "java", "node", "gunicorn", "uwsgi":
		return true
	}
	return false
}

func findProc(snap *volatile.Snapshot, pid int) *volatile.Process {
	for i := range snap.Processes {
		if snap.Processes[i].PID == pid {
			return &snap.Processes[i]
		}
	}
	return nil
}

func summarize(findings []Finding) Stats {
	st := Stats{BySeverity: map[string]int{}, ByConfidence: map[string]int{}}
	for _, f := range findings {
		if f.Suppressed {
			st.SuppressedCount++
			continue
		}
		st.TotalFindings++
		st.BySeverity[string(f.Severity)]++
		st.ByConfidence[string(f.Confidence)]++
	}
	return st
}
