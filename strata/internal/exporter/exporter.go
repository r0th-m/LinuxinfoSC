// Package exporter — 把证据包统一导出为"取证人员能读"的分类文本视图 (P1-B)。
//
// 动机 (见 docs/07 贯穿短板): strata 采集数据深, 但全是 JSON, 取证人员读不了、
// 不可追溯。export 把已采证据 (volatile/accounts/loginhist/kmod) 渲染成 CatScale
// 式分类 .txt + 一个 Solar 式 00-SUMMARY 总览, 放进 readable/ 目录。
//
// 纯呈现层: 只读证据包, 不重新采集 → 可对任意老证据包补可读视图 (符合三段式)。
// 各文本只如实呈现 + 标客观事实, 研判结论 (severity) 取自 verdict。
package exporter

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"text/tabwriter"

	"strata/internal/analyzer/evidence"
	"strata/internal/analyzer/verdict"
	"strata/internal/collector/accounts"
	"strata/internal/collector/baseline"
	"strata/internal/collector/loginhist"
	"strata/internal/collector/volatile"
)

// ExportReadable — 加载证据包, 在其 readable/ 子目录下生成全部可读视图
func ExportReadable(bundleDir string, noVerify bool) (string, error) {
	b, err := evidence.Load(bundleDir, evidence.LoadOpts{NoVerify: noVerify})
	if err != nil {
		return "", fmt.Errorf("加载证据包: %w", err)
	}
	v := verdict.Run(b) // 为总览取研判结论 (不写盘, 仅取 findings)

	outDir := filepath.Join(bundleDir, "readable")
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return "", err
	}

	files := map[string]string{
		"00-SUMMARY.txt": renderSummary(b, v),
	}
	if b.Volatile != nil {
		files["01-processes.txt"] = renderProcesses(b.Volatile)
		files["02-connections.txt"] = renderConnections(b.Volatile)
		files["03-persistence.txt"] = renderPersistence(b.Volatile)
	}
	if b.Accounts != nil {
		files["05-users.txt"] = accounts.RenderReadable(b.Accounts)
	}
	if b.LoginHist != nil {
		files["06-logins.txt"] = loginhist.RenderReadable(b.LoginHist)
	}
	if b.Baseline != nil {
		files["07-integrity.txt"] = baseline.RenderReadable(b.Baseline)
	}

	for name, content := range files {
		if err := os.WriteFile(filepath.Join(outDir, name), []byte(content), 0o600); err != nil {
			return "", err
		}
	}
	return outDir, nil
}

// renderSummary — Solar 风格总览: 采集量 + 研判结论 + 阅读指引
func renderSummary(b *evidence.Bundle, v *verdict.Verdict) string {
	var s strings.Builder
	fmt.Fprintln(&s, "===== Strata 取证总览 =====")
	fmt.Fprintf(&s, "主机: %s    Phase: %s    RuleSet: %s\n", b.Manifest.Host, b.Manifest.Phase, v.RuleSetID)
	fmt.Fprintf(&s, "采集: %s → %s\n\n", b.Manifest.StartedUTC, b.Manifest.EndedUTC)

	fmt.Fprintln(&s, "----- 采集量 -----")
	if b.Volatile != nil {
		fmt.Fprintf(&s, "  进程: %d    网络连接: %d\n", len(b.Volatile.Processes), len(b.Volatile.Connections))
		p := b.Volatile.Persistence
		fmt.Fprintf(&s, "  持久化: systemd %d / timer %d / cron %d / ssh-key %d\n",
			len(p.SystemdUnits), len(p.SystemdTimers), len(p.Crontabs), len(p.SSHKeys))
	}
	if b.Accounts != nil {
		uid0 := 0
		for _, a := range b.Accounts.Accounts {
			if a.UID == 0 {
				uid0++
			}
		}
		fmt.Fprintf(&s, "  账号: %d (UID=0: %d)\n", len(b.Accounts.Accounts), uid0)
	}
	if b.LoginHist != nil {
		fmt.Fprintf(&s, "  登录: 成功 %d / 失败 %d / 重启 %d\n",
			len(b.LoginHist.Logins), len(b.LoginHist.Failed), len(b.LoginHist.Boots))
	}
	if b.Kmod != nil {
		fmt.Fprintf(&s, "  内核模块: %d\n", len(b.Kmod.Modules))
	}

	// 研判结论
	fmt.Fprintln(&s, "\n----- 研判结论 -----")
	cnt := map[verdict.Severity]int{}
	for _, f := range v.Findings {
		if !f.Suppressed {
			cnt[f.Severity]++
		}
	}
	fmt.Fprintf(&s, "  🔴 critical: %d   🟠 high: %d   🟡 medium: %d   ⚪ low: %d\n",
		cnt[verdict.SevCritical], cnt[verdict.SevHigh], cnt[verdict.SevMedium], cnt[verdict.SevLow])

	fmt.Fprintln(&s, "\n  关键 finding (critical/high, 最多 15):")
	shown := 0
	for _, f := range sortBySeverity(v.Findings) {
		if f.Suppressed || (f.Severity != verdict.SevCritical && f.Severity != verdict.SevHigh) {
			continue
		}
		mark := "🔴"
		if f.Severity == verdict.SevHigh {
			mark = "🟠"
		}
		fmt.Fprintf(&s, "    %s [%s] %s — %s\n", mark, f.Severity, f.Title, f.Target)
		if shown++; shown >= 15 {
			break
		}
	}
	if shown == 0 {
		fmt.Fprintln(&s, "    ✅ 无 critical/high finding")
	}

	fmt.Fprintln(&s, "\n----- 阅读指引 -----")
	for _, line := range []string{
		"00-SUMMARY.txt     本总览 (先读这个)",
		"01-processes.txt   进程列表 (谁在跑)",
		"02-connections.txt 网络连接 (跟谁通信)",
		"03-persistence.txt 持久化 (开机/定时/登录自启)",
		"05-users.txt       账号/认证面 (谁能进/谁有权)",
		"06-logins.txt      登录历史 (谁何时从哪登录)",
		"完整证据/可复核: verdict.json (研判) / *.json (原始) / manifest.json (监管链)",
	} {
		fmt.Fprintln(&s, "  "+line)
	}
	return s.String()
}

// renderProcesses — ps 风格
func renderProcesses(snap *volatile.Snapshot) string {
	var s strings.Builder
	fmt.Fprintln(&s, "===== 进程 (volatile, /proc 直读) =====")
	fmt.Fprintf(&s, "共 %d 个进程\n\n", len(snap.Processes))
	procs := append([]volatile.Process(nil), snap.Processes...)
	sort.Slice(procs, func(i, j int) bool { return procs[i].PID < procs[j].PID })
	tw := tabwriter.NewWriter(&s, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "FLAG\tPID\tPPID\tUID\tCOMM\tEXE\tCMDLINE")
	for _, p := range procs {
		flag := ""
		if p.ExeDel {
			flag = "⚠exe已删"
		} else if len(p.MapsLib) > 0 {
			flag = "⚠可疑映射"
		}
		cmd := strings.Join(p.Cmdline, " ")
		if len(cmd) > 80 {
			cmd = cmd[:77] + "..."
		}
		fmt.Fprintf(tw, "%s\t%d\t%d\t%d\t%s\t%s\t%s\n", flag, p.PID, p.PPID, p.UID, p.Comm, p.Exe, cmd)
	}
	tw.Flush()
	return s.String()
}

// renderConnections — ss 风格 (LISTEN 优先)
func renderConnections(snap *volatile.Snapshot) string {
	var s strings.Builder
	fmt.Fprintln(&s, "===== 网络连接 (volatile) =====")
	fmt.Fprintf(&s, "共 %d 条连接\n\n", len(snap.Connections))
	conns := append([]volatile.Connection(nil), snap.Connections...)
	sort.Slice(conns, func(i, j int) bool {
		if (conns[i].State == "LISTEN") != (conns[j].State == "LISTEN") {
			return conns[i].State == "LISTEN"
		}
		return conns[i].LocalPort < conns[j].LocalPort
	})
	tw := tabwriter.NewWriter(&s, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "PROTO\tSTATE\tLOCAL\tPEER\tPID\tCOMM")
	for _, c := range conns {
		local := fmt.Sprintf("%s:%d", c.LocalAddr, c.LocalPort)
		peer := ""
		if c.RemoteAddr != "" {
			peer = fmt.Sprintf("%s:%d", c.RemoteAddr, c.RemotePort)
		}
		if c.UnixPath != "" {
			local = c.UnixPath
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%s\n", c.Proto, c.State, local, peer, c.PID, c.Comm)
	}
	tw.Flush()
	return s.String()
}

// renderPersistence — 持久化分段列出
func renderPersistence(snap *volatile.Snapshot) string {
	var s strings.Builder
	p := snap.Persistence
	fmt.Fprintln(&s, "===== 持久化 (volatile) =====")

	if len(p.SystemdUnits) > 0 {
		fmt.Fprintln(&s, "\n----- systemd 服务 -----")
		for _, u := range p.SystemdUnits {
			fmt.Fprintf(&s, "%-40s %-10s %s\n", u.Name, u.State, u.ExecStart)
		}
	}
	if len(p.SystemdTimers) > 0 {
		fmt.Fprintln(&s, "\n----- systemd timer -----")
		for _, t := range p.SystemdTimers {
			fmt.Fprintf(&s, "%-40s %-18s → %s\n", t.Path, t.OnCal, t.Unit)
		}
	}
	if len(p.Crontabs) > 0 {
		fmt.Fprintln(&s, "\n----- cron -----")
		for _, c := range p.Crontabs {
			fmt.Fprintf(&s, "[%s] %s\n", c.Source, c.Line)
		}
	}
	if len(p.ShellProfiles) > 0 {
		fmt.Fprintln(&s, "\n----- shell profile -----")
		for _, pf := range p.ShellProfiles {
			fmt.Fprintf(&s, "%s\n", pf.Path)
		}
	}
	if len(p.SSHKeys) > 0 {
		fmt.Fprintln(&s, "\n----- authorized_keys -----")
		for _, k := range p.SSHKeys {
			fmt.Fprintf(&s, "%s\n", k.Path)
		}
	}
	if p.LdSoPreload != "" {
		fmt.Fprintf(&s, "\n----- ld.so.preload -----\n%s\n", p.LdSoPreload)
	}
	if p.RcLocal != "" {
		fmt.Fprintf(&s, "\n----- rc.local -----\n%s\n", p.RcLocal)
	}
	if len(p.UdevRules) > 0 {
		fmt.Fprintf(&s, "\n----- udev 规则: %d 条 -----\n", len(p.UdevRules))
	}
	return s.String()
}

func sortBySeverity(f []verdict.Finding) []verdict.Finding {
	order := map[verdict.Severity]int{
		verdict.SevCritical: 0, verdict.SevHigh: 1, verdict.SevMedium: 2, verdict.SevLow: 3,
	}
	out := append([]verdict.Finding(nil), f...)
	sort.SliceStable(out, func(i, j int) bool { return order[out[i].Severity] < order[out[j].Severity] })
	return out
}
