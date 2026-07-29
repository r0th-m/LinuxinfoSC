// Package integrity — 多源对账与进程视图自洽性检查
//
// M4 现状: M2 采集器未采 /proc/modules 与 /sys/module, 所以"内核模块隐藏检测"
// 留 M5 升级. 当前实现:
//   - 进程父链自洽 (PPID 指向的 PID 必须真存在; 否则可疑)
//   - PID 1 应为 init/systemd; 否则可疑
//   - LISTEN 连接的 inode 在 PID 反查里若全空, 可能采集时机问题或 PID 隐藏
//   - exe 路径与 cmdline[0] 一致性
package integrity

import (
	"fmt"
	"strings"

	"strata/internal/analyzer/evidence"
	"strata/internal/analyzer/verdict"
	"strata/internal/collector/volatile"
)

// Run — 返回多源对账类的 finding
func Run(b *evidence.Bundle) []verdict.Finding {
	if b.Volatile == nil {
		return nil
	}
	snap := b.Volatile
	var out []verdict.Finding

	out = append(out, checkPID1(snap)...)
	out = append(out, checkOrphanPPID(snap)...)
	out = append(out, checkExeVsCmdline(snap)...)
	out = append(out, checkListenInodeReverse(snap)...)
	return out
}

// PID 1 必须是 systemd 或 init; 其他名字属于异常
func checkPID1(snap *volatile.Snapshot) []verdict.Finding {
	for _, p := range snap.Processes {
		if p.PID != 1 {
			continue
		}
		if p.Comm != "systemd" && p.Comm != "init" && !strings.HasPrefix(p.Comm, "init") {
			return []verdict.Finding{{
				ID:         "integ-pid1-" + p.Comm,
				Kind:       "integ-pid1",
				Subject:    verdict.SubjProcess,
				Target:     fmt.Sprintf("pid=1 comm=%s", p.Comm),
				Title:      "PID 1 不是 systemd/init (可能容器或异常)",
				Score:      8,
				Severity:   verdict.SevMedium,
				Confidence: verdict.ConfMedium,
				Evidence: []verdict.Evidence{{Source: "volatile.json", Locator: "pid=1",
					Detail: "PID 1 comm=" + p.Comm}},
				Tags: []string{"pid1-nonstd"},
			}}
		}
		break
	}
	return nil
}

// PPID 指向的 PID 在快照里不存在 → 父进程已退出(常见, 单点低分)或 PID 隐藏
func checkOrphanPPID(snap *volatile.Snapshot) []verdict.Finding {
	exist := map[int]bool{}
	for _, p := range snap.Processes {
		exist[p.PID] = true
	}
	orphans := 0
	var samples []string
	for _, p := range snap.Processes {
		if p.PPID == 0 || p.PPID == 1 || p.PPID == 2 { // kthread/init
			continue
		}
		if !exist[p.PPID] {
			orphans++
			if len(samples) < 5 {
				samples = append(samples, fmt.Sprintf("pid=%d comm=%s ppid=%d", p.PID, p.Comm, p.PPID))
			}
		}
	}
	// 大量孤儿 (>50) 才报, 否则正常
	if orphans <= 50 {
		return nil
	}
	return []verdict.Finding{{
		ID:         fmt.Sprintf("integ-orphans-%d", orphans),
		Kind:       "integ-orphan-ppid",
		Subject:    verdict.SubjHost,
		Target:     "process-tree",
		Title:      fmt.Sprintf("异常多的孤儿进程 (%d 个 PPID 不存在; 可能 PID 隐藏)", orphans),
		Score:      6,
		Severity:   verdict.SevMedium,
		Confidence: verdict.ConfLow,
		Evidence: []verdict.Evidence{{Source: "volatile.json", Locator: "process-tree",
			Detail: "samples: " + strings.Join(samples, "; ")}},
		Tags: []string{"orphan-ppid-many"},
	}}
}

// exe 与 cmdline[0] basename 不一致 — comm 被改名(masquerade)
func checkExeVsCmdline(snap *volatile.Snapshot) []verdict.Finding {
	var out []verdict.Finding
	for _, p := range snap.Processes {
		if p.Exe == "" || len(p.Cmdline) == 0 {
			continue
		}
		// POSIX 通用惯例, 不算 masquerade (对着惯例写, 不对样本写):
		argv0 := p.Cmdline[0]
		// ① 登录 shell: login(1)/sshd 派生会话时 argv[0] 加 "-" 前缀 (如 "-bash")
		if strings.HasPrefix(argv0, "-") {
			continue
		}
		// ② sshd 会话进程: OpenSSH 固定把 argv[0] 改写为 "sshd: <user>@<tty>" 形态
		if strings.HasPrefix(argv0, "sshd: ") && strings.Contains(argv0, "@") {
			continue
		}
		exeBase := lastComponent(p.Exe)
		argBase := lastComponent(argv0)
		if exeBase == "" || argBase == "" {
			continue
		}
		// 允许常见情况: bash/sh 的解释器场景、busybox 等
		if exeBase == "busybox" || argBase == "busybox" {
			continue
		}
		// argv[0] 可以是相对路径; 只比较 basename
		if exeBase != argBase && !strings.HasPrefix(argBase, exeBase) && !strings.HasPrefix(exeBase, argBase) {
			out = append(out, verdict.Finding{
				ID:         fmt.Sprintf("integ-masq-%d", p.PID),
				Kind:       "integ-masq",
				Subject:    verdict.SubjProcess,
				Target:     fmt.Sprintf("pid=%d comm=%s", p.PID, p.Comm),
				Title:      "进程伪装 (argv[0] 与 exe basename 不一致)",
				Score:      8,
				Severity:   verdict.SevMedium,
				Confidence: verdict.ConfMedium,
				Evidence: []verdict.Evidence{{Source: "volatile.json", Locator: fmt.Sprintf("pid=%d", p.PID),
					Detail: fmt.Sprintf("exe=%s argv0=%s comm=%s", p.Exe, p.Cmdline[0], p.Comm)}},
				Tags: []string{"argv0-exe-mismatch"},
			})
		}
	}
	return out
}

// LISTEN 大量无主 — 可能 PID 隐藏或采集时非 root
func checkListenInodeReverse(snap *volatile.Snapshot) []verdict.Finding {
	listen := 0
	orphan := 0
	for _, c := range snap.Connections {
		if c.State != "LISTEN" {
			continue
		}
		listen++
		if c.PID == 0 {
			orphan++
		}
	}
	if listen == 0 || orphan*100/listen < 50 {
		return nil // <50% 算正常(非 root 采集)
	}
	return []verdict.Finding{{
		ID:         fmt.Sprintf("integ-listen-orphan-%d", orphan),
		Kind:       "integ-listen-orphan",
		Subject:    verdict.SubjHost,
		Target:     "network-listeners",
		Title:      fmt.Sprintf("%d/%d 个 LISTEN 无属主进程 (可能 PID 隐藏 或 非 root 采集)", orphan, listen),
		Score:      4,
		Severity:   verdict.SevLow,
		Confidence: verdict.ConfLow,
		Evidence: []verdict.Evidence{{Source: "volatile.json", Locator: "listeners",
			Detail: fmt.Sprintf("%d orphan / %d listen", orphan, listen)}},
		Tags: []string{"listen-mostly-orphan"},
	}}
}

func lastComponent(p string) string {
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		return p[i+1:]
	}
	return p
}
