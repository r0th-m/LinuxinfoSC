//go:build darwin

// macOS 可触发态 — 从已采的 LaunchDaemons/Agents plist 推导
//
// LinIR 三态模型在 macOS 的等价物:
//   - Runtime:     当前运行进程 (CollectProcesses)
//   - Retained:    L0 文件时间线
//   - Triggerable: launchd 已加载/将加载的 service, RunAtLoad/KeepAlive/StartInterval
package volatile

import "strings"

// DeriveTriggerable — macOS 版本
func DeriveTriggerable(p PersistenceData, procs []Process) []TriggerItem {
	var out []TriggerItem

	// running comm 集合, 用于"已运行 vs 未运行"判定
	running := map[string]bool{}
	for _, pr := range procs {
		if pr.Comm != "" {
			running[pr.Comm] = true
		}
	}

	// LaunchDaemons/Agents → triggerable
	for _, u := range p.SystemdUnits {
		execName := lastPathComponent(firstField(u.ExecStart))

		// RunAtLoad / KeepAlive 都是"将自动启动"
		if u.Restart == "RunAtLoad" || u.Restart == "KeepAlive" {
			out = append(out, TriggerItem{
				Kind:   "launchd-" + strings.ToLower(u.Restart),
				Source: u.Path,
				Detail: u.ExecStart,
				Why:    u.Restart + " in plist, not currently running: " + boolStr(!running[execName]),
			})
		}

		// StartInterval=N 周期性
		if strings.HasPrefix(u.Restart, "StartInterval=") {
			out = append(out, TriggerItem{
				Kind:   "launchd-interval",
				Source: u.Path,
				Detail: u.ExecStart,
				Why:    u.Restart + " (周期性执行)",
			})
		}
	}

	// SSH 强制命令 — 与 Linux 同
	if p.SSHDConfig != nil && p.SSHDConfig.ForceCommand != "" {
		out = append(out, TriggerItem{
			Kind:   "ssh-forced-command",
			Source: p.SSHDConfig.Path,
			Detail: p.SSHDConfig.ForceCommand,
			Why:    "sshd ForceCommand on every login",
		})
	}
	for _, k := range p.SSHKeys {
		if strings.HasPrefix(k.Line, "command=") || strings.Contains(k.Line, " command=") {
			out = append(out, TriggerItem{
				Kind:   "ssh-forced-command",
				Source: k.Path,
				Detail: k.Line,
				Why:    "authorized_keys command= for user " + k.User,
			})
		}
	}
	return out
}

func firstField(s string) string {
	for i, c := range s {
		if c == ' ' || c == '\t' {
			return s[:i]
		}
	}
	return s
}

func lastPathComponent(p string) string {
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		return p[i+1:]
	}
	return p
}

func boolStr(b bool) string {
	if b {
		return "true"
	}
	return "false"
}
