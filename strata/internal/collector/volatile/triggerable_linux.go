//go:build linux

package volatile

import (
	"strings"
)

// DeriveTriggerable — LinIR 独特视角: 现在未运行, 但未来会被触发的项
// 输入: 已采的 persistence + 已采的 processes
// 输出: 可触发态枚举
func DeriveTriggerable(p PersistenceData, procs []Process) []TriggerItem {
	var out []TriggerItem

	// 1. enabled 但当前未运行的 systemd service
	running := map[string]bool{}
	for _, pr := range procs {
		if pr.Comm != "" {
			running[pr.Comm] = true
		}
	}
	for _, u := range p.SystemdUnits {
		if u.State != "enabled" {
			continue
		}
		// 提取 ExecStart 的二进制名做对比 (粗略)
		execName := lastPathComponent(firstField(u.ExecStart))
		if execName == "" || running[execName] {
			continue
		}
		out = append(out, TriggerItem{
			Kind:   "systemd-enabled",
			Source: u.Path,
			Detail: u.ExecStart,
			Why:    "enabled by " + u.WantedBy + ", but no matching running comm",
		})
	}

	// 2. Restart=always / Restart=on-failure 的服务 (重启韧性)
	for _, u := range p.SystemdUnits {
		if r := strings.ToLower(u.Restart); r == "always" || r == "on-failure" {
			out = append(out, TriggerItem{
				Kind:   "restart-always",
				Source: u.Path,
				Detail: u.ExecStart,
				Why:    "Restart=" + u.Restart,
			})
		}
	}

	// 3. systemd timer (任何 timer 都是可触发态)
	for _, t := range p.SystemdTimers {
		why := ""
		switch {
		case t.OnCal != "":
			why = "OnCalendar=" + t.OnCal
		case t.OnBoot != "":
			why = "OnBootSec=" + t.OnBoot
		case t.OnActive != "":
			why = "OnActiveSec=" + t.OnActive
		default:
			why = "timer"
		}
		out = append(out, TriggerItem{
			Kind:   "systemd-timer",
			Source: t.Path,
			Detail: t.Unit,
			Why:    why,
		})
	}

	// 4. SSH ForceCommand (登录即触发)
	if p.SSHDConfig != nil && p.SSHDConfig.ForceCommand != "" {
		out = append(out, TriggerItem{
			Kind:   "ssh-forced-command",
			Source: p.SSHDConfig.Path,
			Detail: p.SSHDConfig.ForceCommand,
			Why:    "sshd ForceCommand on every login",
		})
	}

	// 5. authorized_keys 中带 command="xxx" 的强制命令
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
