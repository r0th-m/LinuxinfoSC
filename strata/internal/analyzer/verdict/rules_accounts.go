package verdict

import (
	"fmt"
	"path"
	"sort"
	"strings"

	"strata/internal/collector/accounts"
)

// 账号 / 认证面研判 (P0-A, 对应 docs/07 取证问题③)。
// 原则: 只对"结构性异常"下判 (UID=0 非 root / 空密码 / 重复 UID / 系统账号有
// 交互 shell 或 sudo / NOPASSWD / 系统账号有 key)。不为个案刻答案; 普通人类
// 账号有 sudo、合法 nologin 系统账号等一律不报, 避免噪声 (吸取 loginuid 教训)。

// scoreAccounts — 吃 accounts.Report, 出认证面 findings
func scoreAccounts(r *accounts.Report) []Finding {
	if r == nil {
		return nil
	}
	var out []Finding
	for _, a := range r.Accounts {
		out = append(out, scoreOneAccount(a, r.ShadowReadable)...)
	}
	out = append(out, scoreDuplicateUID(r.Accounts)...)
	out = append(out, scoreSudo(r)...)
	out = append(out, scoreAuthKeys(r)...)
	return out
}

func scoreOneAccount(a accounts.Account, shadowReadable bool) []Finding {
	var out []Finding

	// 1. UID=0 非 root — 等同持久 root, 最高频后门
	if a.UID == 0 && a.Name != "root" {
		out = append(out, mkAcct("acct-uid0", a.Name, 25, ConfHigh,
			"UID=0 非 root 账号 (等同持久 root, 请确认是否合法运维账号)",
			fmt.Sprintf("uid=0 gid=%d home=%s shell=%s", a.GID, a.Home, a.Shell),
			"uid0-nonroot"))
	}

	// 2. 空密码且可登录 — 需 shadow 可读才有意义
	if shadowReadable && a.PasswdState == accounts.PasswdEmpty && isInteractiveShell(a.Shell) {
		out = append(out, mkAcct("acct-emptypw", a.Name, 20, ConfHigh,
			"空密码账号可登录 (无需密码即可认证)",
			fmt.Sprintf("passwd_state=empty shell=%s", a.Shell),
			"empty-password"))
	}

	// 3. 系统区间 UID 却有交互 shell — 伪装成系统账号的后门
	if a.UID >= 1 && a.UID < 1000 && isInteractiveShell(a.Shell) {
		out = append(out, mkAcct("acct-sysshell", a.Name, 8, ConfMedium,
			"系统区间账号 (UID<1000) 却有交互 shell",
			fmt.Sprintf("uid=%d shell=%s", a.UID, a.Shell),
			"sysacct-shell"))
	}

	return out
}

// 4. 重复 UID — 账号克隆 (共享同一 UID 即共享权限/文件归属)
func scoreDuplicateUID(accts []accounts.Account) []Finding {
	byUID := map[uint32][]string{}
	for _, a := range accts {
		byUID[a.UID] = append(byUID[a.UID], a.Name)
	}
	uids := make([]int, 0, len(byUID))
	for uid := range byUID {
		uids = append(uids, int(uid))
	}
	sort.Ints(uids)

	var out []Finding
	for _, ui := range uids {
		uid := uint32(ui)
		names := byUID[uid]
		if len(names) < 2 {
			continue
		}
		sort.Strings(names)
		score, conf := 15, ConfHigh
		if uid == 0 {
			score = 25 // 多个 UID=0 = 多个 root
		}
		out = append(out, mkAcct("acct-dupuid", fmt.Sprintf("uid%d", uid), score, conf,
			fmt.Sprintf("重复 UID %d (账号克隆): %s", uid, strings.Join(names, ", ")),
			"共享同一 UID 的账号: "+strings.Join(names, ", "),
			"duplicate-uid"))
	}
	return out
}

// 5+6. sudo: 系统账号获 sudo (异常), NOPASSWD 无密码提权 (弱信号)
func scoreSudo(r *accounts.Report) []Finding {
	var out []Finding

	// 5. sudo/wheel/admin 组里出现系统账号 → 应用账号本不该能提权
	sudoGroups := map[string]bool{"sudo": true, "wheel": true, "admin": true, "adm": true}
	for _, g := range r.Groups {
		if !sudoGroups[g.Name] {
			continue
		}
		for _, m := range g.Members {
			if isSystemAccount(m) && m != "root" {
				out = append(out, mkAcct("acct-sudosys", g.Name+"/"+m, 8, ConfMedium,
					"系统账号出现在提权组 ("+g.Name+")",
					fmt.Sprintf("系统账号 %s 是 %s 组成员", m, g.Name),
					"unexpected-sudo"))
			}
		}
	}

	// 6. NOPASSWD 授权 — 常见于合法自动化 (ansible/CI), 故 confidence 低
	for _, s := range r.Sudoers {
		if !s.NoPasswd {
			continue
		}
		out = append(out, mkAcct("acct-nopasswd", s.Source+":"+s.Subject, 8, ConfLow,
			"NOPASSWD sudo 授权 (无密码提权, 请确认是否合法自动化)",
			"["+s.Source+"] "+s.Raw,
			"nopasswd-sudo"))
	}
	return out
}

// 7. authorized_keys: 系统账号有 key (异常) / 受限 options (隧道后门特征)
func scoreAuthKeys(r *accounts.Report) []Finding {
	var out []Finding
	for _, k := range r.AuthKeys {
		var reasons []string
		score, conf := 0, ConfLow

		if isSystemAccount(k.Account) && k.Account != "root" {
			score = 10
			conf = ConfMedium
			reasons = append(reasons, "系统账号不应有 ssh 登录密钥")
		}
		if strings.Contains(k.Options, "command=") || strings.Contains(k.Options, "from=") {
			if score == 0 {
				score = 4 // command=/from= 也常见于合法备份/限制, 单独命中给弱分
			}
			reasons = append(reasons, "key 带受限 options: "+k.Options)
		}
		if score == 0 {
			continue
		}
		detail := fmt.Sprintf("%s %s (%s) fp=%s", k.Path, k.KeyType, k.Comment, k.Fingerprint)
		if len(reasons) > 0 {
			detail = strings.Join(reasons, "; ") + " | " + detail
		}
		out = append(out, mkAcct("acct-authkey", k.Account+":"+k.Fingerprint, score, conf,
			"可疑 authorized_keys ("+k.Account+")", detail, "suspicious-authkey"))
	}
	return out
}

// mkAcct — 构造一条账号 finding (统一 Subject/Severity/Evidence; kind 即稳定规则名)
func mkAcct(kind, key string, score int, conf Confidence, title, detail, tag string) Finding {
	return Finding{
		ID:         makeID(kind, 0, key),
		Kind:       kind,
		Subject:    SubjAccount,
		Target:     key,
		Title:      title,
		Score:      score,
		Severity:   severityFromScore(score),
		Confidence: conf,
		Evidence:   []Evidence{{Source: "accounts.json", Locator: key, Detail: detail}},
		Tags:       []string{tag},
	}
}

// ─── 降噪 helper ───

// isInteractiveShell — 交互/登录 shell (排除 nologin/false/sync 等)
func isInteractiveShell(shell string) bool {
	switch path.Base(shell) {
	case "bash", "sh", "zsh", "fish", "dash", "ksh", "csh", "tcsh", "ash":
		return true
	}
	return false
}

// isSystemAccount — 发行版常见系统账号 (Debian/Ubuntu/RHEL 并集) + 前缀规则
func isSystemAccount(name string) bool {
	if strings.HasPrefix(name, "systemd-") || strings.HasPrefix(name, "_") {
		return true
	}
	return systemAccounts[name]
}

var systemAccounts = map[string]bool{
	"root": true, "daemon": true, "bin": true, "sys": true, "sync": true,
	"games": true, "man": true, "lp": true, "mail": true, "news": true,
	"uucp": true, "proxy": true, "www-data": true, "backup": true, "list": true,
	"irc": true, "gnats": true, "nobody": true, "messagebus": true, "sshd": true,
	"syslog": true, "tss": true, "tcpdump": true, "landscape": true, "pollinate": true,
	"fwupd-refresh": true, "polkitd": true, "dnsmasq": true, "ntp": true, "chrony": true,
	"dbus": true, "rpc": true, "rpcuser": true, "nfsnobody": true, "nscd": true,
	"halt": true, "shutdown": true, "operator": true, "ftp": true, "apache": true,
	"nginx": true, "mysql": true, "postgres": true, "redis": true, "mongodb": true,
	"postfix": true, "dovecot": true, "saslauth": true, "avahi": true, "colord": true,
	"geoclue": true, "rtkit": true, "usbmux": true, "systemd-coredump": true,
}
