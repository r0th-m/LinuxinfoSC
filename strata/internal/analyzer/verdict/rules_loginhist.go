package verdict

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"strata/internal/collector/loginhist"
	"strata/internal/collector/volatile"
)

// 登录历史研判 (P0-B, 对应 docs/07 取证问题⑥)。
// 规则: 爆破 (同源多次失败) / 爆破后成功 (失败源又登录成功) / root 远程直登。
// 降噪: 本地登录不报 (IsRemoteSource 过滤); 失败需达阈值才算爆破 (偶发失败不报)。
//
// 爆破分层阈值来自规则集 (rs.LoginBF, 见 ruleset/baseline.json):
//   - 同源 >= high_fail (默认 200) 次: 逐条 high (高强度定向攻击, 每条可审)
//   - 同源 min_fail..high_fail-1 (默认 5-199) 次长尾: 聚合为一条 login-bfsummary 低档
//     (互联网背景扫描噪声, 一源一条不可审; 聚合内保留总源数/总失败数/Top10 源/Top 用户)
//
// root 远程直登与 sshd 配置对账 (互为因果, 不重复报):
//   - PermitRootLogin=yes: 配置允许的必然行为 → 全部聚合为一条 low
//   - PermitRootLogin=no: 配置禁止却发生 → 逐条 high (配置未生效/被绕过)
//   - 配置未知 (未采到): 保持逐条 medium (保守)

// failAgg — 单源失败聚合 (含时间锚点)
type failAgg struct {
	count int
	users map[string]int // 用户 -> 失败次数
	first int64
	last  int64
}

func (a *failAgg) add(e loginhist.LoginEvent) {
	a.count++
	a.users[e.User]++
	if e.TimeNs > 0 && (a.first == 0 || e.TimeNs < a.first) {
		a.first = e.TimeNs
	}
	if e.TimeNs > a.last {
		a.last = e.TimeNs
	}
}

func scoreLoginHist(r *loginhist.Report, sshd *volatile.SSHDConfig, rs *RuleSet) []Finding {
	if r == nil {
		return nil
	}
	var out []Finding

	// 成功登录的远程源集合 (用于"爆破后成功"判定)
	loginSrc := map[string]bool{}
	for _, e := range r.Logins {
		if loginhist.IsRemoteSource(e.Host) {
			loginSrc[e.Host] = true
		}
	}

	// 聚合失败登录 by 源
	failBySrc := map[string]*failAgg{}
	for _, e := range r.Failed {
		if e.Host == "" {
			continue // 无源信息的失败不参与源聚合
		}
		a := failBySrc[e.Host]
		if a == nil {
			a = &failAgg{users: map[string]int{}}
			failBySrc[e.Host] = a
		}
		a.add(e)
	}

	// 规则: 爆破 / 爆破后成功 —— 分层: >=high_fail 逐条, min_fail..high_fail-1 进长尾聚合
	var tail []string // 长尾源 (min_fail..high_fail-1 次)
	for _, src := range sortedKeys(failBySrc) {
		a := failBySrc[src]
		if a.count < rs.LoginBF.MinFail {
			continue
		}
		users := sortedCountKeys(a.users)
		if loginSrc[src] {
			// 爆破后成功: 不分层, 逐条 high (疑似已失陷)
			out = append(out, mkLogin("login-bfsuccess", src, 20, ConfHigh,
				fmt.Sprintf("爆破后成功登录: 源 %s 失败 %d 次后又成功登录", src, a.count),
				fmt.Sprintf("失败 %d 次, 尝试用户: %v, 且该源有成功登录记录", a.count, users),
				"bruteforce-success", a.first, a.last))
			continue
		}
		if a.count >= rs.LoginBF.HighFail {
			out = append(out, mkLogin("login-bf", src, 15, ConfHigh,
				fmt.Sprintf("疑似爆破: 源 %s 失败登录 %d 次", src, a.count),
				fmt.Sprintf("失败 %d 次, 尝试用户: %v", a.count, users),
				"bruteforce", a.first, a.last))
			continue
		}
		tail = append(tail, src)
	}
	if f, ok := summarizeBruteforceTail(tail, failBySrc, rs); ok {
		out = append(out, f)
	}

	// 规则: root 远程直接登录 —— 与 sshd 配置对账
	type rootSrc struct {
		count int
		first int64
		last  int64
	}
	rootRemote := map[string]*rootSrc{}
	for _, e := range r.Logins {
		if e.User == "root" && loginhist.IsRemoteSource(e.Host) {
			rs := rootRemote[e.Host]
			if rs == nil {
				rs = &rootSrc{}
				rootRemote[e.Host] = rs
			}
			rs.count++
			if e.TimeNs > 0 && (rs.first == 0 || e.TimeNs < rs.first) {
				rs.first = e.TimeNs
			}
			if e.TimeNs > rs.last {
				rs.last = e.TimeNs
			}
		}
	}
	permitRoot := sshd != nil && strings.EqualFold(sshd.PermitRootLogin, "yes")
	forbidRoot := sshd != nil && strings.EqualFold(sshd.PermitRootLogin, "no")
	switch {
	case permitRoot && len(rootRemote) > 0:
		// 配置允许的必然行为: 全部聚合为一条 low (逐条报 = 与配置 finding 互为因果的噪声)
		total := 0
		var first, last int64
		for _, src := range sortedKeys(rootRemote) {
			rs := rootRemote[src]
			total += rs.count
			if rs.first > 0 && (first == 0 || rs.first < first) {
				first = rs.first
			}
			if rs.last > last {
				last = rs.last
			}
		}
		out = append(out, mkLogin("login-rootremote", "all-sources", 4, ConfMedium,
			fmt.Sprintf("root 远程直接登录: %d 个源共 %d 次 (配置 PermitRootLogin=yes 允许)", len(rootRemote), total),
			fmt.Sprintf("sshd 配置允许 root 直登 (%s), 属配置允许的必然行为; 源头数 %d, 建议改普通账号 + sudo",
				sshd.Path, len(rootRemote)),
			"root-remote-login", first, last))
	default:
		// 配置禁止却发生 → high; 配置未知 → medium (保守)
		for _, src := range sortedKeys(rootRemote) {
			rs := rootRemote[src]
			score, conf := 8, ConfMedium
			note := "建议禁 root 直登, 改普通账号 + sudo"
			if forbidRoot {
				score, conf = 15, ConfHigh
				note = "配置 PermitRootLogin=no 禁止却仍发生 (配置未生效或被绕过)"
			}
			out = append(out, mkLogin("login-rootremote", src, score, conf,
				fmt.Sprintf("root 远程直接登录 (源 %s)", src),
				fmt.Sprintf("root 从 %s 远程登录 %d 次 (%s)", src, rs.count, note),
				"root-remote-login", rs.first, rs.last))
		}
	}

	return out
}

// summarizeBruteforceTail — 长尾爆破源 (min_fail..high_fail-1 次) 聚合为一条 finding
// detail 保留可审信息: 总源数/总失败数/TopN 源+次数/Top 用户
func summarizeBruteforceTail(tail []string, failBySrc map[string]*failAgg, rs *RuleSet) (Finding, bool) {
	if len(tail) == 0 {
		return Finding{}, false
	}
	// TopN 源: 按失败次数降序 (同次数按源字典序, 保证跨次稳定)
	sort.Slice(tail, func(i, j int) bool {
		ci, cj := failBySrc[tail[i]].count, failBySrc[tail[j]].count
		if ci != cj {
			return ci > cj
		}
		return tail[i] < tail[j]
	})
	total := 0
	var first, last int64
	userCount := map[string]int{}
	var topSrc []string
	for i, src := range tail {
		a := failBySrc[src]
		total += a.count
		if a.first > 0 && (first == 0 || a.first < first) {
			first = a.first
		}
		if a.last > last {
			last = a.last
		}
		for u, n := range a.users {
			userCount[u] += n
		}
		if i < rs.LoginBF.SummaryTopN {
			topSrc = append(topSrc, fmt.Sprintf("%s=%d", src, a.count))
		}
	}
	var topUser []string
	for i, u := range sortedCountKeys(userCount) {
		if i >= rs.LoginBF.SummaryTopN {
			break
		}
		topUser = append(topUser, fmt.Sprintf("%s=%d", u, userCount[u]))
	}
	return mkLogin("login-bfsummary", fmt.Sprintf("%dsrc/%dfail", len(tail), total), 5, ConfMedium,
		fmt.Sprintf("爆破长尾聚合: %d 个源共失败 %d 次 (单源 %d-%d 次, 背景扫描噪声)",
			len(tail), total, rs.LoginBF.MinFail, rs.LoginBF.HighFail-1),
		fmt.Sprintf("总源数 %d, 总失败 %d | Top%d 源: %s | Top 用户: %s",
			len(tail), total, rs.LoginBF.SummaryTopN, strings.Join(topSrc, ", "), strings.Join(topUser, ", ")),
		"bruteforce", first, last), true
}

func mkLogin(kind, key string, score int, conf Confidence, title, detail, tag string, first, last int64) Finding {
	return Finding{
		ID:         makeID(kind, 0, key),
		Kind:       kind,
		Subject:    SubjLogin,
		Target:     key,
		Title:      title,
		Score:      score,
		Severity:   severityFromScore(score),
		Confidence: conf,
		Evidence:   []Evidence{{Source: "loginhist.json", Locator: key, Detail: detail}},
		Tags:       []string{tag},
		FirstSeen:  nsRFC3339(first),
		LastSeen:   nsRFC3339(last),
	}
}

// nsRFC3339 — Unix ns → RFC3339 (UTC); 0/负值 = 无时间锚点, 留空
func nsRFC3339(ns int64) string {
	if ns <= 0 {
		return ""
	}
	return time.Unix(0, ns).UTC().Format(time.RFC3339)
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// sortedCountKeys — 按计数降序返回 key (同计数按字典序, 保证稳定)
func sortedCountKeys(m map[string]int) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool {
		if m[out[i]] != m[out[j]] {
			return m[out[i]] > m[out[j]]
		}
		return out[i] < out[j]
	})
	return out
}
