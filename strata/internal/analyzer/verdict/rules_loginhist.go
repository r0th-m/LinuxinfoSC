package verdict

import (
	"fmt"
	"sort"

	"strata/internal/collector/loginhist"
)

// 登录历史研判 (P0-B, 对应 docs/07 取证问题⑥)。
// 规则: 爆破 (同源多次失败) / 爆破后成功 (失败源又登录成功) / root 远程直登。
// 降噪: 本地登录不报 (IsRemoteSource 过滤); 失败需达阈值才算爆破 (偶发失败不报)。

const bruteforceThreshold = 5 // 同源失败 >= 此值算疑似爆破

func scoreLoginHist(r *loginhist.Report) []Finding {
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
	type agg struct {
		count int
		users map[string]bool
	}
	failBySrc := map[string]*agg{}
	for _, e := range r.Failed {
		src := e.Host
		if src == "" {
			continue // 无源信息的失败不参与源聚合
		}
		a := failBySrc[src]
		if a == nil {
			a = &agg{users: map[string]bool{}}
			failBySrc[src] = a
		}
		a.count++
		a.users[e.User] = true
	}

	// 规则: 爆破 / 爆破后成功
	for _, src := range sortedKeys(failBySrc) {
		a := failBySrc[src]
		if a.count < bruteforceThreshold {
			continue
		}
		users := sortedSet(a.users)
		if loginSrc[src] {
			out = append(out, mkLogin("login-bfsuccess", src, 20, ConfHigh,
				fmt.Sprintf("爆破后成功登录: 源 %s 失败 %d 次后又成功登录", src, a.count),
				fmt.Sprintf("失败 %d 次, 尝试用户: %v, 且该源有成功登录记录", a.count, users),
				"bruteforce-success"))
		} else {
			score, conf := 8, ConfMedium
			if a.count >= 50 {
				score, conf = 15, ConfHigh
			}
			out = append(out, mkLogin("login-bf", src, score, conf,
				fmt.Sprintf("疑似爆破: 源 %s 失败登录 %d 次", src, a.count),
				fmt.Sprintf("失败 %d 次, 尝试用户: %v", a.count, users),
				"bruteforce"))
		}
	}

	// 规则: root 远程直接登录 (聚合 by 源, 应经普通账号 + sudo)
	rootRemote := map[string]int{}
	for _, e := range r.Logins {
		if e.User == "root" && loginhist.IsRemoteSource(e.Host) {
			rootRemote[e.Host]++
		}
	}
	for _, src := range sortedKeys(rootRemote) {
		out = append(out, mkLogin("login-rootremote", src, 8, ConfMedium,
			fmt.Sprintf("root 远程直接登录 (源 %s)", src),
			fmt.Sprintf("root 从 %s 远程登录 %d 次 (建议禁 root 直登, 改普通账号 + sudo)", src, rootRemote[src]),
			"root-remote-login"))
	}

	return out
}

func mkLogin(kind, key string, score int, conf Confidence, title, detail, tag string) Finding {
	return Finding{
		ID:         makeID(kind, 0, key),
		Subject:    SubjLogin,
		Target:     key,
		Title:      title,
		Score:      score,
		Severity:   severityFromScore(score),
		Confidence: conf,
		Evidence:   []Evidence{{Source: "loginhist.json", Locator: key, Detail: detail}},
		Tags:       []string{tag},
	}
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortedSet(m map[string]bool) []string {
	return sortedKeys(m)
}
