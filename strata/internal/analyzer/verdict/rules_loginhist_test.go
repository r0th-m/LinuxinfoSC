package verdict

import (
	"strings"
	"testing"

	"strata/internal/collector/loginhist"
	"strata/internal/collector/volatile"
)

// §2 — 爆破 / 爆破后成功 / root 远程 都应命中
func TestScoreLoginHist_Hits(t *testing.T) {
	r := &loginhist.Report{
		WtmpReadable: true,
		BtmpReadable: true,
		Logins: []loginhist.LoginEvent{
			{User: "root", Host: "1.2.3.4", Line: "pts/0", TimeNs: 9000},   // root 远程
			{User: "deploy", Host: "5.6.7.8", Line: "pts/1", TimeNs: 9100}, // 爆破后成功的源
		},
		Failed: func() []loginhist.LoginEvent {
			var f []loginhist.LoginEvent
			for i := 0; i < 6; i++ { // 源 9.9.9.9 失败 6 次, 无成功登录 → 纯爆破
				f = append(f, loginhist.LoginEvent{User: "root", Host: "9.9.9.9", TimeNs: int64(8000 + i)})
			}
			for i := 0; i < 8; i++ { // 源 5.6.7.8 失败 8 次后又成功 → 爆破后成功
				f = append(f, loginhist.LoginEvent{User: "deploy", Host: "5.6.7.8", TimeNs: int64(8500 + i)})
			}
			return f
		}(),
	}
	tags := tagSet(scoreLoginHist(r, nil, DefaultRuleSet()))

	for _, want := range []string{"bruteforce", "bruteforce-success", "root-remote-login"} {
		if _, ok := tags[want]; !ok {
			t.Errorf("规则未命中: %s", want)
		}
	}
	// 爆破后成功必须 high
	if f := tags["bruteforce-success"]; f.Severity != SevHigh {
		t.Errorf("bruteforce-success severity=%s, 期望 high", f.Severity)
	}
}

// §3 — 纯净: 本地登录 + 少量失败 (未达阈值) → 零 finding
func TestScoreLoginHist_CleanNoNoise(t *testing.T) {
	r := &loginhist.Report{
		WtmpReadable: true,
		BtmpReadable: true,
		Logins: []loginhist.LoginEvent{
			{User: "root", Host: "", Line: "tty1", TimeNs: 100},               // 本地 root, 不报
			{User: "deploy", Host: "192.168.1.9", Line: "pts/0", TimeNs: 200}, // 普通远程登录, 不报
		},
		Failed: []loginhist.LoginEvent{
			{User: "deploy", Host: "192.168.1.9", TimeNs: 150}, // 同源仅 1 次失败, 未达阈值
		},
	}
	if fs := scoreLoginHist(r, nil, DefaultRuleSet()); len(fs) != 0 {
		t.Errorf("纯净应零 finding, 实得 %d: %+v", len(fs), fs)
	}
}

// 分层聚合: >=200 次源保持逐条 high; 5-199 长尾聚合成一条 login-bfsummary 低档
func TestScoreLoginHist_TieredAggregation(t *testing.T) {
	var failed []loginhist.LoginEvent
	// 高强度源: 250 次 → 逐条
	for i := 0; i < 250; i++ {
		failed = append(failed, loginhist.LoginEvent{User: "root", Host: "10.0.0.1", TimeNs: int64(1000 + i)})
	}
	// 长尾源 3 个: 各 5/50/199 次 → 聚合一条
	for _, spec := range []struct {
		host string
		n    int
	}{{"10.0.0.2", 5}, {"10.0.0.3", 50}, {"10.0.0.4", 199}} {
		for i := 0; i < spec.n; i++ {
			failed = append(failed, loginhist.LoginEvent{User: "admin", Host: spec.host, TimeNs: int64(2000 + i)})
		}
	}
	fs := scoreLoginHist(&loginhist.Report{Failed: failed}, nil, DefaultRuleSet())

	var perSrc, summary []Finding
	for _, f := range fs {
		switch f.Kind {
		case "login-bf":
			perSrc = append(perSrc, f)
		case "login-bfsummary":
			summary = append(summary, f)
		}
	}
	if len(perSrc) != 1 {
		t.Fatalf(">=200 次源应逐条, 实得 %d 条 login-bf", len(perSrc))
	}
	if perSrc[0].Severity != SevHigh || perSrc[0].Target != "10.0.0.1" {
		t.Errorf("逐条爆破 finding 异常: %+v", perSrc[0])
	}
	if len(summary) != 1 {
		t.Fatalf("长尾应聚合为一条 login-bfsummary, 实得 %d", len(summary))
	}
	s := summary[0]
	if s.Severity != SevLow || s.Confidence != ConfMedium {
		t.Errorf("summary 档位应为 low/medium, 实得 %s/%s", s.Severity, s.Confidence)
	}
	d := s.Evidence[0].Detail
	for _, want := range []string{"总源数 3", "总失败 254", "10.0.0.4=199", "admin=254"} {
		if !strings.Contains(d, want) {
			t.Errorf("summary detail 缺 %q: %s", want, d)
		}
	}
	// 时间锚点: 高强度源 1000..1249, 长尾 2000.. → summary.first 应晚于 perSrc.first
	if perSrc[0].FirstSeen == "" || perSrc[0].LastSeen == "" || s.FirstSeen == "" || s.LastSeen == "" {
		t.Errorf("first/last_seen 未填充: per=%q/%q summary=%q/%q",
			perSrc[0].FirstSeen, perSrc[0].LastSeen, s.FirstSeen, s.LastSeen)
	}
}

// rootremote 配置对账: PermitRootLogin=yes → 聚合一条 low; =no → 逐条 high
func TestScoreLoginHist_RootRemoteConfig(t *testing.T) {
	mkReport := func() *loginhist.Report {
		return &loginhist.Report{Logins: []loginhist.LoginEvent{
			{User: "root", Host: "1.1.1.1", TimeNs: 100},
			{User: "root", Host: "1.1.1.1", TimeNs: 200},
			{User: "root", Host: "2.2.2.2", TimeNs: 300},
		}}
	}

	// 分支①: 配置允许 → 一条 low 聚合
	yes := &volatile.SSHDConfig{Path: "/etc/ssh/sshd_config", PermitRootLogin: "yes"}
	fs := scoreLoginHist(mkReport(), yes, DefaultRuleSet())
	if len(fs) != 1 {
		t.Fatalf("PermitRootLogin=yes 应聚合为一条, 实得 %d", len(fs))
	}
	if fs[0].Kind != "login-rootremote" || fs[0].Severity != SevLow {
		t.Errorf("聚合 finding 异常: kind=%s sev=%s", fs[0].Kind, fs[0].Severity)
	}
	if !strings.Contains(fs[0].Title, "3 次") || !strings.Contains(fs[0].Title, "2 个源") {
		t.Errorf("聚合 title 缺源数/次数: %s", fs[0].Title)
	}

	// 分支②: 配置禁止却发生 → 逐条 high
	no := &volatile.SSHDConfig{Path: "/etc/ssh/sshd_config", PermitRootLogin: "no"}
	fs = scoreLoginHist(mkReport(), no, DefaultRuleSet())
	if len(fs) != 2 {
		t.Fatalf("PermitRootLogin=no 应逐条, 实得 %d", len(fs))
	}
	for _, f := range fs {
		if f.Severity != SevHigh || f.Confidence != ConfHigh {
			t.Errorf("配置禁止分支应为 high/high, 实得 %s/%s", f.Severity, f.Confidence)
		}
	}

	// 分支③: 配置未知 (未采到) → 逐条 medium (保守)
	fs = scoreLoginHist(mkReport(), nil, DefaultRuleSet())
	if len(fs) != 2 || fs[0].Severity != SevMedium {
		t.Errorf("配置未知应逐条 medium, 实得 %d 条 sev=%s", len(fs), fs[0].Severity)
	}
}

// kind 稳定性: 同一输入两次研判 kind 完全一致, 且不嵌机器特征 (小写连字符形态)
func TestFindingKind_Stable(t *testing.T) {
	mk := func() *loginhist.Report {
		var failed []loginhist.LoginEvent
		for i := 0; i < 250; i++ {
			failed = append(failed, loginhist.LoginEvent{User: "root", Host: "10.9.8.7", TimeNs: int64(1000 + i)})
		}
		return &loginhist.Report{Failed: failed}
	}
	a, b := scoreLoginHist(mk(), nil, DefaultRuleSet()), scoreLoginHist(mk(), nil, DefaultRuleSet())
	if len(a) != len(b) {
		t.Fatalf("两次研判条数不同: %d vs %d", len(a), len(b))
	}
	for i := range a {
		if a[i].Kind == "" || a[i].Kind != b[i].Kind {
			t.Errorf("kind 不稳定/为空: %q vs %q", a[i].Kind, b[i].Kind)
		}
		for _, c := range a[i].Kind {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				t.Errorf("kind %q 含非法字符 %q (应全小写连字符, 不嵌机器特征)", a[i].Kind, string(c))
			}
		}
	}
	// kind 不得包含源 IP 等机器特征
	if strings.Contains(a[0].Kind, "10.9.8.7") {
		t.Errorf("kind 嵌入机器特征: %s", a[0].Kind)
	}
}
