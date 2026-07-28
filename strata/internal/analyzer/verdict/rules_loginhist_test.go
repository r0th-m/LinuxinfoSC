package verdict

import (
	"testing"

	"strata/internal/collector/loginhist"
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
	tags := tagSet(scoreLoginHist(r))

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
	if fs := scoreLoginHist(r); len(fs) != 0 {
		t.Errorf("纯净应零 finding, 实得 %d: %+v", len(fs), fs)
	}
}
