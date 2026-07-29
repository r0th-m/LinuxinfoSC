package verdict

// 规则集外置测试 (ruleset.go):
//   - 内嵌默认 = 历史硬编码行为 (回归: v1.4-baseline / 5 / 200 / 10 / suppression on)
//   - 自定义文件覆盖生效 (阈值改变直接影响爆破分层)
//   - 坏文件报错明确 (坏 JSON / 缺 id / 阈值倒挂)

import (
	"os"
	"path/filepath"
	"testing"

	"strata/internal/analyzer/evidence"
	"strata/internal/collector/loginhist"
)

func TestDefaultRuleSetMatchesHardcoded(t *testing.T) {
	rs := DefaultRuleSet()
	if rs.ID != "v1.4-baseline" {
		t.Fatalf("默认 ruleset_id 应为 v1.4-baseline, 实得 %q", rs.ID)
	}
	if rs.LoginBF.MinFail != 5 || rs.LoginBF.HighFail != 200 || rs.LoginBF.SummaryTopN != 10 {
		t.Fatalf("默认爆破阈值应为 5/200/10, 实得 %d/%d/%d",
			rs.LoginBF.MinFail, rs.LoginBF.HighFail, rs.LoginBF.SummaryTopN)
	}
	if !rs.Suppression.Enabled {
		t.Fatal("默认 suppression 应开启 (与硬编码时代 applySuppress 无条件执行一致)")
	}
	// LoadRuleSet("") 必须等价内嵌默认
	rs2, err := LoadRuleSet("")
	if err != nil {
		t.Fatalf("空路径应走内嵌默认: %v", err)
	}
	if *rs2 != *rs {
		t.Fatalf("空路径规则集应与默认一致: %+v vs %+v", rs2, rs)
	}
}

func TestLoadRuleSetOverride(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "custom.json")
	content := `{
	  "ruleset_id": "v9.9-test",
	  "version": 1,
	  "login_bruteforce": {"min_fail": 2, "high_fail": 4, "summary_top_n": 3},
	  "suppression": {"enabled": false}
	}`
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	rs, err := LoadRuleSet(p)
	if err != nil {
		t.Fatalf("自定义规则集应加载成功: %v", err)
	}
	if rs.ID != "v9.9-test" {
		t.Fatalf("ruleset_id 应来自文件, 实得 %q", rs.ID)
	}

	// 阈值覆盖生效: min_fail=2/high_fail=4 下, 3 次失败进长尾 (默认 5 次才起步)
	mkFails := func(host string, n int) []loginhist.LoginEvent {
		var out []loginhist.LoginEvent
		for i := 0; i < n; i++ {
			out = append(out, loginhist.LoginEvent{User: "root", Host: host, TimeNs: int64(1000 + i)})
		}
		return out
	}
	r := &loginhist.Report{Failed: mkFails("6.6.6.6", 3)}
	def := scoreLoginHist(r, nil, DefaultRuleSet())
	if len(def) != 0 {
		t.Fatalf("默认 min_fail=5 下 3 次失败不应报, 实得 %d 条", len(def))
	}
	custom := scoreLoginHist(r, nil, rs)
	if len(custom) != 1 || custom[0].Kind != "login-bfsummary" {
		t.Fatalf("自定义 min_fail=2 下 3 次失败应聚合成 bfsummary, 实得 %+v", custom)
	}
}

func TestLoadRuleSetBadFile(t *testing.T) {
	dir := t.TempDir()

	// 不存在的路径
	if _, err := LoadRuleSet(filepath.Join(dir, "nope.json")); err == nil {
		t.Fatal("不存在的规则集文件应报错")
	}

	cases := map[string]string{
		"badjson.json":   `{not json`,
		"noid.json":      `{"version":1,"login_bruteforce":{"min_fail":5,"high_fail":200,"summary_top_n":10},"suppression":{"enabled":true}}`,
		"inverted.json":  `{"ruleset_id":"x","version":1,"login_bruteforce":{"min_fail":200,"high_fail":5,"summary_top_n":10},"suppression":{"enabled":true}}`,
		"zerominf.json":  `{"ruleset_id":"x","version":1,"login_bruteforce":{"min_fail":0,"high_fail":200,"summary_top_n":10},"suppression":{"enabled":true}}`,
		"zerotopn.json":  `{"ruleset_id":"x","version":1,"login_bruteforce":{"min_fail":5,"high_fail":200,"summary_top_n":0},"suppression":{"enabled":true}}`,
	}
	for name, content := range cases {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadRuleSet(p); err == nil {
			t.Fatalf("%s 应报错而未报", name)
		} else {
			t.Logf("%s 报错: %v", name, err)
		}
	}
}

func TestRunWithRuleSetID(t *testing.T) {
	// RunWith 的 verdict.RuleSetID 必须反映实际传入的规则集, 而非内嵌默认
	rs := DefaultRuleSet()
	rs.ID = "vX-custom"
	v := RunWith(&evidence.Bundle{}, rs)
	if v.RuleSetID != "vX-custom" {
		t.Fatalf("RuleSetID 应取自规则集, 实得 %q", v.RuleSetID)
	}
	// 默认入口回归: Run = 内嵌默认
	if v2 := Run(&evidence.Bundle{}); v2.RuleSetID != "v1.4-baseline" {
		t.Fatalf("Run 默认应为 v1.4-baseline, 实得 %q", v2.RuleSetID)
	}
}
