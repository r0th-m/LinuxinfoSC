package verdict

// 规则集外置 ("内容是数据"铁律): 阈值/开关/版本标识全部来自 JSON 文件,
// 代码只对结构写不对值写。默认内嵌 ruleset/baseline.json (与历史硬编码
// v1.4-baseline 行为完全一致; v1.5-vshell 起含 vshell 六规则)); analyze --ruleset <path> 用外部文件覆盖,
// verdict.json 的 ruleset_id 如实反映实际所用文件。

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
)

// RuleSet — 规则集结构 (对结构规范写, 字段校验在 parseRuleSet)
type RuleSet struct {
	ID          string            `json:"ruleset_id"` // 规则集版本标识, 改规则文件后递增留痕
	Version     int               `json:"version"`    // 文件结构版本 (向前兼容锚点)
	LoginBF     LoginBFThresholds `json:"login_bruteforce"`
	Suppression SuppressionSwitch `json:"suppression"`
}

// LoginBFThresholds — 登录爆破分层阈值 (攻击语义, 与机器画像无关)
type LoginBFThresholds struct {
	MinFail     int `json:"min_fail"`      // 同源失败 >= 此值算疑似爆破
	HighFail    int `json:"high_fail"`     // 同源失败 >= 此值保持逐条 high
	SummaryTopN int `json:"summary_top_n"` // 长尾聚合 finding 里列 TopN 源/用户
}

// SuppressionSwitch — 误报抑制总开关 (LinIR 风格, 标 Suppressed 不删 finding)
type SuppressionSwitch struct {
	Enabled bool `json:"enabled"`
}

//go:embed ruleset/baseline.json
var defaultRuleSetJSON []byte

// DefaultRuleSet — 内嵌默认规则集; 内嵌文件损坏 = 工程事故, 直接 panic (测试焊死)
func DefaultRuleSet() *RuleSet {
	rs, err := parseRuleSet(defaultRuleSetJSON)
	if err != nil {
		panic("内嵌默认规则集损坏: " + err.Error())
	}
	return rs
}

// LoadRuleSet — path 为空用内嵌默认; 否则读外部文件并校验, 坏文件报错明确
func LoadRuleSet(path string) (*RuleSet, error) {
	if path == "" {
		return DefaultRuleSet(), nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("读取规则集文件 %s 失败: %w", path, err)
	}
	rs, err := parseRuleSet(data)
	if err != nil {
		return nil, fmt.Errorf("规则集文件 %s 无效: %w", path, err)
	}
	return rs, nil
}

func parseRuleSet(data []byte) (*RuleSet, error) {
	var rs RuleSet
	if err := json.Unmarshal(data, &rs); err != nil {
		return nil, fmt.Errorf("JSON 解析失败: %w", err)
	}
	if rs.ID == "" {
		return nil, fmt.Errorf("缺 ruleset_id (verdict 留痕靠它, 不可空)")
	}
	if rs.LoginBF.MinFail < 1 {
		return nil, fmt.Errorf("login_bruteforce.min_fail 须 >= 1, 实得 %d", rs.LoginBF.MinFail)
	}
	if rs.LoginBF.HighFail <= rs.LoginBF.MinFail {
		return nil, fmt.Errorf("login_bruteforce.high_fail 须 > min_fail, 实得 %d <= %d",
			rs.LoginBF.HighFail, rs.LoginBF.MinFail)
	}
	if rs.LoginBF.SummaryTopN < 1 {
		return nil, fmt.Errorf("login_bruteforce.summary_top_n 须 >= 1, 实得 %d", rs.LoginBF.SummaryTopN)
	}
	return &rs, nil
}
