package verdict

import (
	"fmt"

	"strata/internal/collector/baseline"
)

// 完整性基线研判 (P1-A, 对应 docs/07 取证问题⑤)。
// 系统二进制与包基线 md5 不符 = rootkit 替换 (critical); /dev 普通文件 = 隐藏数据 (medium)。
// 这些是确定性高的结构性证据 (md5 比对客观), confidence 高。

func scoreBaseline(r *baseline.Report) []Finding {
	if r == nil {
		return nil
	}
	var out []Finding

	// 篡改的系统二进制 — rootkit 替换系统命令
	for _, t := range r.Tampered {
		out = append(out, Finding{
			ID:         makeID("integ-tamper", 0, t.Path),
			Kind:       "file-pkg-tampered",
			Subject:    SubjFile,
			Target:     t.Path,
			Title:      "系统二进制与包基线 md5 不符 (疑似 rootkit 替换)",
			Score:      25,
			Severity:   severityFromScore(25),
			Confidence: ConfHigh,
			Evidence: []Evidence{{
				Source:  "baseline.json",
				Locator: t.Path,
				Detail:  fmt.Sprintf("包基线 md5=%s, 实际 md5=%s", t.ExpectedMD5, t.ActualMD5),
			}},
			Tags: []string{"pkg-tampered"},
		})
	}

	// /dev 顶层普通文件 — rootkit 常把配置/数据藏 /dev
	for _, p := range r.DevAnomalies {
		out = append(out, Finding{
			ID:         makeID("integ-dev", 0, p),
			Kind:       "file-dev-anomaly",
			Subject:    SubjFile,
			Target:     p,
			Title:      "/dev 下出现普通文件 (设备目录本不该有, rootkit 常藏数据)",
			Score:      8,
			Severity:   severityFromScore(8),
			Confidence: ConfMedium,
			Evidence:   []Evidence{{Source: "baseline.json", Locator: p, Detail: "/dev 顶层普通文件"}},
			Tags:       []string{"dev-anomaly"},
		})
	}

	return out
}
