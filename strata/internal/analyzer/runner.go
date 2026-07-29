// Package analyzer — 分析器主入口
// 三段式架构的第二段: 吃证据包(采集器产出), 出研判结果
package analyzer

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"time"

	"strata/internal/analyzer/correlate"
	"strata/internal/analyzer/evidence"
	"strata/internal/analyzer/integrity"
	"strata/internal/analyzer/verdict"
)

// AnalyzeOpts
type AnalyzeOpts struct {
	BundleDir   string
	OutputDir   string // 默认 = BundleDir(分析结果与证据包同目录)
	NoVerify    bool   // 跳过 manifest SHA256 验真
	NoTimeline  bool   // 不构建 timeline.jsonl(对大索引很省)
	Window      string // 时间窗, 形如 "48h" / "7d" / ""
	MaxEvents   int
	RulesetPath string // 外置规则集 JSON; 空 = 内嵌默认 (verdict/ruleset/baseline.json)
}

func ParseAnalyzeFlags(args []string) *AnalyzeOpts {
	fs := flag.NewFlagSet("analyze", flag.ExitOnError)
	o := &AnalyzeOpts{}
	fs.StringVar(&o.OutputDir, "output", "", "分析产物输出目录(默认与证据包同目录)")
	fs.BoolVar(&o.NoVerify, "no-verify", false, "跳过证据包 SHA256 验真(不推荐)")
	fs.BoolVar(&o.NoTimeline, "no-timeline", false, "不构建三态时间线")
	fs.StringVar(&o.Window, "window", "", "时间窗, 如 48h / 7d, 仅保留窗内事件")
	fs.IntVar(&o.MaxEvents, "max-events", 10000, "时间线最大事件数")
	fs.StringVar(&o.RulesetPath, "ruleset", "", "外置规则集 JSON 路径(默认内嵌 baseline)")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "用法: strata analyze <evidence-dir> [参数]")
		fs.PrintDefaults()
	}
	_ = fs.Parse(args)
	if fs.NArg() < 1 {
		fmt.Fprintln(os.Stderr, "错误: 缺少证据包目录参数")
		fs.Usage()
		os.Exit(2)
	}
	o.BundleDir = fs.Arg(0)
	if o.OutputDir == "" {
		o.OutputDir = o.BundleDir
	}
	return o
}

// Run — analyze 主入口
func Run(opts *AnalyzeOpts) error {
	startedAt := time.Now().UTC()
	fmt.Fprintf(os.Stderr, "─── 分析器: 加载证据包 %s ───\n", opts.BundleDir)

	b, err := evidence.Load(opts.BundleDir, evidence.LoadOpts{NoVerify: opts.NoVerify})
	if err != nil {
		return fmt.Errorf("加载证据包: %w", err)
	}
	verifyStr := "✓ 监管链完整"
	if opts.NoVerify {
		verifyStr = "⚠ 跳过 SHA256 验真"
	}
	fmt.Fprintf(os.Stderr, "  %s  (artefact %d, phase=%s, host=%s)\n",
		verifyStr, len(b.Manifest.Artefacts), b.Manifest.Phase, b.Manifest.Host)
	// M6.1: 签名状态
	switch {
	case b.Signed && b.SignatureOK:
		fmt.Fprintf(os.Stderr, "  ✓ Ed25519 签名验证通过  (signer key fp=%s)\n", b.SignerPubKey)
	case b.Signed && !b.SignatureOK && opts.NoVerify:
		fmt.Fprintln(os.Stderr, "  ⚠ 证据包带签名但 --no-verify 跳过了验证")
	case !b.Signed:
		// 不打印, 没签是常态
	}

	// 规则集: 外置文件优先, 缺省内嵌默认; 坏文件在此明确报错 (不静默回退)
	rs, err := verdict.LoadRuleSet(opts.RulesetPath)
	if err != nil {
		return fmt.Errorf("加载规则集: %w", err)
	}

	// 研判评分
	v := verdict.RunWith(b, rs)

	// 多源对账(并入 findings)
	v.Findings = append(v.Findings, integrity.Run(b)...)

	// 重新排序(按 severity → score 降序)
	sortFindings(v.Findings)

	// 重新汇总(integrity 加入后)
	v.Stats = recomputeStats(v.Findings)
	v.AnalyzedUTC = time.Now().UTC().Format(time.RFC3339Nano)

	// 写 verdict.json
	if err := os.MkdirAll(opts.OutputDir, 0o700); err != nil {
		return err
	}
	vPath := filepath.Join(opts.OutputDir, "verdict.json")
	if err := writeJSON(vPath, v); err != nil {
		return err
	}

	// 时间线
	var tlCount int
	if !opts.NoTimeline {
		tlOpts := correlate.DefaultOpts()
		tlOpts.MaxEvents = opts.MaxEvents
		if opts.Window != "" {
			if d, err := time.ParseDuration(normalizeWindow(opts.Window)); err == nil {
				tlOpts.WindowFromNs = time.Now().Add(-d).UnixNano()
			}
		}
		events, err := correlate.Build(b, tlOpts)
		if err != nil {
			fmt.Fprintf(os.Stderr, "  ⚠ 时间线构建失败: %v\n", err)
		} else {
			tlPath := filepath.Join(opts.OutputDir, "timeline.jsonl")
			if err := writeJSONL(tlPath, events); err != nil {
				return err
			}
			tlCount = len(events)
		}
	}

	elapsed := time.Since(startedAt)
	printVerdictSummary(v, tlCount, elapsed)
	return nil
}

// 排序: 未抑制优先, 然后 severity(critical→low), 同 severity 内 score 降序
func sortFindings(f []verdict.Finding) {
	sevOrder := map[verdict.Severity]int{
		verdict.SevCritical: 0, verdict.SevHigh: 1, verdict.SevMedium: 2, verdict.SevLow: 3,
	}
	sort.SliceStable(f, func(i, j int) bool {
		if f[i].Suppressed != f[j].Suppressed {
			return !f[i].Suppressed
		}
		if sevOrder[f[i].Severity] != sevOrder[f[j].Severity] {
			return sevOrder[f[i].Severity] < sevOrder[f[j].Severity]
		}
		return f[i].Score > f[j].Score
	})
}

func recomputeStats(f []verdict.Finding) verdict.Stats {
	st := verdict.Stats{
		BySeverity:   map[string]int{},
		ByConfidence: map[string]int{},
	}
	for _, x := range f {
		if x.Suppressed {
			st.SuppressedCount++
			continue
		}
		st.TotalFindings++
		st.BySeverity[string(x.Severity)]++
		st.ByConfidence[string(x.Confidence)]++
	}
	return st
}

func writeJSON(path string, v interface{}) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func writeJSONL(path string, events []correlate.Event) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(f)
	enc.SetEscapeHTML(false)
	for _, e := range events {
		if err := enc.Encode(e); err != nil {
			f.Close()
			return err
		}
	}
	return f.Close()
}

func printVerdictSummary(v *verdict.Verdict, tlCount int, elapsed time.Duration) {
	fmt.Fprintln(os.Stderr, "─── 研判完成 ───")
	fmt.Fprintf(os.Stderr, "  规则集:      %s\n", v.RuleSetID)
	fmt.Fprintf(os.Stderr, "  finding 总数: %d (suppressed=%d)\n", v.Stats.TotalFindings, v.Stats.SuppressedCount)
	fmt.Fprintf(os.Stderr, "  按严重度:    ")
	for _, sev := range []string{"critical", "high", "medium", "low"} {
		if n, ok := v.Stats.BySeverity[sev]; ok {
			fmt.Fprintf(os.Stderr, "%s=%d  ", sev, n)
		}
	}
	fmt.Fprintln(os.Stderr)
	fmt.Fprintf(os.Stderr, "  按可信度:    ")
	for _, c := range []string{"high", "medium", "low"} {
		if n, ok := v.Stats.ByConfidence[c]; ok {
			fmt.Fprintf(os.Stderr, "%s=%d  ", c, n)
		}
	}
	fmt.Fprintln(os.Stderr)
	if tlCount > 0 {
		fmt.Fprintf(os.Stderr, "  时间线:      %d 事件\n", tlCount)
	}
	fmt.Fprintf(os.Stderr, "  耗时:        %s\n", elapsed.Truncate(time.Millisecond))

	// 列出前 5 个高危
	high := 0
	fmt.Fprintln(os.Stderr, "─── 关键 finding (前 10) ───")
	for _, f := range v.Findings {
		if f.Suppressed {
			continue
		}
		if f.Severity != verdict.SevCritical && f.Severity != verdict.SevHigh {
			break
		}
		marker := "🔴"
		if f.Severity == verdict.SevHigh {
			marker = "🟠"
		}
		fmt.Fprintf(os.Stderr, "  %s [%s/conf=%s/score=%d] %s\n      target: %s\n",
			marker, f.Severity, f.Confidence, f.Score, f.Title, f.Target)
		high++
		if high >= 10 {
			break
		}
	}
	if high == 0 {
		fmt.Fprintln(os.Stderr, "  ✓ 无 critical/high finding")
	}
}

func normalizeWindow(s string) string {
	// 把 7d 转成 168h(time.ParseDuration 不识别 d)
	if l := len(s); l > 1 && s[l-1] == 'd' {
		n, err := timeAtoi(s[:l-1])
		if err == nil {
			return fmt.Sprintf("%dh", n*24)
		}
	}
	return s
}

func timeAtoi(s string) (int, error) {
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, fmt.Errorf("非数字: %q", s)
		}
		n = n*10 + int(s[i]-'0')
	}
	return n, nil
}

// Dummy io use to keep import set tidy
var _ = io.Discard
