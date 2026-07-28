package reporter

import (
	"html/template"
	"os"
)

// WriteHTML — 单文件 HTML 报告(内嵌 CSS, 零外部资源依赖, 可邮件/压缩分发)
func WriteHTML(v *View, path string) error {
	t, err := template.New("report").Funcs(template.FuncMap{
		"sevClass":  severityClass,
		"confClass": confidenceClass,
		"sevPct":    severityPercent,
	}).Parse(htmlTemplate)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	return t.Execute(f, v)
}

func severityClass(s string) string {
	switch s {
	case "critical":
		return "sev-crit"
	case "high":
		return "sev-high"
	case "medium":
		return "sev-med"
	case "low":
		return "sev-low"
	}
	return "sev-low"
}
func confidenceClass(c string) string {
	switch c {
	case "high":
		return "conf-high"
	case "medium":
		return "conf-med"
	}
	return "conf-low"
}

// 用于汇总条形图的百分比
func severityPercent(count, total int) int {
	if total <= 0 {
		return 0
	}
	pct := count * 100 / total
	if pct == 0 && count > 0 {
		return 1 // 至少给一像素可见
	}
	return pct
}

const htmlTemplate = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<title>{{.Title}} — {{.Host}}</title>
<style>
* { box-sizing: border-box; }
body { font-family: -apple-system, "PingFang SC", "Microsoft YaHei", "Helvetica Neue", Helvetica, Arial, sans-serif;
       margin: 0; padding: 0; background: #0f1419; color: #d4d4d4; line-height: 1.5; }
.container { max-width: 1200px; margin: 0 auto; padding: 24px; }
header { border-bottom: 2px solid #2a2f3a; padding-bottom: 16px; margin-bottom: 24px; }
h1 { margin: 0 0 6px 0; font-size: 24px; color: #ffffff; }
.meta { font-size: 13px; color: #888; }
.meta b { color: #b4b4b4; }

.cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 12px; margin-bottom: 24px; }
.card { background: #1a1f2a; border-radius: 8px; padding: 16px; border-left: 4px solid #3a3f4a; }
.card.crit { border-left-color: #ff5555; }
.card.high { border-left-color: #ff9f4a; }
.card.med  { border-left-color: #ffd24a; }
.card.low  { border-left-color: #6dd47e; }
.card.ok   { border-left-color: #4a9eff; }
.card .num { font-size: 32px; font-weight: 700; color: #fff; }
.card .lbl { font-size: 12px; text-transform: uppercase; color: #888; letter-spacing: 1px; }

.integrity { padding: 10px 14px; border-radius: 6px; margin-bottom: 24px; font-size: 13px;
             background: {{if .IntegrityOK}}#1a3a1a{{else}}#3a2a1a{{end}};
             border-left: 4px solid {{if .IntegrityOK}}#6dd47e{{else}}#ff9f4a{{end}}; }

h2 { color: #fff; font-size: 18px; border-bottom: 1px solid #2a2f3a; padding-bottom: 6px; margin-top: 32px; }

.bars { display: flex; gap: 4px; height: 24px; margin-top: 12px; background: #2a2f3a; border-radius: 4px; overflow: hidden; }
.bar { display: flex; align-items: center; justify-content: center; font-size: 11px; color: #fff; font-weight: 600; }
.bar.crit { background: #ff5555; }
.bar.high { background: #ff9f4a; }
.bar.med  { background: #ffd24a; color: #2a2f3a; }
.bar.low  { background: #6dd47e; color: #2a2f3a; }

.finding { background: #1a1f2a; border-radius: 6px; padding: 14px; margin: 10px 0; border-left: 4px solid #3a3f4a; }
.finding.sev-crit { border-left-color: #ff5555; }
.finding.sev-high { border-left-color: #ff9f4a; }
.finding.sev-med  { border-left-color: #ffd24a; }
.finding.sev-low  { border-left-color: #6dd47e; }

.f-head { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin-bottom: 6px; }
.badge { font-size: 11px; padding: 2px 8px; border-radius: 3px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.5px; }
.badge.sev-crit { background: #ff5555; color: #fff; }
.badge.sev-high { background: #ff9f4a; color: #2a2f3a; }
.badge.sev-med  { background: #ffd24a; color: #2a2f3a; }
.badge.sev-low  { background: #6dd47e; color: #2a2f3a; }
.badge.conf-high { background: #4a9eff; color: #fff; }
.badge.conf-med  { background: #3a6fad; color: #fff; }
.badge.conf-low  { background: #2a3f5a; color: #b4b4b4; }
.badge.score    { background: #2a2f3a; color: #d4d4d4; }
.badge.subject  { background: #3a2f5a; color: #d4d4d4; }

.f-title { font-size: 14px; font-weight: 600; color: #fff; flex: 1; }
.f-target { font-size: 12px; color: #888; font-family: ui-monospace, "SF Mono", Menlo, monospace; word-break: break-all; }
.tags { margin-top: 4px; }
.tag { display: inline-block; font-size: 11px; padding: 1px 6px; margin: 2px 4px 0 0; background: #2a2f3a; border-radius: 3px; color: #888; }
.evidence { margin-top: 8px; padding: 8px 10px; background: #0f1419; border-radius: 4px; font-size: 12px; }
.ev-row { padding: 3px 0; border-bottom: 1px dashed #2a2f3a; }
.ev-row:last-child { border-bottom: 0; }
.ev-source { color: #4a9eff; font-family: monospace; margin-right: 6px; }
.ev-locator { color: #888; font-family: monospace; }
.ev-detail { color: #d4d4d4; margin-top: 2px; }

.suppressed { opacity: 0.55; }
.suppressed .f-head::after { content: "[SUPPRESSED]"; font-size: 10px; color: #888; }

.timeline { background: #1a1f2a; border-radius: 6px; padding: 10px; max-height: 400px; overflow-y: auto; font-family: ui-monospace, "SF Mono", Menlo, monospace; font-size: 12px; }
.tl-row { padding: 3px 0; border-bottom: 1px solid #2a2f3a; }
.tl-row:last-child { border-bottom: 0; }
.tl-time { color: #4a9eff; }
.tl-source { color: #ff9f4a; }
.tl-target { color: #d4d4d4; }

details summary { cursor: pointer; padding: 4px 0; color: #888; font-size: 13px; }
details[open] summary { color: #fff; }

footer { margin-top: 40px; padding-top: 16px; border-top: 1px solid #2a2f3a; color: #555; font-size: 11px; text-align: center; }
</style>
</head>
<body>
<div class="container">

<header>
<h1>{{.Title}}</h1>
<div class="meta">
  主机 <b>{{.Host}}</b> · 采集相位 <b>{{.BundlePhase}}</b> · 采集时刻 <b>{{.BundleEnded}}</b> · 分析时刻 <b>{{.AnalyzedUTC}}</b><br>
  规则集 <b>{{.RuleSetID}}</b>
</div>
</header>

<div class="integrity">
  {{if .IntegrityOK}}✓{{else}}⚠{{end}} {{.IntegrityNote}}
</div>

<section class="cards">
  <div class="card ok"><div class="num">{{.TotalFindings}}</div><div class="lbl">Findings 总数</div></div>
  {{range .BySeverity}}
    <div class="card {{if eq .Name "critical"}}crit{{else if eq .Name "high"}}high{{else if eq .Name "medium"}}med{{else}}low{{end}}">
      <div class="num">{{.Count}}</div><div class="lbl">{{.Name}}</div>
    </div>
  {{end}}
  <div class="card"><div class="num">{{.SuppressedCount}}</div><div class="lbl">Suppressed</div></div>
  {{if .TimelineHas}}<div class="card"><div class="num">{{.TimelineEvents}}</div><div class="lbl">时间线事件</div></div>{{end}}
</section>

{{if .BySeverity}}
<h2>严重度分布</h2>
<div class="bars">
{{range .BySeverity}}
<div class="bar {{if eq .Name "critical"}}crit{{else if eq .Name "high"}}high{{else if eq .Name "medium"}}med{{else}}low{{end}}" style="flex: {{.Count}};">{{.Name}} {{.Count}}</div>
{{end}}
</div>
{{end}}

{{if .Critical}}<h2>🔴 Critical Findings ({{len .Critical}})</h2>
{{range .Critical}}{{template "finding" .}}{{end}}{{end}}

{{if .High}}<h2>🟠 High Findings ({{len .High}})</h2>
{{range .High}}{{template "finding" .}}{{end}}{{end}}

{{if .Medium}}
<details><summary>🟡 Medium Findings ({{len .Medium}}) — 点击展开</summary>
{{range .Medium}}{{template "finding" .}}{{end}}
</details>
{{end}}

{{if .Low}}
<details><summary>🟢 Low Findings ({{len .Low}}) — 点击展开</summary>
{{range .Low}}{{template "finding" .}}{{end}}
</details>
{{end}}

{{if .Suppressed}}
<details><summary>🔇 Suppressed Findings ({{len .Suppressed}}) — 透明留痕, 点击展开</summary>
{{range .Suppressed}}{{template "finding" .}}{{end}}
</details>
{{end}}

{{if .TimelineHas}}
<h2>📅 三态时间线 (前 {{len .TimelinePeek}} / 共 {{.TimelineEvents}} 事件)</h2>
<div class="timeline">
{{range .TimelinePeek}}
<div class="tl-row"><span class="tl-time">{{.Time}}</span> [<span class="tl-source">{{.Source}}/{{.Subject}}</span>] <span class="tl-target">{{.Target}}</span>{{if .Detail}} <span class="ev-detail">— {{.Detail}}</span>{{end}}</div>
{{end}}
</div>
{{end}}

<footer>
Strata DFIR · v0.0.1 · 三段式架构 (采集器 / 分析器 / 输出器) · 报告由 reporter 渲染
</footer>

</div>

{{define "finding"}}
<div class="finding {{sevClass .Severity}}{{if .Suppressed}} suppressed{{end}}">
  <div class="f-head">
    <span class="badge {{sevClass .Severity}}">{{.Severity}}</span>
    <span class="badge {{confClass .Confidence}}">conf={{.Confidence}}</span>
    <span class="badge score">score {{.Score}}</span>
    <span class="badge subject">{{.Subject}}</span>
    <div class="f-title">{{.Title}}</div>
  </div>
  <div class="f-target">→ {{.Target}}</div>
  {{if .Tags}}<div class="tags">{{range .Tags}}<span class="tag">{{.}}</span>{{end}}</div>{{end}}
  {{if .Evidence}}
  <details><summary>证据 ({{len .Evidence}} 条)</summary>
    <div class="evidence">
    {{range .Evidence}}
      <div class="ev-row">
        <span class="ev-source">{{.Source}}</span>
        {{if .Locator}}<span class="ev-locator">{{.Locator}}</span>{{end}}
        {{if .Detail}}<div class="ev-detail">{{.Detail}}</div>{{end}}
      </div>
    {{end}}
    </div>
  </details>
  {{end}}
  {{if .SuppressedBy}}<div class="evidence">抑制原因: <code>{{.SuppressedBy}}</code></div>{{end}}
</div>
{{end}}

</body>
</html>
`
