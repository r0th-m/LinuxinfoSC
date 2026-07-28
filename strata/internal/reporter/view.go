// Package reporter — 输出器(三段式第三段)
// 把分析器产出的 verdict.json + timeline.jsonl 渲染成 JSON/HTML/PDF 报告
//
// 设计要点:
//   - 三种 format 共享同一个 ViewModel(report.View), 渲染逻辑各自独立
//   - ViewModel 是"准备好给人/机看"的轻量结构, 不含原始证据(那些在证据包里)
//   - HTML/PDF 都从同一 ViewModel 渲染, 保证两种报告语义一致
package reporter

import (
	"strata/internal/analyzer/verdict"
)

// View — 报告 ViewModel(三格式共享)
type View struct {
	Title         string
	Host          string
	BundlePhase   string
	BundleEnded   string
	AnalyzedUTC   string
	RuleSetID     string
	IntegrityOK   bool
	IntegrityNote string // 监管链状态人类可读说明

	// 汇总
	TotalFindings   int
	SuppressedCount int
	BySeverity      []SeverityBucket // 排序后的: critical/high/medium/low
	ByConfidence    []SeverityBucket // 排序后的: high/medium/low

	// finding 列表(已排序,已剔 suppressed; suppressed 单列)
	Critical   []FindingRow
	High       []FindingRow
	Medium     []FindingRow
	Low        []FindingRow
	Suppressed []FindingRow

	// 时间线摘要(可选)
	TimelineHas    bool
	TimelineEvents int
	TimelinePeek   []TimelineRow // 最重要的若干条
}

type SeverityBucket struct {
	Name  string
	Count int
}

type FindingRow struct {
	ID           string
	Subject      string
	Target       string
	Title        string
	TitleEN      string // 英文标题(PDF 用)
	Score        int
	Severity     string
	Confidence   string
	Tags         []string
	Evidence     []EvidenceRow
	Suppressed   bool
	SuppressedBy string
}

type EvidenceRow struct {
	Source  string
	Locator string
	Detail  string
}

type TimelineRow struct {
	Time    string
	Source  string
	Subject string
	Target  string
	Detail  string
}

// BuildView — 从 verdict + 可选 timeline 构造 ViewModel
func BuildView(v *verdict.Verdict, timeline []TimelineRow) *View {
	view := &View{
		Title:           "Strata DFIR 研判报告",
		Host:            v.BundleHost,
		BundlePhase:     v.BundlePhase,
		BundleEnded:     v.BundleEnded,
		AnalyzedUTC:     v.AnalyzedUTC,
		RuleSetID:       v.RuleSetID,
		IntegrityOK:     v.IntegrityOK,
		TotalFindings:   v.Stats.TotalFindings,
		SuppressedCount: v.Stats.SuppressedCount,
	}
	if v.IntegrityOK {
		view.IntegrityNote = "监管链完整 (manifest 全部 artefact SHA256 已验真)"
	} else {
		view.IntegrityNote = "⚠ 跳过验真 (--no-verify), 证据包完整性未确认"
	}

	// 汇总桶
	for _, sev := range []string{"critical", "high", "medium", "low"} {
		if n := v.Stats.BySeverity[sev]; n > 0 {
			view.BySeverity = append(view.BySeverity, SeverityBucket{Name: sev, Count: n})
		}
	}
	for _, c := range []string{"high", "medium", "low"} {
		if n := v.Stats.ByConfidence[c]; n > 0 {
			view.ByConfidence = append(view.ByConfidence, SeverityBucket{Name: c, Count: n})
		}
	}

	// findings 分桶
	for _, f := range v.Findings {
		row := toRow(f)
		if f.Suppressed {
			view.Suppressed = append(view.Suppressed, row)
			continue
		}
		switch f.Severity {
		case verdict.SevCritical:
			view.Critical = append(view.Critical, row)
		case verdict.SevHigh:
			view.High = append(view.High, row)
		case verdict.SevMedium:
			view.Medium = append(view.Medium, row)
		case verdict.SevLow:
			view.Low = append(view.Low, row)
		}
	}

	if len(timeline) > 0 {
		view.TimelineHas = true
		view.TimelineEvents = len(timeline)
		// 取首 50 条作为 peek
		peek := timeline
		if len(peek) > 50 {
			peek = peek[:50]
		}
		view.TimelinePeek = peek
	}
	return view
}

func toRow(f verdict.Finding) FindingRow {
	row := FindingRow{
		ID:           f.ID,
		Subject:      string(f.Subject),
		Target:       f.Target,
		Title:        f.Title,
		TitleEN:      enTitleFor(f),
		Score:        f.Score,
		Severity:     string(f.Severity),
		Confidence:   string(f.Confidence),
		Tags:         f.Tags,
		Suppressed:   f.Suppressed,
		SuppressedBy: f.SuppressedBy,
	}
	for _, e := range f.Evidence {
		row.Evidence = append(row.Evidence, EvidenceRow{
			Source: e.Source, Locator: e.Locator, Detail: e.Detail,
		})
	}
	return row
}

// 英文标题映射 — PDF 报告用(中文 finding 标题降级英文)
// 优先按 tag 匹配, 否则按 Subject 兜底
var enByTag = map[string]string{
	"reverse-shell":           "Process: reverse shell pattern in cmdline",
	"curl-pipe-sh":            "Process: curl|sh download-and-execute pattern",
	"ld-preload-set":          "Process: LD_PRELOAD set (userland rootkit suspicion)",
	"webdaemon-spawned-shell": "Process: web daemon spawned shell",
	"suspicious-maps":         "Process: suspicious libraries in /tmp /dev/shm",
	"exe-in-temp":             "Process: executable lives in temp dir",
	"exe-deleted":             "Process: executable was deleted from disk",
	"loginuid-mismatch":       "Process: euid 0 but loginuid is non-zero",
	"outbound-deleted-exe":    "Network: outbound connection from deleted exe",
	"orphan-listen":           "Network: LISTEN socket with no owning PID",
	"unusual-low-port-listen": "Network: LISTEN on unusual low port",
	"ld-so-preload":           "Persistence: system-wide ld.so.preload not empty",
	"persistence-in-temp":     "Persistence: systemd ExecStart in temp dir",
	"cron-suspicious-cmd":     "Persistence: cron entry with suspicious command",
	"ssh-forced-command":      "Persistence: authorized_keys has command=",
	"sshd-permit-root":        "Persistence: sshd allows root login",
	"kernel-tainted":          "Host: kernel taint flags set",
	"pid1-nonstd":             "Host: PID 1 is not systemd/init",
	"argv0-exe-mismatch":      "Process: argv[0] differs from exe basename (masquerade)",
	"orphan-ppid-many":        "Host: many processes with non-existent parent PID",
	"listen-mostly-orphan":    "Host: majority of LISTEN sockets have no owner",
}

func enTitleFor(f verdict.Finding) string {
	for _, t := range f.Tags {
		if en, ok := enByTag[t]; ok {
			return en
		}
		// yara:* 也支持
		if len(t) > 5 && t[:5] == "yara:" {
			return "File: YARA rule hit '" + t[5:] + "'"
		}
	}
	// 文件类按 reasons 兜底
	switch f.Subject {
	case verdict.SubjFile:
		return "Suspicious file (see HTML/JSON for full reasons)"
	case verdict.SubjProcess:
		return "Suspicious process"
	case verdict.SubjConnection:
		return "Suspicious network connection"
	case verdict.SubjPersistence:
		return "Suspicious persistence item"
	case verdict.SubjHost:
		return "Host-level anomaly"
	}
	return "Finding"
}
