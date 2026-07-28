package reporter

import (
	"encoding/json"
	"os"
)

// JSON 报告: 不是 verdict.json 的 copy, 而是给 SIEM/自动化用的精简扁平版
// 字段全部 snake_case, 顶层结构稳定(便于 ELK 模板)
type jsonReport struct {
	Title         string        `json:"title"`
	Host          string        `json:"host"`
	BundlePhase   string        `json:"bundle_phase"`
	BundleEnded   string        `json:"bundle_ended"`
	AnalyzedUTC   string        `json:"analyzed_utc"`
	RuleSetID     string        `json:"ruleset_id"`
	IntegrityOK   bool          `json:"integrity_ok"`
	Summary       jsonSummary   `json:"summary"`
	TopFindings   []jsonFinding `json:"top_findings"` // 含 critical+high
	AllFindings   []jsonFinding `json:"all_findings"`
	Suppressed    []jsonFinding `json:"suppressed_findings"`
	TimelineCount int           `json:"timeline_events"`
}

type jsonSummary struct {
	Total        int            `json:"total"`
	Suppressed   int            `json:"suppressed"`
	BySeverity   map[string]int `json:"by_severity"`
	ByConfidence map[string]int `json:"by_confidence"`
}

type jsonFinding struct {
	ID           string         `json:"id"`
	Subject      string         `json:"subject"`
	Target       string         `json:"target"`
	Title        string         `json:"title"`
	TitleEN      string         `json:"title_en,omitempty"`
	Score        int            `json:"score"`
	Severity     string         `json:"severity"`
	Confidence   string         `json:"confidence"`
	Tags         []string       `json:"tags,omitempty"`
	Evidence     []jsonEvidence `json:"evidence,omitempty"`
	SuppressedBy string         `json:"suppressed_by,omitempty"`
}

type jsonEvidence struct {
	Source  string `json:"source"`
	Locator string `json:"locator,omitempty"`
	Detail  string `json:"detail,omitempty"`
}

// WriteJSON
func WriteJSON(v *View, path string) error {
	r := buildJSONReport(v)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	if err := enc.Encode(r); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func buildJSONReport(v *View) *jsonReport {
	r := &jsonReport{
		Title:       v.Title,
		Host:        v.Host,
		BundlePhase: v.BundlePhase,
		BundleEnded: v.BundleEnded,
		AnalyzedUTC: v.AnalyzedUTC,
		RuleSetID:   v.RuleSetID,
		IntegrityOK: v.IntegrityOK,
		Summary: jsonSummary{
			Total:        v.TotalFindings,
			Suppressed:   v.SuppressedCount,
			BySeverity:   bucketsMap(v.BySeverity),
			ByConfidence: bucketsMap(v.ByConfidence),
		},
		TimelineCount: v.TimelineEvents,
	}
	all := []FindingRow{}
	all = append(all, v.Critical...)
	all = append(all, v.High...)
	for _, row := range all {
		r.TopFindings = append(r.TopFindings, rowToJSON(row))
	}
	allFull := append([]FindingRow{}, all...)
	allFull = append(allFull, v.Medium...)
	allFull = append(allFull, v.Low...)
	for _, row := range allFull {
		r.AllFindings = append(r.AllFindings, rowToJSON(row))
	}
	for _, row := range v.Suppressed {
		r.Suppressed = append(r.Suppressed, rowToJSON(row))
	}
	return r
}

func bucketsMap(b []SeverityBucket) map[string]int {
	m := map[string]int{}
	for _, x := range b {
		m[x.Name] = x.Count
	}
	return m
}

func rowToJSON(r FindingRow) jsonFinding {
	jf := jsonFinding{
		ID:           r.ID,
		Subject:      r.Subject,
		Target:       r.Target,
		Title:        r.Title,
		TitleEN:      r.TitleEN,
		Score:        r.Score,
		Severity:     r.Severity,
		Confidence:   r.Confidence,
		Tags:         r.Tags,
		SuppressedBy: r.SuppressedBy,
	}
	for _, e := range r.Evidence {
		jf.Evidence = append(jf.Evidence, jsonEvidence{
			Source: e.Source, Locator: e.Locator, Detail: e.Detail,
		})
	}
	return jf
}
