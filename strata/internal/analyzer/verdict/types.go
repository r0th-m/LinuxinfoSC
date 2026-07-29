// Package verdict — 研判评分(完整版, 离线, 可重跑)
//
// 与 triage 的区别:
//
//	triage: 在采集器里, 决定"要不要深采", 单点低分, 召回优先, 不下结论
//	verdict: 在分析器里, 给"最终定性", 完整 confidence+suppress, 可对同一证据包反复重跑
//
// 设计借鉴 LinIR README:122-136 的评分体系:
//
//	"单点低分 · 组合高分 · confidence 分离 · suppress 机制 · 干净系统零分"
package verdict

// Severity — 严重度等级
type Severity string

const (
	SevLow      Severity = "low"
	SevMedium   Severity = "medium"
	SevHigh     Severity = "high"
	SevCritical Severity = "critical"
)

// Confidence — 可信度(与 score 分离, 避免分数高=确定的误解)
type Confidence string

const (
	ConfLow    Confidence = "low"    // 弱信号, 单点命中
	ConfMedium Confidence = "medium" // 多点组合或一类确定性指标
	ConfHigh   Confidence = "high"   // 强信号 + 多源对账一致
)

// Subject — 被研判的对象, 可以是文件/进程/连接/持久化项/整机
type SubjectKind string

const (
	SubjFile        SubjectKind = "file"
	SubjProcess     SubjectKind = "process"
	SubjConnection  SubjectKind = "connection"
	SubjPersistence SubjectKind = "persistence"
	SubjHost        SubjectKind = "host"
	SubjAccount     SubjectKind = "account"
	SubjLogin       SubjectKind = "login"
)

// Finding — 一条研判结论
type Finding struct {
	ID string `json:"id"` // 稳定 ID(便于跨次比对)
	// Kind — 语义化稳定分类 (如 login-bf / proc-loginuid / file-suid)。
	// 这是规则集属性, 不是机器属性: 同一规则在任何机器/案件上产出同一 kind,
	// 严禁嵌入 host/路径/PID/时间等机器特征 — 跨包比对与 AI 消费只认 kind。
	// 命名约定: <域>-<规则名>, 全小写连字符 (域: proc/conn/pers/host/file/integ/acct/login/kmod)。
	Kind         string      `json:"kind"`
	Subject      SubjectKind `json:"subject"`
	Target       string      `json:"target"` // path/pid/inode 等
	Title        string      `json:"title"`
	Score        int         `json:"score"`
	Severity     Severity    `json:"severity"`
	Confidence   Confidence  `json:"confidence"`
	Evidence     []Evidence  `json:"evidence"`
	Suppressed   bool        `json:"suppressed,omitempty"`
	SuppressedBy string      `json:"suppressed_by,omitempty"`
	Tags         []string    `json:"tags,omitempty"`
	// 证据时间锚点 (RFC3339; 源自采集侧时间戳如 LoginEvent.TimeNs, 零采集成本)
	FirstSeen string `json:"first_seen,omitempty"`
	LastSeen  string `json:"last_seen,omitempty"`
}

// Evidence — 单条证据(指向证据包内某条原始数据)
type Evidence struct {
	Source  string `json:"source"`            // volatile.json / index.jsonl / deepscan.jsonl
	Locator string `json:"locator,omitempty"` // 路径/pid/inode/sha256
	Detail  string `json:"detail,omitempty"`
}

// Verdict — 整个证据包的研判结果(分析器最终产出 #1)
type Verdict struct {
	BundleDir   string    `json:"bundle_dir"`
	BundleHost  string    `json:"bundle_host"`
	BundlePhase string    `json:"bundle_phase"`
	BundleEnded string    `json:"bundle_ended"`
	AnalyzedUTC string    `json:"analyzed_utc"`
	IntegrityOK bool      `json:"integrity_ok"`
	RuleSetID   string    `json:"ruleset_id"` // 规则集版本, 便于"同包不同规则重跑"留痕
	Findings    []Finding `json:"findings"`
	Stats       Stats     `json:"stats"`
}

type Stats struct {
	TotalFindings   int            `json:"total_findings"`
	SuppressedCount int            `json:"suppressed_count"`
	BySeverity      map[string]int `json:"by_severity"`
	ByConfidence    map[string]int `json:"by_confidence"`
}

// severityFromScore — LinIR 风格阈值
func severityFromScore(s int) Severity {
	switch {
	case s >= 25:
		return SevCritical
	case s >= 15:
		return SevHigh
	case s >= 8:
		return SevMedium
	default:
		return SevLow
	}
}
