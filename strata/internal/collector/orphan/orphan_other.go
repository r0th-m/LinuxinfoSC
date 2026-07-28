//go:build !linux

// 非 Linux stub: orphan-exe 是 Linux 特定的 (/proc/PID/exe)
package orphan

// Entry / Report 类型 (供 analyzer 跨平台导入)
type Entry struct {
	PID        int    `json:"pid"`
	TGID       int    `json:"tgid,omitempty"`
	PPID       int    `json:"ppid,omitempty"`
	Comm       string `json:"comm,omitempty"`
	Cmdline    string `json:"cmdline,omitempty"`
	UID        int    `json:"uid"`
	GID        int    `json:"gid"`
	StartedISO string `json:"started_utc,omitempty"`
	OrigPath   string `json:"original_path"`
	SavedAs    string `json:"saved_as,omitempty"`
	SizeBytes  int64  `json:"size_bytes"`
	SHA256     string `json:"sha256,omitempty"`
	Truncated  bool   `json:"truncated,omitempty"`
	Err        string `json:"err,omitempty"`
}

type Report struct {
	StartedUTC  string   `json:"started_utc"`
	EndedUTC    string   `json:"ended_utc"`
	Scanned     int      `json:"processes_scanned"`
	OrphanCount int      `json:"orphan_count"`
	SavedCount  int      `json:"saved_count"`
	SkippedRoot bool     `json:"skipped_non_root,omitempty"`
	Entries     []Entry  `json:"entries"`
	Errors      []string `json:"errors,omitempty"`
}

// Collect — 非 Linux 平台 no-op (产物为 0)
func Collect(outputDir string) (artefacts []string, err error) {
	return nil, nil
}

func PrintSummary(outputDir string) {}
