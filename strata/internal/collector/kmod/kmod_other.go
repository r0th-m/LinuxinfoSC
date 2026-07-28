//go:build !linux

// 非 Linux stub: kmod 是 Linux 特定
package kmod

type Module struct {
	Name         string            `json:"name"`
	Size         uint64            `json:"size,omitempty"`
	RefCount     int               `json:"ref_count,omitempty"`
	Dependencies []string          `json:"dependencies,omitempty"`
	State        string            `json:"state,omitempty"`
	BaseAddr     string            `json:"base_addr,omitempty"`
	Sections     map[string]string `json:"sections,omitempty"`
	InitState    string            `json:"init_state,omitempty"`
	Taint        string            `json:"taint,omitempty"`
	SrcVersion   string            `json:"src_version,omitempty"`
	OnDiskPath   string            `json:"on_disk_path,omitempty"`
	OnDiskSHA256 string            `json:"on_disk_sha256,omitempty"`
	OnDiskFound  bool              `json:"on_disk_found"`
	PresentIn    []string          `json:"present_in"`
}

type Report struct {
	StartedUTC              string   `json:"started_utc"`
	EndedUTC                string   `json:"ended_utc"`
	KernelRel               string   `json:"kernel_release"`
	Modules                 []Module `json:"modules"`
	ProcOnly                []string `json:"only_in_proc,omitempty"`
	SysOnly                 []string `json:"only_in_sys,omitempty"`
	KsymOnly                []string `json:"only_in_kallsyms,omitempty"`
	SkippedRoot             bool     `json:"skipped_non_root,omitempty"`
	KallsymsHidden          bool     `json:"kallsyms_hidden,omitempty"`
	KernelModulesDirMissing bool     `json:"kernel_modules_dir_missing,omitempty"`
	Errors                  []string `json:"errors,omitempty"`
}

func Collect(outputDir string) (artefacts []string, err error) {
	return nil, nil
}

func PrintSummary(outputDir string) {}
