// Package trust — 采集器 preflight 自检
// 回答"我运行的这个环境本身可信吗"
// 检查: LD_PRELOAD / /etc/ld.so.preload / 自身二进制 / 关键系统工具是否被劫持
package trust

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
)

type Severity int

const (
	SevInfo Severity = iota
	SevWarn
	SevCritical
)

func (s Severity) String() string {
	switch s {
	case SevCritical:
		return "CRITICAL"
	case SevWarn:
		return "WARN"
	default:
		return "INFO"
	}
}

type Finding struct {
	Check    string   `json:"check"`
	Severity Severity `json:"severity"`
	Message  string   `json:"message"`
	Evidence string   `json:"evidence,omitempty"`
}

type Report struct {
	Host       string    `json:"host"`
	OS         string    `json:"os"`
	Arch       string    `json:"arch"`
	UID        int       `json:"uid"`
	SelfPath   string    `json:"self_path"`
	SelfSHA256 string    `json:"self_sha256"`
	Findings   []Finding `json:"findings"`
}

func (r *Report) HasCritical() bool {
	for _, f := range r.Findings {
		if f.Severity == SevCritical {
			return true
		}
	}
	return false
}

func (r *Report) add(check string, sev Severity, msg, evidence string) {
	r.Findings = append(r.Findings, Finding{check, sev, msg, evidence})
}

// Run 执行全部自检
func Run() (*Report, error) {
	r := &Report{
		OS:   runtime.GOOS,
		Arch: runtime.GOARCH,
		UID:  os.Getuid(),
	}
	if h, err := os.Hostname(); err == nil {
		r.Host = h
	}
	if p, err := os.Executable(); err == nil {
		r.SelfPath = p
		if sum, err := sha256File(p); err == nil {
			r.SelfSHA256 = sum
		}
	}

	checkLDPreloadEnv(r)
	checkLDPreloadFile(r)
	checkDYLDEnv(r)
	checkPrivilege(r)

	return r, nil
}

func checkLDPreloadEnv(r *Report) {
	if v := os.Getenv("LD_PRELOAD"); v != "" {
		r.add("LD_PRELOAD env", SevCritical,
			"环境变量 LD_PRELOAD 非空 — 当前进程的库加载可能被劫持", v)
	} else {
		r.add("LD_PRELOAD env", SevInfo, "LD_PRELOAD 未设置", "")
	}
}

func checkLDPreloadFile(r *Report) {
	const p = "/etc/ld.so.preload"
	data, err := os.ReadFile(p)
	if err != nil {
		if os.IsNotExist(err) {
			r.add("ld.so.preload file", SevInfo, p+" 不存在 (正常)", "")
			return
		}
		r.add("ld.so.preload file", SevWarn, "读取失败: "+err.Error(), p)
		return
	}
	content := strings.TrimSpace(string(data))
	if content == "" {
		r.add("ld.so.preload file", SevInfo, p+" 为空 (正常)", "")
		return
	}
	r.add("ld.so.preload file", SevCritical,
		p+" 非空 — 系统级库加载被劫持嫌疑", content)
}

func checkDYLDEnv(r *Report) {
	if runtime.GOOS != "darwin" {
		return
	}
	for _, k := range []string{"DYLD_INSERT_LIBRARIES", "DYLD_FORCE_FLAT_NAMESPACE", "DYLD_LIBRARY_PATH"} {
		if v := os.Getenv(k); v != "" {
			r.add("DYLD env", SevCritical, k+" 非空", v)
		}
	}
}

func checkPrivilege(r *Report) {
	if os.Getuid() != 0 {
		r.add("privilege", SevWarn,
			"非 root 运行 — /proc 可见性、authorized_keys、shadow 等关键源将受限", fmt.Sprintf("uid=%d", os.Getuid()))
	} else {
		r.add("privilege", SevInfo, "root 运行", "uid=0")
	}
}

func sha256File(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// PrintHuman 人类可读输出
func (r *Report) PrintHuman(w io.Writer) {
	fmt.Fprintln(w, "═══ strata preflight ═══")
	fmt.Fprintf(w, "  host:     %s\n", r.Host)
	fmt.Fprintf(w, "  os/arch:  %s/%s\n", r.OS, r.Arch)
	fmt.Fprintf(w, "  uid:      %d\n", r.UID)
	fmt.Fprintf(w, "  self:     %s\n", r.SelfPath)
	fmt.Fprintf(w, "  sha256:   %s\n", r.SelfSHA256)
	fmt.Fprintln(w, "─── findings ───")
	for _, f := range r.Findings {
		marker := "  "
		switch f.Severity {
		case SevCritical:
			marker = "✗ "
		case SevWarn:
			marker = "! "
		case SevInfo:
			marker = "✓ "
		}
		fmt.Fprintf(w, "%s[%s] %-22s %s", marker, f.Severity, f.Check, f.Message)
		if f.Evidence != "" {
			fmt.Fprintf(w, "  (%s)", f.Evidence)
		}
		fmt.Fprintln(w)
	}
}
