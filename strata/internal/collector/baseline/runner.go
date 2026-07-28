package baseline

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"strata/internal/collector/chainlog"
)

// Collect — L1 完整性基线对比入口, 写出 baseline.json。dirs 空则用 DefaultDirs。
func Collect(outputDir string, dirs []string) (artefacts []string, err error) {
	r := CollectFrom("/", dirs)
	r.StartedUTC = time.Now().UTC().Format(time.RFC3339Nano)
	if h, e := os.Hostname(); e == nil {
		r.Host = h
	}
	r.EndedUTC = time.Now().UTC().Format(time.RFC3339Nano)

	// 模块错误汇总进统一日志 (含"未识别包管理器"类常态缺口, RecordAuto 自动分级)
	for _, e := range r.Errors {
		chainlog.RecordAuto("BASELINE", e)
	}

	path := filepath.Join(outputDir, "baseline.json")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, fmt.Errorf("打开 baseline.json: %w", err)
	}
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	if err := enc.Encode(r); err != nil {
		f.Close()
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	return []string{"baseline.json"}, nil
}

func PrintSummary(outputDir string) {
	r, err := load(outputDir)
	if err != nil {
		return
	}
	fmt.Fprintln(os.Stderr, "─── L1 完整性基线对比完成 ───")
	fmt.Fprintf(os.Stderr, "  包系统:      %s   校验文件: %d\n", r.PkgSystem, r.Checked)
	fmt.Fprintf(os.Stderr, "  篡改:        %d   丢失: %d   /dev 异常: %d\n",
		len(r.Tampered), len(r.Missing), len(r.DevAnomalies))
}

func WriteReadable(outputDir string) error {
	r, err := load(outputDir)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(outputDir, "07-integrity.txt"), []byte(RenderReadable(r)), 0o600)
}

// RenderReadable — 渲染完整性可读视图 (供 strata export 复用)
func RenderReadable(r *Report) string {
	var b strings.Builder
	fmt.Fprintln(&b, "===== 完整性基线对比 =====")
	fmt.Fprintf(&b, "主机: %s    采集: %s\n", r.Host, r.EndedUTC)
	fmt.Fprintf(&b, "包系统: %s    校验: %d 个文件 (%s)\n\n",
		r.PkgSystem, r.Checked, strings.Join(r.CheckedDirs, " "))

	fmt.Fprintln(&b, "----- 篡改文件 (与包基线 md5 不符, 疑似 rootkit 替换) -----")
	if len(r.Tampered) == 0 {
		fmt.Fprintln(&b, "✅ 未发现篡改")
	} else {
		for _, t := range r.Tampered {
			fmt.Fprintf(&b, "⚠ %s\n   期望 %s\n   实际 %s\n", t.Path, t.ExpectedMD5, t.ActualMD5)
		}
	}

	if len(r.Missing) > 0 {
		fmt.Fprintln(&b, "\n----- 丢失文件 (基线声明但不存在) -----")
		for _, p := range r.Missing {
			fmt.Fprintln(&b, "  "+p)
		}
	}

	if len(r.DevAnomalies) > 0 {
		fmt.Fprintln(&b, "\n----- /dev 异常文件 (普通文件, rootkit 常藏) -----")
		for _, p := range r.DevAnomalies {
			fmt.Fprintln(&b, "⚠ "+p)
		}
	}

	if len(r.Errors) > 0 {
		fmt.Fprintln(&b, "\n----- 说明 -----")
		for _, e := range r.Errors {
			fmt.Fprintln(&b, "  - "+e)
		}
	}
	return b.String()
}

func load(outputDir string) (*Report, error) {
	data, err := os.ReadFile(filepath.Join(outputDir, "baseline.json"))
	if err != nil {
		return nil, err
	}
	r := &Report{}
	if err := json.Unmarshal(data, r); err != nil {
		return nil, err
	}
	return r, nil
}
