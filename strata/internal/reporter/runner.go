package reporter

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"strata/internal/analyzer/verdict"
)

// Opts — report 子命令选项
type Opts struct {
	VerdictPath string // 显式给 verdict.json 路径
	BundleDir   string // 或给证据包目录, 自动找 verdict.json/timeline.jsonl
	OutputDir   string
	Format      string // json / html / pdf / all
}

func ParseFlags(args []string) *Opts {
	fs := flag.NewFlagSet("report", flag.ExitOnError)
	o := &Opts{}
	fs.StringVar(&o.VerdictPath, "verdict", "", "verdict.json 路径 (与 bundle 二选一)")
	fs.StringVar(&o.OutputDir, "output", "", "报告输出目录(默认与 verdict 同目录)")
	fs.StringVar(&o.Format, "format", "all", "报告格式: json / html / pdf / md / all (all=四件套)")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "用法: strata report [参数] <verdict.json 或 evidence-dir>")
		fs.PrintDefaults()
	}
	_ = fs.Parse(args)
	if fs.NArg() == 1 {
		arg := fs.Arg(0)
		if fi, err := os.Stat(arg); err == nil && fi.IsDir() {
			o.BundleDir = arg
		} else {
			o.VerdictPath = arg
		}
	}
	if o.VerdictPath == "" && o.BundleDir == "" {
		fmt.Fprintln(os.Stderr, "错误: 须指定 verdict.json 或证据包目录")
		fs.Usage()
		os.Exit(2)
	}
	return o
}

// Run — 主入口
func Run(opts *Opts) error {
	// 解析输入
	vPath := opts.VerdictPath
	tlPath := ""
	if opts.BundleDir != "" {
		vPath = filepath.Join(opts.BundleDir, "verdict.json")
		tlPath = filepath.Join(opts.BundleDir, "timeline.jsonl")
		if _, err := os.Stat(tlPath); err != nil {
			tlPath = ""
		}
	}
	if opts.OutputDir == "" {
		opts.OutputDir = filepath.Dir(vPath)
	}
	if err := os.MkdirAll(opts.OutputDir, 0o700); err != nil {
		return err
	}

	v, err := loadVerdict(vPath)
	if err != nil {
		return fmt.Errorf("加载 verdict: %w", err)
	}
	tl, err := loadTimeline(tlPath)
	if err != nil {
		return fmt.Errorf("加载 timeline: %w", err)
	}
	view := BuildView(v, tl)

	// 支持单格式 / 逗号分隔多格式 / "all" 关键字
	formats, err := parseFormats(opts.Format)
	if err != nil {
		return err
	}

	written := []string{}
	for _, f := range formats {
		path := filepath.Join(opts.OutputDir, "report."+f)
		var err error
		switch f {
		case "json":
			err = WriteJSON(view, path)
		case "html":
			err = WriteHTML(view, path)
		case "pdf":
			err = WritePDF(view, path)
		case "md":
			err = WriteMarkdown(view, path)
		}
		if err != nil {
			return fmt.Errorf("写 %s: %w", f, err)
		}
		written = append(written, path)
	}

	fmt.Fprintln(os.Stderr, "─── 报告生成完成 ───")
	for _, p := range written {
		if fi, err := os.Stat(p); err == nil {
			fmt.Fprintf(os.Stderr, "  ✓ %s  (%d bytes)\n", p, fi.Size())
		}
	}
	return nil
}

func loadVerdict(path string) (*verdict.Verdict, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	v := &verdict.Verdict{}
	if err := json.Unmarshal(data, v); err != nil {
		return nil, err
	}
	return v, nil
}

func loadTimeline(path string) ([]TimelineRow, error) {
	if path == "" {
		return nil, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4<<20)
	var rows []TimelineRow
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var e struct {
			Time    string `json:"time"`
			Source  string `json:"source"`
			Subject string `json:"subject"`
			Target  string `json:"target"`
			Detail  string `json:"detail"`
		}
		if err := json.Unmarshal(line, &e); err != nil {
			continue
		}
		rows = append(rows, TimelineRow{
			Time: e.Time, Source: e.Source, Subject: e.Subject, Target: e.Target, Detail: e.Detail,
		})
	}
	return rows, sc.Err()
}

// parseFormats — 解析 --format 参数
// 支持: "all" / 单个 "md" / 逗号分隔 "html,md" / "json,html,pdf,md"
// all = 全四件套 (json/html/pdf/md)
func parseFormats(in string) ([]string, error) {
	if in == "all" {
		return []string{"json", "html", "pdf", "md"}, nil
	}
	var out []string
	seen := map[string]bool{}
	for _, p := range strings.Split(in, ",") {
		p = strings.TrimSpace(p)
		switch p {
		case "json", "html", "pdf", "md":
			if !seen[p] {
				out = append(out, p)
				seen[p] = true
			}
		case "":
			// ignore
		default:
			return nil, fmt.Errorf("未知格式 %q (允许 json/html/pdf/md/all 或逗号组合)", p)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("没有有效格式: %q", in)
	}
	return out, nil
}

// 给 PDF 用 — 把含 CJK 的字符串降级为 ASCII(其余位置直接保留)
func ASCIIDowngrade(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r < 128 {
			b.WriteRune(r)
		} else {
			b.WriteByte('?')
		}
	}
	return b.String()
}
