package index

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

// EntryTap — 让外部模块(如分诊评分器)旁路消费 L0 entry 流, 零额外扫盘
// 调用时机: 每条 FileEntry 落 writer 前
type EntryTap interface {
	OnEntry(e *FileEntry)
}

// RunQuick — collect --quick 入口: 仅 L0 全盘轻量索引
// 数据流: walker -> chan -> 多 writer 扇出 -> 文件
// 不读文件内容, 不污染 atime (Linux: AT_STATX_DONT_SYNC, 永不 open 文件)
//
// extraArtefacts: 调用方在 L0 之前已写出的 artefact 文件名 (相对 OutputDir)
// 会被一并算 SHA256 并写入 manifest, 实现 L2+L0 单一证据包
func RunQuick(opts *CollectOpts, extraArtefacts ...string) error {
	return RunQuickWithTap(opts, nil, extraArtefacts...)
}

// RunQuickWithTap — 同 RunQuick, 额外接受一个 tap, 用于分诊器接管 L0 entry 流
func RunQuickWithTap(opts *CollectOpts, tap EntryTap, extraArtefacts ...string) error {
	if opts.Target == "" {
		return fmt.Errorf("--target 不能为空")
	}
	if err := os.MkdirAll(opts.OutputDir, 0o700); err != nil {
		return fmt.Errorf("创建输出目录失败: %w", err)
	}

	startedAt := time.Now().UTC()

	// 准备 writer
	var efu *EFUWriter
	var jsonl *JSONLWriter
	var err error

	if !opts.NoEFU {
		efu, err = NewEFUWriter(filepath.Join(opts.OutputDir, "index.efu"), hostname())
		if err != nil {
			return fmt.Errorf("打开 efu 失败: %w", err)
		}
		defer efu.Close()
	}
	if !opts.NoJSONL {
		jsonl, err = NewJSONLWriter(filepath.Join(opts.OutputDir, "index.jsonl"))
		if err != nil {
			return fmt.Errorf("打开 jsonl 失败: %w", err)
		}
		defer jsonl.Close()
	}

	// 通道: walker 产, 单消费 goroutine 写两份
	ch := make(chan *FileEntry, 4096)
	doneCh := make(chan struct{})

	go func() {
		defer close(doneCh)
		for e := range ch {
			if tap != nil {
				tap.OnEntry(e)
			}
			if efu != nil {
				_ = efu.Write(e)
			}
			if jsonl != nil {
				_ = jsonl.Write(e)
			}
		}
	}()

	// 进度心跳 (stderr, quiet 时可关; 此处简单实现)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	progCh := make(chan struct{})
	go progressHeartbeat(ctx, opts.OutputDir, progCh)

	// 跑 walker (阻塞)
	walker := NewWalker(opts, ch)
	stats := walker.Walk(ctx)
	close(ch)
	<-doneCh
	close(progCh)

	endedAt := time.Now().UTC()
	elapsed := endedAt.Sub(startedAt)

	// 关闭 writer 拿到最终文件大小, 用于 manifest
	if efu != nil {
		_ = efu.Close()
		efu = nil
	}
	if jsonl != nil {
		_ = jsonl.Close()
		jsonl = nil
	}

	// 写 manifest (M0 证据包契约的核心: 逐项 SHA256, 可独立验真)
	mf := Manifest{
		Tool:        "strata",
		ToolVersion: "v0.0.1",
		Phase:       phaseLabel(opts.Quick, len(extraArtefacts) > 0),
		Target:      opts.Target,
		Host:        hostname(),
		StartedUTC:  startedAt.Format(time.RFC3339Nano),
		EndedUTC:    endedAt.Format(time.RFC3339Nano),
		ElapsedMs:   elapsed.Milliseconds(),
		Workers:     walker.workers,
		Excludes:    walker.excludes,
		XDev:        opts.XDev,
		Stats:       stats,
		GoVersion:   runtime.Version(),
		Artefacts:   nil,
	}
	for _, name := range append(extraArtefacts, "index.efu", "index.jsonl") {
		p := filepath.Join(opts.OutputDir, name)
		if fi, err := os.Stat(p); err == nil {
			sum, _ := sha256File(p)
			mf.Artefacts = append(mf.Artefacts, Artefact{Name: name, Size: fi.Size(), SHA256: sum})
		}
	}
	if err := writeManifest(filepath.Join(opts.OutputDir, "manifest.json"), &mf); err != nil {
		return fmt.Errorf("写 manifest 失败: %w", err)
	}

	// 总结
	fmt.Fprintln(os.Stderr, "─── L0 索引完成 ───")
	fmt.Fprintf(os.Stderr, "  目录:    %d\n", stats.Dirs)
	fmt.Fprintf(os.Stderr, "  文件:    %d  (元数据累计 size %s)\n", stats.Files, humanBytes(stats.BytesLogged))
	fmt.Fprintf(os.Stderr, "  软链:    %d\n", stats.Symlinks)
	fmt.Fprintf(os.Stderr, "  跳过:    %d\n", stats.Skipped)
	fmt.Fprintf(os.Stderr, "  错误:    %d\n", stats.Errors)
	fmt.Fprintf(os.Stderr, "  耗时:    %s\n", elapsed.Truncate(time.Millisecond))
	if total := stats.Dirs + stats.Files + stats.Symlinks + stats.Others; total > 0 && elapsed > 0 {
		fmt.Fprintf(os.Stderr, "  速率:    %.0f 项/秒\n", float64(total)/elapsed.Seconds())
	}
	fmt.Fprintf(os.Stderr, "  产物:    %s/\n", opts.OutputDir)
	return nil
}

// Manifest — 证据包契约 (M0 版, M3 升级为 Ed25519 整包签名)
type Manifest struct {
	Tool        string     `json:"tool"`
	ToolVersion string     `json:"tool_version"`
	Phase       string     `json:"phase"` // L0-quick / L2-volatile / L1-deepscan / full
	Target      string     `json:"target"`
	Host        string     `json:"host"`
	StartedUTC  string     `json:"started_utc"`
	EndedUTC    string     `json:"ended_utc"`
	ElapsedMs   int64      `json:"elapsed_ms"`
	Workers     int        `json:"workers"`
	Excludes    []string   `json:"excludes"`
	XDev        bool       `json:"xdev"`
	Stats       Stats      `json:"stats"`
	GoVersion   string     `json:"go_version"`
	Artefacts   []Artefact `json:"artefacts"`
}

type Artefact struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// AppendArtefacts — L1 完成后追写 manifest, 合并新 artefact 并更新 phase
// 返回最终 manifest 路径
func AppendArtefacts(outputDir string, newPhase string, names ...string) error {
	mfPath := filepath.Join(outputDir, "manifest.json")
	data, err := os.ReadFile(mfPath)
	if err != nil {
		return err
	}
	var mf Manifest
	if err := json.Unmarshal(data, &mf); err != nil {
		return err
	}
	if newPhase != "" {
		mf.Phase = newPhase
	}
	have := map[string]bool{}
	for _, a := range mf.Artefacts {
		have[a.Name] = true
	}
	for _, n := range names {
		if have[n] {
			continue
		}
		p := filepath.Join(outputDir, n)
		fi, err := os.Stat(p)
		if err != nil {
			continue
		}
		sum, _ := sha256File(p)
		mf.Artefacts = append(mf.Artefacts, Artefact{Name: n, Size: fi.Size(), SHA256: sum})
	}
	return writeManifest(mfPath, &mf)
}

func writeManifest(path string, mf *Manifest) error {
	data, err := json.MarshalIndent(mf, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o600)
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

func hostname() string {
	h, _ := os.Hostname()
	return h
}

func phaseLabel(quick, withL2 bool) string {
	switch {
	case quick:
		return "L0-quick"
	case withL2:
		return "L2+L0"
	default:
		return "L0"
	}
}

func humanBytes(n int64) string {
	const u = 1024
	if n < u {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(u), 0
	for n2 := n / u; n2 >= u; n2 /= u {
		div *= u
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

// 简单进度心跳 (每 2s 打一次写入字节)
func progressHeartbeat(ctx context.Context, dir string, stop <-chan struct{}) {
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-stop:
			return
		case <-t.C:
			var total int64
			for _, n := range []string{"index.efu", "index.jsonl"} {
				if fi, err := os.Stat(filepath.Join(dir, n)); err == nil {
					total += fi.Size()
				}
			}
			fmt.Fprintf(os.Stderr, "  [...] 已写 %s\n", humanBytes(total))
		}
	}
}
