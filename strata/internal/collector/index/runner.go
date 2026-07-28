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
	"strings"
	"time"

	"strata/internal/collector/chainlog"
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
	tzName, tzOff := tzAnchor(startedAt)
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
		Timezone:    tzName,
		TzOffset:    tzOff,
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
// additive 纪律: 只加字段不改语义, 老证据包用新 loader、新证据包用老 loader 都可解析
// (encoding/json 未知字段忽略 / 缺失字段零值)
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
	// 时区锚点 (监管链 ①): UTC 时间窗之外的本地时区参照, 给分析端换算本地时间线用
	Timezone   string `json:"timezone"`   // IANA 名 (/etc/timezone → /etc/localtime 软链 → time.Local)
	TzOffset   int    `json:"tz_offset"`  // 采集时刻本地相对 UTC 偏移 (秒, 东正西负)
	Footprint  *Footprint `json:"footprint,omitempty"` // 采集足迹 (监管链 ③), collect 末尾 FinalizeChainLog 写入
}

// Footprint — 采集足迹 (监管链 ③): 行为级, 不逐命令 (Strata 零外部命令调用)
type Footprint struct {
	ModulesEnabled []string          `json:"modules_enabled"`        // 实际跑了的模块
	ModulesSkipped []string          `json:"modules_skipped"`        // 被 --quick / --no-* 跳过的模块
	Degradations   []string          `json:"degradations,omitempty"` // 关键降级事件 (同 _COLLECT_ERRORS.log 的 MISS 流)
	Preflight      *PreflightSummary `json:"preflight,omitempty"`
}

// PreflightSummary — preflight (trust.Run) 结果摘要: findings 按级别计数
type PreflightSummary struct {
	Ran      bool `json:"ran"` // --force 跳过 preflight 时为 false
	Critical int  `json:"critical"`
	Warn     int  `json:"warn"`
	Info     int  `json:"info"`
}

// FootprintFromOpts — 按 collect 参数推导模块启用/跳过清单
func FootprintFromOpts(opts *CollectOpts, pf *PreflightSummary) *Footprint {
	fp := &Footprint{Preflight: pf}
	// (模块名, 是否被跳过) — L0 index 永远跑
	steps := []struct {
		name    string
		skipped bool
	}{
		{"volatile", opts.Quick},
		{"orphan-exe", opts.Quick || opts.NoOrphanExe},
		{"kmod", opts.Quick || opts.NoKmod},
		{"accounts", opts.Quick || opts.NoAccounts},
		{"loginhist", opts.Quick || opts.NoLoginHist},
		{"baseline", opts.Quick || opts.NoBaseline},
		{"index", false},
		{"deepscan", opts.Quick || opts.NoDeepScan},
	}
	for _, s := range steps {
		if s.skipped {
			fp.ModulesSkipped = append(fp.ModulesSkipped, s.name)
		} else {
			fp.ModulesEnabled = append(fp.ModulesEnabled, s.name)
		}
	}
	return fp
}

// tzAnchor — 时区锚点: IANA 名 + 采集时刻本地偏移秒
// 名称来源优先级: /etc/timezone (Debian 系) → /etc/localtime 软链指向的 zoneinfo 路径
// (RHEL/SUSE/Arch 系) → time.Local 的名称; 偏移始终取 time.Local 实际生效值
func tzAnchor(now time.Time) (name string, offsetSec int) {
	if data, err := os.ReadFile("/etc/timezone"); err == nil {
		name = strings.TrimSpace(string(data))
	}
	if name == "" {
		if tgt, err := os.Readlink("/etc/localtime"); err == nil {
			if i := strings.Index(tgt, "zoneinfo/"); i >= 0 {
				name = tgt[i+len("zoneinfo/"):]
			}
		}
	}
	if name == "" {
		name = time.Local.String()
	}
	_, offsetSec = now.In(time.Local).Zone()
	return name, offsetSec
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

// FinalizeChainLog — collect 末尾收尾 (监管链 ②③):
//  1. 落盘 _COLLECT_ERRORS.log (chainlog 全部事件, 含 MISS 降级流)
//  2. 把 footprint (含 MISS 降级摘要) 写入 manifest
//  3. 把日志文件纳入 manifest artefacts (SHA256 固证, 签名随之覆盖)
//
// manifest 不存在时 (L0 失败的硬退出路径) 仍尽力写日志, 只跳过 manifest 更新。
func FinalizeChainLog(outputDir string, fp *Footprint) error {
	logName, err := chainlog.WriteFile(outputDir)
	if err != nil {
		return err
	}
	mfPath := filepath.Join(outputDir, "manifest.json")
	data, err := os.ReadFile(mfPath)
	if err != nil {
		return fmt.Errorf("读 manifest (日志已落盘 %s): %w", logName, err)
	}
	var mf Manifest
	if err := json.Unmarshal(data, &mf); err != nil {
		return err
	}
	if fp != nil {
		fp.Degradations = chainlog.MissSummaries()
		mf.Footprint = fp
	}
	have := map[string]bool{}
	for _, a := range mf.Artefacts {
		have[a.Name] = true
	}
	if !have[logName] {
		p := filepath.Join(outputDir, logName)
		if fi, err := os.Stat(p); err == nil {
			sum, _ := sha256File(p)
			mf.Artefacts = append(mf.Artefacts, Artefact{Name: logName, Size: fi.Size(), SHA256: sum})
		}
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
