package deepscan

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"strata/internal/collector/chainlog"
	"strata/internal/collector/triage"
)

// FileFinding — L1 单文件深采结果
type FileFinding struct {
	Path        string      `json:"path"`
	Size        int64       `json:"size"`
	TriageScore int         `json:"triage_score"`
	Reasons     []string    `json:"triage_reasons"`
	Hashes      FileHashes  `json:"hashes,omitempty"`
	YaraHits    []YaraMatch `json:"yara,omitempty"`
	Truncated   bool        `json:"truncated,omitempty"` // 文件 > maxFileBytes, 仅哈希前缀
	Err         string      `json:"err,omitempty"`
	DurationMs  int64       `json:"duration_ms"`
}

// Stats — runner 统计
type Stats struct {
	HitsTotal   int
	Hashed      int64
	YaraHit     int64
	Errors      int64
	BytesRead   int64
	StartedUTC  string
	EndedUTC    string
	ElapsedMs   int64
	YaraRules   int
	YaraEnabled bool
}

// Opts — L1 runner 选项
type Opts struct {
	OutputDir    string
	Workers      int
	MaxFileBytes int64
	YaraRulesDir string // 为空则不跑 YARA
}

// Run — 对 triage 命中清单做 L1 深采
// 返回写出的 artefact 文件名(供 manifest 计算 sha256)
func Run(hits []triage.Hit, opts Opts) ([]string, Stats, error) {
	startedAt := time.Now().UTC()
	stats := Stats{
		HitsTotal:  len(hits),
		StartedUTC: startedAt.Format(time.RFC3339Nano),
	}
	if len(hits) == 0 {
		stats.EndedUTC = time.Now().UTC().Format(time.RFC3339Nano)
		stats.ElapsedMs = time.Since(startedAt).Milliseconds()
		// 仍写一个空 manifest 项, 让分析器知道 L1 跑过
		if err := writeEmptyManifest(opts.OutputDir, stats); err != nil {
			return nil, stats, err
		}
		return []string{"deepscan.jsonl"}, stats, nil
	}
	workers := opts.Workers
	if workers <= 0 {
		workers = runtime.NumCPU()
	}

	// 可选 YARA 引擎
	var engine *YaraEngine
	if opts.YaraRulesDir != "" {
		e, err := LoadRulesDir(opts.YaraRulesDir)
		if err != nil {
			return nil, stats, fmt.Errorf("加载 YARA 规则: %w", err)
		}
		engine = e
		stats.YaraRules = engine.RuleCount()
		stats.YaraEnabled = engine.RuleCount() > 0
	}

	outPath := filepath.Join(opts.OutputDir, "deepscan.jsonl")
	f, err := os.OpenFile(outPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, stats, err
	}
	bw := bufio.NewWriterSize(f, 256<<10)
	enc := json.NewEncoder(bw)
	enc.SetEscapeHTML(false)
	var writeMu sync.Mutex

	// pipeline
	jobs := make(chan triage.Hit, workers*8)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for h := range jobs {
				fnd := processOne(h, engine, opts.MaxFileBytes)
				if fnd.Err != "" {
					atomic.AddInt64(&stats.Errors, 1)
				}
				if fnd.Hashes.Bytes > 0 {
					atomic.AddInt64(&stats.Hashed, 1)
					atomic.AddInt64(&stats.BytesRead, fnd.Hashes.Bytes)
				}
				if len(fnd.YaraHits) > 0 {
					atomic.AddInt64(&stats.YaraHit, 1)
				}
				writeMu.Lock()
				_ = enc.Encode(fnd)
				writeMu.Unlock()
			}
		}()
	}
	for _, h := range hits {
		jobs <- h
	}
	close(jobs)
	wg.Wait()

	_ = bw.Flush()
	if err := f.Close(); err != nil {
		return nil, stats, err
	}

	stats.EndedUTC = time.Now().UTC().Format(time.RFC3339Nano)
	stats.ElapsedMs = time.Since(startedAt).Milliseconds()

	// 单文件失败明细在 deepscan.jsonl 的 err 字段; 统一日志只记聚合计数, 防刷屏
	if stats.Errors > 0 {
		chainlog.Record("DEEPSCAN", chainlog.Fail,
			fmt.Sprintf("%d 个文件深采失败 (明细见 deepscan.jsonl 的 err 字段)", stats.Errors))
	}

	if err := writeStatsManifest(opts.OutputDir, stats); err != nil {
		return nil, stats, err
	}
	return []string{"deepscan.jsonl", "deepscan_meta.json"}, stats, nil
}

func processOne(h triage.Hit, engine *YaraEngine, maxBytes int64) FileFinding {
	t0 := time.Now()
	fnd := FileFinding{
		Path:        h.Path,
		Size:        h.Size,
		TriageScore: h.Score,
		Reasons:     h.Reasons,
	}
	defer func() { fnd.DurationMs = time.Since(t0).Milliseconds() }()

	f, err := openReadNoAtime(h.Path)
	if err != nil {
		fnd.Err = "open: " + err.Error()
		return fnd
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		fnd.Err = "stat: " + err.Error()
		return fnd
	}
	if !fi.Mode().IsRegular() {
		fnd.Err = "非普通文件, 跳过"
		return fnd
	}

	// 哈希 + (可选)YARA 共享一次 I/O
	var src io.Reader = f
	if maxBytes > 0 && fi.Size() > maxBytes {
		src = io.LimitReader(f, maxBytes)
		fnd.Truncated = true
	}
	// 把数据读入 buffer 才能既哈希又 YARA — 用 size 上限避免爆内存
	const memBuf = 64 << 20 // 64 MiB 内存阈值, 大于此走两遍 I/O(只哈希, 跳 YARA)
	if fi.Size() <= memBuf || engine == nil {
		data, err := io.ReadAll(src)
		if err != nil {
			fnd.Err = "read: " + err.Error()
			return fnd
		}
		h := hashBytes(data)
		fnd.Hashes = h
		if engine != nil && len(data) > 0 {
			fnd.YaraHits = engine.ScanBytes(data)
		}
	} else {
		// 大文件: 只哈希, 跳过 YARA (M5 升级流式 YARA)
		hashes, err := hashReader(src, 0)
		if err != nil {
			fnd.Err = "hash: " + err.Error()
			return fnd
		}
		fnd.Hashes = hashes
	}
	return fnd
}

func hashBytes(data []byte) FileHashes {
	r := bytesReader(data)
	h, _ := hashReader(r, 0)
	return h
}

// 小工具: 避免引 bytes.Reader 的开销重复声明
func bytesReader(b []byte) io.Reader {
	return &sliceReader{b: b}
}

type sliceReader struct {
	b []byte
	i int
}

func (s *sliceReader) Read(p []byte) (int, error) {
	if s.i >= len(s.b) {
		return 0, io.EOF
	}
	n := copy(p, s.b[s.i:])
	s.i += n
	return n, nil
}

// ─── manifest helpers ───

func writeStatsManifest(outputDir string, st Stats) error {
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(outputDir, "deepscan_meta.json"), append(data, '\n'), 0o600)
}

func writeEmptyManifest(outputDir string, st Stats) error {
	// 也写一个空 jsonl 占位
	_ = os.WriteFile(filepath.Join(outputDir, "deepscan.jsonl"), []byte{}, 0o600)
	return writeStatsManifest(outputDir, st)
}

// PrintSummary
func PrintSummary(st Stats) {
	fmt.Fprintln(os.Stderr, "─── L1 选择性深采完成 ───")
	fmt.Fprintf(os.Stderr, "  可疑命中:    %d\n", st.HitsTotal)
	fmt.Fprintf(os.Stderr, "  已哈希:      %d  (读 %s)\n", st.Hashed, humanBytes(st.BytesRead))
	if st.YaraEnabled {
		fmt.Fprintf(os.Stderr, "  YARA 规则:   %d  命中文件: %d\n", st.YaraRules, st.YaraHit)
	} else {
		fmt.Fprintln(os.Stderr, "  YARA:        未启用 (用 --yara-rules <dir> 启用)")
	}
	if st.Errors > 0 {
		fmt.Fprintf(os.Stderr, "  错误:        %d\n", st.Errors)
	}
	fmt.Fprintf(os.Stderr, "  耗时:        %dms\n", st.ElapsedMs)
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
