//go:build linux

// strata trace 子命令的主入口 (Linux only)
//
// 职责:
//   1. 校验环境: 内核 ≥5.8 / 当前用户有 CAP_PERFMON 或 root / bytecode 已编译
//   2. 加载所选 BPF 程序 (exec / net / both)
//   3. attach tracepoint
//   4. 起 ringbuf 消费 loop, 边写 trace.jsonl 边维护统计
//   5. duration 到 / 收到 SIGINT → 优雅停: detach + close + flush
//
// 输出:
//   evidence-dir/trace.jsonl
//   evidence-dir/trace_meta.json   (规则集/时间窗/事件计数)
//   并入 manifest.json
package ebpf

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"strata/internal/collector/ebpf/bytecode"
)

// RunOpts — strata trace 子命令选项
type RunOpts struct {
	OutputDir string        // 输出目录 (与 collect 的证据包同目录)
	Duration  time.Duration // 0 = 直到 SIGINT
	Events    []string      // 启用的事件类型: "exec" / "net" / "all"
	Quiet     bool          // 不打印每事件人类可读行
	MaxEvents int           // 0 = 无限
}

// RunReport — trace 跑完的统计
type RunReport struct {
	StartedUTC string         `json:"started_utc"`
	EndedUTC   string         `json:"ended_utc"`
	Duration   string         `json:"duration"`
	Events     []string       `json:"events_enabled"`
	Counts     map[string]int `json:"counts"`         // by event type
	TotalBytes int            `json:"total_bytes_jsonl"`
	Errors     []string       `json:"errors,omitempty"`
}

// Run — 主入口
func Run(opts *RunOpts) (*RunReport, error) {
	if err := preflight(); err != nil {
		return nil, err
	}
	if !bytecode.HaveBytecode() {
		return nil, fmt.Errorf("BPF bytecode 未编译: 跑 `cd bpf && make` 生成 .bpf.o 再 go build")
	}

	enabled := normalizeEvents(opts.Events)
	if len(enabled) == 0 {
		return nil, fmt.Errorf("未指定事件类型 (--events exec / net / all)")
	}

	if err := os.MkdirAll(opts.OutputDir, 0o700); err != nil {
		return nil, err
	}
	outPath := filepath.Join(opts.OutputDir, "trace.jsonl")
	out, err := os.OpenFile(outPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, fmt.Errorf("打开 trace.jsonl: %w", err)
	}
	bw := bufio.NewWriterSize(out, 64*1024)

	// 加载所有启用的 collection
	cols := []*Collection{}
	defer func() {
		for _, c := range cols {
			c.Close()
		}
	}()
	for _, name := range enabled {
		data, err := bytecode.Load(name)
		if err != nil {
			return nil, err
		}
		col, err := LoadAndAttachAll(data)
		if err != nil {
			return nil, fmt.Errorf("加载 %s: %w", name, err)
		}
		fmt.Fprintf(os.Stderr, "  ✓ %s 加载, maps=%d progs=%d\n", name, len(col.Maps), len(col.Progs))
		cols = append(cols, col)
	}

	// 每个 col 起一个消费 goroutine
	bootEpoch, _ := readBootEpoch() // 失败 → 时间戳是 monotonic; 不致命
	report := &RunReport{
		StartedUTC: time.Now().UTC().Format(time.RFC3339Nano),
		Events:     enabled,
		Counts:     map[string]int{},
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if opts.Duration > 0 {
		go func() {
			time.Sleep(opts.Duration)
			cancel()
		}()
	}
	// SIGINT 优雅停
	sigC := make(chan os.Signal, 1)
	signal.Notify(sigC, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		select {
		case <-sigC:
			fmt.Fprintln(os.Stderr, "\n[trace] 收到信号, 优雅停止...")
			cancel()
		case <-ctx.Done():
		}
	}()

	var wg sync.WaitGroup
	var mu sync.Mutex     // 保护 bw + counts
	var firstErr error

	for ci, col := range cols {
		mapFD, err := col.MapFD("events")
		if err != nil {
			return nil, fmt.Errorf("col[%d] 找 events map: %w", ci, err)
		}
		// 找 max_entries
		var maxE int
		for _, m := range col.Maps {
			if m.Name == "events" {
				maxE = int(m.Def.MaxEntries)
				break
			}
		}
		rb, err := NewRingbuf(mapFD, maxE)
		if err != nil {
			return nil, fmt.Errorf("col[%d] ringbuf: %w", ci, err)
		}

		wg.Add(1)
		go func(rb *Ringbuf) {
			defer wg.Done()
			defer rb.Close()
			for {
				select {
				case <-ctx.Done():
					// 最后一次 drain (timeout=0 立即返回)
					rb.Poll(0, func(raw []byte) bool {
						handleRec(raw, bootEpoch, bw, &mu, report, opts)
						return true
					})
					return
				default:
				}
				_, err := rb.Poll(200, func(raw []byte) bool {
					return handleRec(raw, bootEpoch, bw, &mu, report, opts)
				})
				if err != nil {
					mu.Lock()
					if firstErr == nil {
						firstErr = err
					}
					report.Errors = append(report.Errors, err.Error())
					mu.Unlock()
				}
			}
		}(rb)
	}

	wg.Wait()
	signal.Stop(sigC)

	mu.Lock()
	bw.Flush()
	mu.Unlock()
	out.Close()

	if st, err := os.Stat(outPath); err == nil {
		report.TotalBytes = int(st.Size())
	}
	report.EndedUTC = time.Now().UTC().Format(time.RFC3339Nano)
	report.Duration = time.Since(parseRFC3339(report.StartedUTC)).Truncate(time.Millisecond).String()

	// 写 meta
	if err := writeJSON(filepath.Join(opts.OutputDir, "trace_meta.json"), report); err != nil {
		return report, err
	}
	return report, firstErr
}

// handleRec — 单条 ringbuf 记录派发
func handleRec(raw []byte, bootEpoch int64, bw io.Writer, mu *sync.Mutex,
	rep *RunReport, opts *RunOpts) bool {
	if len(raw) == 0 {
		return true
	}
	var ev *Event
	var err error
	switch raw[0] {
	case EvtExec:
		ev, err = ParseExecEvent(raw, bootEpoch)
	case EvtNet:
		ev, err = ParseNetEvent(raw, bootEpoch)
	default:
		mu.Lock()
		rep.Errors = append(rep.Errors, fmt.Sprintf("未知事件 tag=%d size=%d", raw[0], len(raw)))
		mu.Unlock()
		return true
	}
	if err != nil {
		mu.Lock()
		rep.Errors = append(rep.Errors, err.Error())
		mu.Unlock()
		return true
	}
	if !opts.Quiet {
		fmt.Fprintln(os.Stderr, ev.Pretty())
	}
	line, jerr := json.Marshal(ev)
	if jerr != nil {
		return true
	}
	mu.Lock()
	defer mu.Unlock()
	bw.Write(line)
	bw.Write([]byte("\n"))
	rep.Counts[ev.Type]++
	if opts.MaxEvents > 0 {
		total := 0
		for _, c := range rep.Counts {
			total += c
		}
		if total >= opts.MaxEvents {
			return false
		}
	}
	return true
}

// ─── 环境校验 ───

func preflight() error {
	// 内核 ≥5.8 校验
	var u unix.Utsname
	if err := unix.Uname(&u); err == nil {
		rel := cstrFromBytes(u.Release[:])
		if maj, min := parseKernelVer(rel); maj > 0 {
			if maj < 5 || (maj == 5 && min < 8) {
				return fmt.Errorf("内核 %d.%d <5.8, BPF ringbuf 不可用", maj, min)
			}
		}
	}
	// 权限校验: 必须能读 /sys/kernel/tracing/events/...
	if !haveTracingFS() {
		return fmt.Errorf("无 tracefs 读权限 (须 root 或 CAP_PERFMON; 试 sudo strata trace ...)")
	}
	return nil
}

func haveTracingFS() bool {
	for _, root := range []string{"/sys/kernel/tracing", "/sys/kernel/debug/tracing"} {
		if _, err := os.Stat(filepath.Join(root, "events/syscalls/sys_enter_execve/id")); err == nil {
			return true
		}
	}
	return false
}

func cstrFromBytes(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}

func parseKernelVer(s string) (maj, min int) {
	// "6.18.25-x64v3-xanmod1" → 6, 18
	parts := splitN(s, '.', 3)
	if len(parts) < 2 {
		return 0, 0
	}
	maj = atoiSafe(parts[0])
	min = atoiSafe(parts[1])
	return
}

func splitN(s string, sep byte, n int) []string {
	var out []string
	start := 0
	for i := 0; i < len(s) && len(out) < n-1; i++ {
		if s[i] == sep {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	out = append(out, s[start:])
	return out
}

func atoiSafe(s string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			break
		}
		n = n*10 + int(s[i]-'0')
	}
	return n
}

// ─── boot epoch 校准 (ktime_get_ns -> wall clock) ───

func readBootEpoch() (int64, error) {
	data, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0, err
	}
	for _, line := range splitLines(string(data)) {
		if hasPrefix(line, "btime ") {
			return int64(atoiSafe(line[len("btime "):])), nil
		}
	}
	return 0, fmt.Errorf("没找到 btime")
}

func splitLines(s string) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	if start < len(s) {
		out = append(out, s[start:])
	}
	return out
}

func hasPrefix(s, p string) bool {
	return len(s) >= len(p) && s[:len(p)] == p
}

// ─── helpers ───

func normalizeEvents(in []string) []string {
	want := map[string]bool{}
	for _, e := range in {
		switch e {
		case "all":
			want["exec"] = true
			want["net"] = true
		case "exec", "net":
			want[e] = true
		}
	}
	out := []string{}
	if want["exec"] {
		out = append(out, "exec")
	}
	if want["net"] {
		out = append(out, "net")
	}
	return out
}

func writeJSON(path string, v interface{}) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func parseRFC3339(s string) time.Time {
	t, _ := time.Parse(time.RFC3339Nano, s)
	return t
}
