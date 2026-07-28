// Package chainlog — 采集期统一错误/降级事件总线 (监管链三件套之 ②)
//
// 背景: 各采集模块本有 errors[] 累积, 但散在各自 JSON 里, 且若干"预期降级"
// (statx→lstat / O_NOATIME EPERM / shadow 不可读 / btmp 不可读) 此前完全静默。
// 本包提供进程内事件总线: 模块在事件源头 Record/Note, collect 末尾统一落盘
// _COLLECT_ERRORS.log, 并由 caller 把它纳入 manifest 哈希固证。
//
// 级别语义:
//
//	MISS — 常态缺口/预期降级 (非 root 权限不够、老内核无 statx、源文件本就不存在)
//	FAIL — 真失败 (该读到却没读到、解析错误、写入失败)
//
// 热路径降级 (逐文件 statx 回退 / O_NOATIME EPERM) 用 Note 按 key 去重,
// 避免全盘扫描时刷出几十万行。
package chainlog

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// 级别 (落盘字面量, 与分析端契约对齐)
const (
	Miss = "MISS"
	Fail = "FAIL"
)

// LogName — 统一错误日志文件名 (下划线开头, 与数据 artefact 视觉区分)
const LogName = "_COLLECT_ERRORS.log"

// Event — 一条采集期事件
type Event struct {
	TS     time.Time
	Module string // 模块标签: INDEX / VOLATILE / ACCOUNTS / ...
	Level  string // MISS / FAIL
	Msg    string
	Count  int // Note 去重累计: 同一 key 命中次数 (>1 时落盘追加 "×N")
}

var (
	mu     sync.Mutex
	events []Event
	noted  = map[string]int{} // Note key -> events 下标
)

// Record — 追加一条独立事件 (每次都记, 不去重)
func Record(module, level, msg string) {
	mu.Lock()
	defer mu.Unlock()
	events = append(events, Event{TS: time.Now().UTC(), Module: module, Level: level, Msg: msg, Count: 1})
}

// Note — 幂等事件: 同一 key 只留一行, 重复命中只累加计数。
// 用于热路径降级 (statx 逐文件回退 / O_NOATIME 逐文件 EPERM), 防刷屏。
func Note(key, module, level, msg string) {
	mu.Lock()
	defer mu.Unlock()
	if i, ok := noted[key]; ok {
		events[i].Count++
		return
	}
	noted[key] = len(events)
	events = append(events, Event{TS: time.Now().UTC(), Module: module, Level: level, Msg: msg, Count: 1})
}

// missKeywords — RecordAuto 的 MISS 判定关键词: 权限/非 root/平台或源缺失 类常态缺口
var missKeywords = []string{
	"permission denied",
	"operation not permitted",
	"非 root",
	"不可读",
	"未实现",
	"未识别",
	"仅 Linux 实现",
}

// RecordAuto — 按消息内容自动分级后 Record。
// 用于把模块 errors[] 汇总进来时免逐条人工定级: 命中常态缺口关键词 → MISS, 其余 → FAIL。
func RecordAuto(module, msg string) {
	level := Fail
	lower := strings.ToLower(msg)
	for _, kw := range missKeywords {
		if strings.Contains(lower, strings.ToLower(kw)) {
			level = Miss
			break
		}
	}
	Record(module, level, msg)
}

// Events — 当前全部事件的快照 (按发生顺序)
func Events() []Event {
	mu.Lock()
	defer mu.Unlock()
	out := make([]Event, len(events))
	copy(out, events)
	return out
}

// MissSummaries — "MODULE: 消息" 形式的 MISS 事件摘要 (供 manifest footprint.degradations)
func MissSummaries() []string {
	mu.Lock()
	defer mu.Unlock()
	var out []string
	for _, e := range events {
		if e.Level != Miss {
			continue
		}
		s := e.Module + ": " + e.Msg
		if e.Count > 1 {
			s += fmt.Sprintf(" (×%d)", e.Count)
		}
		out = append(out, s)
	}
	return out
}

// Reset — 清空全部事件 (测试用)
func Reset() {
	mu.Lock()
	defer mu.Unlock()
	events = nil
	noted = map[string]int{}
}

// WriteFile — 把全部事件落盘为 dir/_COLLECT_ERRORS.log, 返回文件名。
// 行格式: [RFC3339] [MODULE] MISS|FAIL 消息 (×N)
// 无事件也写文件 (头部注明干净), 保证每次 collect 产物集合稳定、可被 manifest 固证。
func WriteFile(dir string) (string, error) {
	evs := Events()
	var b strings.Builder
	b.WriteString("# strata 采集期统一错误/降级日志 (监管链) — MISS=常态缺口 FAIL=真失败\n")
	if h, err := os.Hostname(); err == nil {
		b.WriteString("# host=" + h + "\n")
	}
	if len(evs) == 0 {
		b.WriteString("# 本次采集无错误/降级事件\n")
	}
	for _, e := range evs {
		line := fmt.Sprintf("[%s] [%s] %s %s", e.TS.Format(time.RFC3339), e.Module, e.Level, e.Msg)
		if e.Count > 1 {
			line += fmt.Sprintf(" (×%d)", e.Count)
		}
		b.WriteString(line + "\n")
	}
	p := filepath.Join(dir, LogName)
	if err := os.WriteFile(p, []byte(b.String()), 0o600); err != nil {
		return "", fmt.Errorf("写 %s: %w", LogName, err)
	}
	return LogName, nil
}
