// Package correlate — 三态统一时间线 (Runtime/Retained/Triggerable → 一条按时间排序的链)
//
// 这是 LinIR 三态模型在分析器侧的真正"关联", 把:
//   - Runtime:    进程启动时间 (boot 时间 + jiffies 推算 → 仅相对, 现展示为 boot+Δs)
//   - Retained:   L0 索引里的 mtime/ctime/btime
//   - Triggerable: 持久化 unit/timer 的 mtime
// 合成一条单向链表, 便于看"攻击链"
package correlate

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"strata/internal/analyzer/evidence"
	"strata/internal/collector/index"
)

// Event — 时间线上的单事件
type Event struct {
	TimeNs   int64  `json:"time_ns"`        // Unix nanoseconds
	Time     string `json:"time"`           // RFC3339 (UTC, 便于人读)
	Source   string `json:"source"`         // runtime/retained/triggerable
	Subject  string `json:"subject"`        // process/file/persistence/...
	Target   string `json:"target"`         // 路径/pid/unit name
	Action   string `json:"action"`         // mtime/ctime/btime/started
	Detail   string `json:"detail,omitempty"`
}

// Opts — 时间窗过滤
type Opts struct {
	WindowFromNs int64 // 0 = 不限
	WindowToNs   int64 // 0 = 不限
	MaxEvents    int   // 0 = 不限; 建议 10k 以内
	// 仅关联从 deepscan/verdict 关心的路径(若非空)
	FocusPaths []string
}

func DefaultOpts() Opts {
	return Opts{
		MaxEvents: 10000,
	}
}

// Build — 构建并排序
func Build(b *evidence.Bundle, opts Opts) ([]Event, error) {
	var events []Event

	// 1. Runtime: 持久化的 mtime 视为"出现"时间(可触发态在该时刻被植入或修改)
	if b.Volatile != nil {
		for _, u := range b.Volatile.Persistence.SystemdUnits {
			if u.MtimeNs == 0 {
				continue
			}
			events = append(events, Event{
				TimeNs:  u.MtimeNs,
				Source:  "triggerable",
				Subject: "systemd-unit",
				Target:  u.Name,
				Action:  "mtime",
				Detail:  u.ExecStart,
			})
		}
		for _, pf := range b.Volatile.Persistence.ShellProfiles {
			if pf.MtimeNs == 0 {
				continue
			}
			events = append(events, Event{
				TimeNs:  pf.MtimeNs,
				Source:  "triggerable",
				Subject: "shell-profile",
				Target:  pf.Path,
				Action:  "mtime",
				Detail:  "owner=" + pf.Owner,
			})
		}
		for _, k := range b.Volatile.Persistence.SSHKeys {
			if k.MtimeNs == 0 {
				continue
			}
			events = append(events, Event{
				TimeNs:  k.MtimeNs,
				Source:  "triggerable",
				Subject: "ssh-key",
				Target:  k.Path,
				Action:  "mtime",
				Detail:  "user=" + k.User,
			})
		}
	}

	// 2. Retained: L0 索引文件的 mtime/btime (流式, 大文件不全装内存)
	if b.IndexJSONLPath != "" {
		focus := opts.FocusPaths
		err := evidence.StreamIndex(b.IndexJSONLPath, func(e *index.FileEntry) bool {
			if len(events) >= opts.MaxEvents && opts.MaxEvents > 0 {
				return false
			}
			// 时间窗过滤(任一时间命中即收)
			if opts.WindowFromNs > 0 && e.MtimeNs < opts.WindowFromNs {
				return true
			}
			if opts.WindowToNs > 0 && e.MtimeNs > opts.WindowToNs {
				return true
			}
			if len(focus) > 0 && !pathMatchAny(e.Path, focus) {
				return true
			}
			if e.MtimeNs > 0 {
				events = append(events, Event{
					TimeNs:  e.MtimeNs,
					Source:  "retained",
					Subject: "file",
					Target:  e.Path,
					Action:  "mtime",
				})
			}
			// btime (生日) 是更可靠的"出现时间", 单列一条
			if e.BtimeNs > 0 && e.BtimeNs != e.MtimeNs {
				events = append(events, Event{
					TimeNs:  e.BtimeNs,
					Source:  "retained",
					Subject: "file",
					Target:  e.Path,
					Action:  "btime",
				})
			}
			return true
		})
		if err != nil {
			return nil, err
		}
	}

	// 排序 + 填字符串时间
	sort.Slice(events, func(i, j int) bool { return events[i].TimeNs < events[j].TimeNs })
	for i := range events {
		events[i].Time = time.Unix(0, events[i].TimeNs).UTC().Format(time.RFC3339)
	}
	return events, nil
}

func pathMatchAny(path string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(path, p) {
			return true
		}
	}
	return false
}

// FormatChain — 把时间线渲染成简洁人类可读的"攻击链"摘要
// 只取每分钟一条 + 高价值事件, 避免淹没在 mtime 噪声里
func FormatChain(events []Event, maxLines int) string {
	if len(events) == 0 {
		return "(空)"
	}
	var b strings.Builder
	lastMinute := int64(-1)
	lines := 0
	for _, e := range events {
		minute := e.TimeNs / int64(60*time.Second)
		if minute == lastMinute && e.Source == "retained" {
			continue
		}
		lastMinute = minute
		fmt.Fprintf(&b, "  %s  [%s/%s]  %s", e.Time, e.Source, e.Action, e.Target)
		if e.Detail != "" {
			fmt.Fprintf(&b, "    %s", e.Detail)
		}
		b.WriteByte('\n')
		lines++
		if lines >= maxLines {
			fmt.Fprintf(&b, "  ... (后续 %d 条略, 完整见 timeline.jsonl)\n", len(events)-lines)
			break
		}
	}
	return b.String()
}
