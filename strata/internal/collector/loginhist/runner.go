package loginhist

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"strata/internal/collector/chainlog"
)

// Collect — L2 登录历史采集入口, 写出 loginhist.json (进 manifest 计哈希)
func Collect(outputDir string) (artefacts []string, err error) {
	r := CollectFrom("/")
	r.StartedUTC = time.Now().UTC().Format(time.RFC3339Nano)
	if h, e := os.Hostname(); e == nil {
		r.Host = h
	}
	r.EndedUTC = time.Now().UTC().Format(time.RFC3339Nano)

	// 模块错误汇总进统一日志 (wtmp/btmp 权限降级已在 parse 层 Note 留痕)
	for _, e := range r.Errors {
		chainlog.RecordAuto("LOGINHIST", e)
	}

	path := filepath.Join(outputDir, "loginhist.json")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, fmt.Errorf("打开 loginhist.json: %w", err)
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
	return []string{"loginhist.json"}, nil
}

// PrintSummary — stderr 摘要
func PrintSummary(outputDir string) {
	r, err := load(outputDir)
	if err != nil {
		return
	}
	fmt.Fprintln(os.Stderr, "─── L2 登录历史采集完成 ───")
	btmp := "✅ 已采"
	if !r.BtmpReadable {
		btmp = "⚠ 未采 (非 root)"
	}
	fmt.Fprintf(os.Stderr, "  成功登录:    %d   失败登录: %d (%s)\n", len(r.Logins), len(r.Failed), btmp)
	fmt.Fprintf(os.Stderr, "  系统重启:    %d\n", len(r.Boots))
}

// WriteReadable — 06-logins.txt (Solar 风格)。只标客观事实 (root 远程 / 失败次数 Top),
// 研判结论 (severity/score) 留给 verdict+reporter。
func WriteReadable(outputDir string) error {
	r, err := load(outputDir)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(outputDir, "06-logins.txt"), []byte(RenderReadable(r)), 0o600)
}

// RenderReadable — 渲染登录历史可读视图 (供 strata export 复用)
func RenderReadable(r *Report) string {
	var b strings.Builder
	fmt.Fprintln(&b, "===== 登录历史 (wtmp/btmp) =====")
	btmp := "✅ 已采"
	if !r.BtmpReadable {
		btmp = "⚠ 未采 (非 root)"
	}
	fmt.Fprintf(&b, "主机: %s    采集: %s    btmp: %s\n\n", r.Host, r.EndedUTC, btmp)

	// 最近成功登录 (按时间倒序, 最多 50 条)
	fmt.Fprintln(&b, "----- 最近成功登录 (wtmp) -----")
	logins := append([]LoginEvent(nil), r.Logins...)
	sort.Slice(logins, func(i, j int) bool { return logins[i].TimeNs > logins[j].TimeNs })
	failedHosts := failedBySource(r.Failed)
	fmt.Fprintf(&b, "%-20s  %-12s  %-8s  %s\n", "TIME(UTC)", "USER", "LINE", "SOURCE")
	for i, e := range logins {
		if i >= 50 {
			fmt.Fprintf(&b, "... (共 %d 条, 仅显示最近 50)\n", len(logins))
			break
		}
		flag := ""
		if e.User == "root" && IsRemoteSource(e.Host) {
			flag = "  ⚠root远程登录"
		}
		if IsRemoteSource(e.Host) && failedHosts[e.Host] > 0 {
			flag += fmt.Sprintf("  ⚠此源曾失败%d次", failedHosts[e.Host])
		}
		fmt.Fprintf(&b, "%-20s  %-12s  %-8s  %s%s\n", fmtTime(e.TimeNs), e.User, e.Line, e.Host, flag)
	}

	// 失败登录 Top 源 (疑似爆破)
	if r.BtmpReadable {
		fmt.Fprintln(&b, "\n----- 失败登录 Top 源 (btmp, 疑似爆破) -----")
		if len(r.Failed) == 0 {
			fmt.Fprintln(&b, "(无失败登录记录)")
		} else {
			type srcStat struct {
				host  string
				count int
				users map[string]bool
			}
			stats := map[string]*srcStat{}
			for _, e := range r.Failed {
				key := e.Host
				if key == "" {
					key = e.Line
				}
				s := stats[key]
				if s == nil {
					s = &srcStat{host: key, users: map[string]bool{}}
					stats[key] = s
				}
				s.count++
				s.users[e.User] = true
			}
			list := make([]*srcStat, 0, len(stats))
			for _, s := range stats {
				list = append(list, s)
			}
			sort.Slice(list, func(i, j int) bool { return list[i].count > list[j].count })
			fmt.Fprintf(&b, "%-24s  %-6s  %s\n", "SOURCE", "失败", "尝试用户")
			for i, s := range list {
				if i >= 20 {
					break
				}
				flag := ""
				if s.count >= 5 {
					flag = "  ⚠"
				}
				fmt.Fprintf(&b, "%-24s  %-6d  %s%s\n", s.host, s.count, strings.Join(keys(s.users), ","), flag)
			}
		}
	}

	// 系统重启
	if len(r.Boots) > 0 {
		fmt.Fprintln(&b, "\n----- 系统重启 (wtmp BOOT_TIME) -----")
		boots := append([]int64(nil), r.Boots...)
		sort.Slice(boots, func(i, j int) bool { return boots[i] > boots[j] })
		for i, t := range boots {
			if i >= 10 {
				break
			}
			fmt.Fprintln(&b, fmtTime(t))
		}
	}

	return b.String()
}

func failedBySource(failed []LoginEvent) map[string]int {
	m := map[string]int{}
	for _, e := range failed {
		if e.Host != "" {
			m[e.Host]++
		}
	}
	return m
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func fmtTime(ns int64) string {
	if ns == 0 {
		return "-"
	}
	return time.Unix(0, ns).UTC().Format("2006-01-02 15:04:05")
}

func load(outputDir string) (*Report, error) {
	data, err := os.ReadFile(filepath.Join(outputDir, "loginhist.json"))
	if err != nil {
		return nil, err
	}
	r := &Report{}
	if err := json.Unmarshal(data, r); err != nil {
		return nil, err
	}
	return r, nil
}
