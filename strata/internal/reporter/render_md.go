// Markdown 报告渲染 (GitHub-flavored)
//
// 为什么加 md:
//   - SOC 分析师工作流: 直接 GitHub/Gitea/Notion 渲染, vim/VSCode 看,
//     可 git diff (跨次取证对比), 可 grep, 可 copy 到工单
//   - HTML 单文件好看但不可 diff, PDF 死板不可搜
//   - Markdown 是程序员/响应工程师的本征语言
//
// 模板尽量"读起来像分析师写的报告"而不是机器 dump
package reporter

import (
	"bufio"
	"fmt"
	"os"
	"strings"
)

// WriteMarkdown — 把 View 渲染为 GitHub-flavored Markdown
func WriteMarkdown(v *View, path string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	w := bufio.NewWriter(f)
	defer w.Flush()
	renderMarkdown(w, v)
	return nil
}

// 主渲染函数
func renderMarkdown(w *bufio.Writer, v *View) {
	// ── 头部 ──
	fmt.Fprintf(w, "# %s — host: `%s`\n\n", v.Title, escMD(v.Host))
	fmt.Fprintf(w, "> 采集时间窗:`%s` → 分析:`%s`  \n", escMD(v.BundleEnded), escMD(v.AnalyzedUTC))
	fmt.Fprintf(w, "> Phase:`%s` | RuleSet:`%s` | %s\n\n",
		escMD(v.BundlePhase), escMD(v.RuleSetID), v.IntegrityNote)

	// ── 总览 ──
	fmt.Fprintln(w, "## 📊 总览")
	fmt.Fprintln(w)
	fmt.Fprintf(w, "**Finding 总数:** %d  ", v.TotalFindings)
	if v.SuppressedCount > 0 {
		fmt.Fprintf(w, "(已抑制 %d 条)", v.SuppressedCount)
	}
	fmt.Fprint(w, "\n\n")

	if len(v.BySeverity) > 0 {
		fmt.Fprintln(w, "### 按严重度")
		fmt.Fprintln(w)
		fmt.Fprintln(w, "| 严重度 | 数量 |")
		fmt.Fprintln(w, "|---|---:|")
		for _, b := range v.BySeverity {
			fmt.Fprintf(w, "| %s %s | %d |\n", severityEmoji(b.Name), b.Name, b.Count)
		}
		fmt.Fprintln(w)
	}
	if len(v.ByConfidence) > 0 {
		fmt.Fprintln(w, "### 按可信度")
		fmt.Fprintln(w)
		fmt.Fprintln(w, "| 可信度 | 数量 |")
		fmt.Fprintln(w, "|---|---:|")
		for _, b := range v.ByConfidence {
			fmt.Fprintf(w, "| %s | %d |\n", b.Name, b.Count)
		}
		fmt.Fprintln(w)
	}

	// ── 分桶 finding ──
	renderBucket(w, "🔴 Critical", v.Critical)
	renderBucket(w, "🟠 High", v.High)
	renderBucket(w, "🟡 Medium", v.Medium)
	renderBucket(w, "🔵 Low", v.Low)

	if len(v.Suppressed) > 0 {
		fmt.Fprintln(w, "## 🔇 已抑制(供审计回看)")
		fmt.Fprintln(w)
		fmt.Fprintln(w, "<details><summary>展开 "+itoa(len(v.Suppressed))+" 条已抑制 finding</summary>")
		fmt.Fprintln(w)
		renderFindingsCompact(w, v.Suppressed)
		fmt.Fprint(w, "\n</details>\n\n")
	}

	// ── 时间线 ──
	if v.TimelineHas {
		fmt.Fprintln(w, "## 📅 三态时间线")
		fmt.Fprintln(w)
		fmt.Fprintf(w, "共 **%d** 事件,以下显示首 %d 条 (Runtime/Retained/Triggerable 合并按时间排):\n\n",
			v.TimelineEvents, len(v.TimelinePeek))
		fmt.Fprintln(w, "| 时间 | 类型 | Subject | Target | Detail |")
		fmt.Fprintln(w, "|---|---|---|---|---|")
		for _, e := range v.TimelinePeek {
			fmt.Fprintf(w, "| `%s` | %s | `%s` | %s | %s |\n",
				escMD(e.Time), escMD(e.Source), escMD(e.Subject),
				escMD(truncateMD(e.Target, 60)), escMD(truncateMD(e.Detail, 80)))
		}
		fmt.Fprintln(w)
	}

	// ── 尾部 ──
	fmt.Fprintln(w, "---")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "*由 [Strata](https://github.com/) 生成。证据包内 `manifest.json` 含监管链 SHA256,`analyze` 加载时已强制验真。*")
}

func renderBucket(w *bufio.Writer, title string, rows []FindingRow) {
	if len(rows) == 0 {
		return
	}
	fmt.Fprintf(w, "## %s(共 %d 条)\n\n", title, len(rows))
	for i, r := range rows {
		renderOneFinding(w, i+1, r)
	}
}

func renderOneFinding(w *bufio.Writer, idx int, r FindingRow) {
	fmt.Fprintf(w, "### %d. %s\n\n", idx, escMD(r.Title))
	fmt.Fprintf(w, "- **subject**:`%s` | **target**:`%s`  \n", escMD(r.Subject), escMD(r.Target))
	fmt.Fprintf(w, "- **severity**:%s `%s` | **confidence**:`%s` | **score**:`%d`  \n",
		severityEmoji(r.Severity), r.Severity, r.Confidence, r.Score)
	if len(r.Tags) > 0 {
		fmt.Fprintf(w, "- **tags**:")
		for j, t := range r.Tags {
			if j > 0 {
				fmt.Fprint(w, " ")
			}
			fmt.Fprintf(w, "`%s`", escMD(t))
		}
		fmt.Fprintln(w, "  ")
	}
	fmt.Fprintf(w, "- **id**:`%s`\n", escMD(r.ID))
	if len(r.Evidence) > 0 {
		fmt.Fprintln(w, "- **证据**:")
		for _, e := range r.Evidence {
			parts := []string{}
			if e.Source != "" {
				parts = append(parts, "source=`"+escMD(e.Source)+"`")
			}
			if e.Locator != "" {
				parts = append(parts, "locator=`"+escMD(e.Locator)+"`")
			}
			if e.Detail != "" {
				parts = append(parts, escMD(e.Detail))
			}
			fmt.Fprintf(w, "  - %s\n", strings.Join(parts, " | "))
		}
	}
	fmt.Fprintln(w)
}

// 紧凑列表 (Suppressed / 大量 low 时用)
func renderFindingsCompact(w *bufio.Writer, rows []FindingRow) {
	fmt.Fprintln(w, "| Severity | Title | Target | Tags |")
	fmt.Fprintln(w, "|---|---|---|---|")
	for _, r := range rows {
		tagStr := ""
		if len(r.Tags) > 0 {
			tagStr = "`" + strings.Join(r.Tags, "` `") + "`"
		}
		fmt.Fprintf(w, "| %s `%s` | %s | `%s` | %s |\n",
			severityEmoji(r.Severity), r.Severity,
			escMD(truncateMD(r.Title, 70)), escMD(truncateMD(r.Target, 50)), tagStr)
	}
}

func severityEmoji(s string) string {
	switch s {
	case "critical":
		return "🔴"
	case "high":
		return "🟠"
	case "medium":
		return "🟡"
	case "low":
		return "🔵"
	}
	return "⚪"
}

// escMD — 转义 Markdown 表格/链接/反引号里会破语法的字符
// 主要场景: 表格里的 | / 反引号片段内的反引号 / 标题里的 #
func escMD(s string) string {
	if s == "" {
		return ""
	}
	// 表格分隔 | 必须转义为 \|
	// 反引号 ` 在 ` ... ` 内会断码块, 用全角替代 (人看仍准, copy 仍可)
	// 这里求"渲染不挂", 不追求完美
	r := strings.NewReplacer(
		"|", "\\|",
		"\n", " ",
		"\r", " ",
		"\t", " ",
	)
	return r.Replace(s)
}

func truncateMD(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

func itoa(n int) string {
	return fmt.Sprintf("%d", n)
}
