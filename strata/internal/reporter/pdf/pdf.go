// Package pdf — 极简纯 Go PDF 1.4 生成器(标准库, 零外部依赖)
//
// 设计哲学:
//   - 只支持 PDF 标准内置字体 (Helvetica/Courier) → 不嵌字体, 文件小
//   - 只支持 WinAnsiEncoding (ASCII + Latin-1) → 中文渲染会变方块
//     (Strata 的解决方案: reporter 上游把 CJK 字段降级为英文标题或 '?')
//   - 流式 builder API: AddPage / Heading / Text / Table / 自动换页
//
// 不支持(对 DFIR 报告无影响):
//   - 嵌入字体 / 中日韩 / 图像 / 注释 / 加密 / 表单 / 链接
//
// 参考: ISO 32000-1 (PDF 1.7) 第 7 章 + Adobe PDF Reference 1.4
package pdf

import (
	"bytes"
	"fmt"
	"io"
	"strings"
)

// A4 (points, 1 pt = 1/72 inch)
const (
	PageWidth  = 595
	PageHeight = 842
	MarginX    = 50
	MarginTop  = 60
	MarginBot  = 50
)

// 字体常量
const (
	FontReg  = "F1" // Helvetica
	FontBold = "F2" // Helvetica-Bold
	FontMono = "F3" // Courier
)

// Doc — PDF 文档 builder
type Doc struct {
	pages   []*page
	current *page
}

type page struct {
	content bytes.Buffer
	cursorY int // 当前行 y, 从顶向下
}

// NewDoc — 新文档, 自动开第一页
func NewDoc() *Doc {
	d := &Doc{}
	d.AddPage()
	return d
}

// AddPage — 新一页
func (d *Doc) AddPage() {
	p := &page{cursorY: PageHeight - MarginTop}
	d.pages = append(d.pages, p)
	d.current = p
}

// 自动换页(剩余空间不够时)
func (d *Doc) ensureSpace(lines int, lineHeight int) {
	need := lines * lineHeight
	if d.current.cursorY-need < MarginBot {
		d.AddPage()
	}
}

// Heading — 标题, 自动加粗 + 下方分隔
func (d *Doc) Heading(level int, text string) {
	size := 18
	if level >= 2 {
		size = 14
	}
	if level >= 3 {
		size = 12
	}
	d.ensureSpace(2, size+4)
	d.current.cursorY -= size + 4
	d.drawText(FontBold, size, MarginX, d.current.cursorY, text)
	// 分隔线
	if level <= 2 {
		d.current.cursorY -= 4
		d.drawLine(MarginX, d.current.cursorY, PageWidth-MarginX, d.current.cursorY, 0.5)
	}
	d.current.cursorY -= 8
}

// Text — 一行普通文本
func (d *Doc) Text(text string) {
	d.TextSize(10, text)
}

// TextSize — 指定字号
func (d *Doc) TextSize(size int, text string) {
	lineH := size + 4
	// 软换行 — 按宽度估算
	maxChars := (PageWidth - 2*MarginX) * 2 / size // 粗略 Helvetica ASCII 平均字宽
	if maxChars < 10 {
		maxChars = 10
	}
	for _, line := range wrap(text, maxChars) {
		d.ensureSpace(1, lineH)
		d.current.cursorY -= lineH
		d.drawText(FontReg, size, MarginX, d.current.cursorY, line)
	}
}

// Mono — 等宽行(路径/哈希/CLI 输出)
func (d *Doc) Mono(text string) {
	size := 9
	lineH := size + 3
	maxChars := (PageWidth - 2*MarginX) / 5 // Courier 等宽, 字宽 = 0.6 * size ≈ 5.4 pt
	if maxChars < 20 {
		maxChars = 20
	}
	for _, line := range wrap(text, maxChars) {
		d.ensureSpace(1, lineH)
		d.current.cursorY -= lineH
		d.drawText(FontMono, size, MarginX, d.current.cursorY, line)
	}
}

// Spacer — 空行
func (d *Doc) Spacer(n int) {
	d.current.cursorY -= n
	if d.current.cursorY < MarginBot {
		d.AddPage()
	}
}

// Rule — 横分隔线
func (d *Doc) Rule() {
	d.Spacer(6)
	d.drawLine(MarginX, d.current.cursorY, PageWidth-MarginX, d.current.cursorY, 0.5)
	d.Spacer(6)
}

// KV — key: value 一行
func (d *Doc) KV(key, value string) {
	d.ensureSpace(1, 14)
	d.current.cursorY -= 14
	d.drawText(FontBold, 10, MarginX, d.current.cursorY, key+":")
	d.drawText(FontReg, 10, MarginX+100, d.current.cursorY, value)
}

// Box — 带左侧粗边的提示框(用于 finding)
func (d *Doc) Box(borderColor [3]int, title, body string) {
	// 测算高度: 标题 1 行 + body 行数 * 11
	bodyLines := []string{}
	maxChars := (PageWidth - 2*MarginX - 20) / 5
	if maxChars < 20 {
		maxChars = 20
	}
	for _, raw := range strings.Split(body, "\n") {
		bodyLines = append(bodyLines, wrap(raw, maxChars)...)
	}
	height := 14 + len(bodyLines)*11 + 10

	if d.current.cursorY-height < MarginBot {
		d.AddPage()
	}
	top := d.current.cursorY
	bot := top - height
	// 左边粗条
	d.drawRect(MarginX, bot, 3, height, borderColor)
	// 背景 (浅灰)
	d.drawRectFill(MarginX+3, bot, PageWidth-2*MarginX-3, height, [3]int{245, 246, 250})
	// 标题
	d.drawText(FontBold, 10, MarginX+10, top-12, title)
	// body
	y := top - 26
	for _, ln := range bodyLines {
		d.drawText(FontMono, 8, MarginX+10, y, ln)
		y -= 11
	}
	d.current.cursorY = bot - 4
}

// ─── 低级绘制 ───

func (d *Doc) drawText(font string, size, x, y int, text string) {
	esc := escapePDFString(text)
	fmt.Fprintf(&d.current.content,
		"BT /%s %d Tf %d %d Td (%s) Tj ET\n",
		font, size, x, y, esc)
}

func (d *Doc) drawLine(x1, y1, x2, y2 int, width float64) {
	fmt.Fprintf(&d.current.content,
		"%.2f w %d %d m %d %d l S\n",
		width, x1, y1, x2, y2)
}

func (d *Doc) drawRect(x, y, w, h int, rgb [3]int) {
	r, g, b := float64(rgb[0])/255, float64(rgb[1])/255, float64(rgb[2])/255
	fmt.Fprintf(&d.current.content,
		"%.3f %.3f %.3f rg %d %d %d %d re f\n",
		r, g, b, x, y, w, h)
}
func (d *Doc) drawRectFill(x, y, w, h int, rgb [3]int) {
	d.drawRect(x, y, w, h, rgb)
}

// ─── 序列化为 PDF 字节流 ───

func (d *Doc) Render(w io.Writer) error {
	// 对象编号:
	//  1: Catalog
	//  2: Pages
	//  3: Font F1 Helvetica
	//  4: Font F2 Helvetica-Bold
	//  5: Font F3 Courier
	//  6+i: Page i
	//  6+nPages+i: Page i Contents
	nPages := len(d.pages)
	pagesStart := 6
	contentStart := 6 + nPages

	var b bytes.Buffer
	var offsets = []int{0} // 1-based, [0] 占位

	// Header
	fmt.Fprintf(&b, "%%PDF-1.4\n%%\xE2\xE3\xCF\xD3\n")

	// 对象 1: Catalog
	offsets = append(offsets, b.Len())
	fmt.Fprintf(&b, "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n")

	// 对象 2: Pages (Kids 列表)
	offsets = append(offsets, b.Len())
	fmt.Fprintf(&b, "2 0 obj\n<< /Type /Pages /Count %d /Kids [", nPages)
	for i := 0; i < nPages; i++ {
		fmt.Fprintf(&b, "%d 0 R ", pagesStart+i)
	}
	fmt.Fprintf(&b, "] >>\nendobj\n")

	// 对象 3,4,5: 字体
	for i, name := range []string{"Helvetica", "Helvetica-Bold", "Courier"} {
		offsets = append(offsets, b.Len())
		alias := []string{"F1", "F2", "F3"}[i]
		fmt.Fprintf(&b,
			"%d 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /%s /Name /%s /Encoding /WinAnsiEncoding >>\nendobj\n",
			3+i, name, alias)
	}

	// Pages 对象
	for i := 0; i < nPages; i++ {
		offsets = append(offsets, b.Len())
		fmt.Fprintf(&b,
			"%d 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %d %d] /Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> /Contents %d 0 R >>\nendobj\n",
			pagesStart+i, PageWidth, PageHeight, contentStart+i)
	}

	// Contents 对象(每页一个流)
	for i, p := range d.pages {
		offsets = append(offsets, b.Len())
		stream := p.content.Bytes()
		fmt.Fprintf(&b, "%d 0 obj\n<< /Length %d >>\nstream\n", contentStart+i, len(stream))
		b.Write(stream)
		fmt.Fprintf(&b, "\nendstream\nendobj\n")
	}

	// xref
	xrefOff := b.Len()
	fmt.Fprintf(&b, "xref\n0 %d\n", len(offsets))
	fmt.Fprintf(&b, "0000000000 65535 f \n")
	for i := 1; i < len(offsets); i++ {
		fmt.Fprintf(&b, "%010d 00000 n \n", offsets[i])
	}

	// trailer
	fmt.Fprintf(&b, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n",
		len(offsets), xrefOff)

	_, err := w.Write(b.Bytes())
	return err
}

// ─── 工具 ───

// PDF 字符串内容须转义 ( ) \, 同时 ascii-only(WinAnsiEncoding)
func escapePDFString(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r < 32 || r > 126 {
			// 非 ASCII 转 '?'(WinAnsi 仅支持有限字符)
			b.WriteByte('?')
			continue
		}
		switch r {
		case '(', ')', '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// 简单按字符数硬换行(英文报告 ASCII-only, 不处理 CJK)
func wrap(s string, maxChars int) []string {
	if maxChars <= 0 || len(s) <= maxChars {
		return []string{s}
	}
	var out []string
	for len(s) > maxChars {
		cut := maxChars
		// 找最近的空格
		for i := maxChars; i > maxChars*2/3; i-- {
			if s[i] == ' ' {
				cut = i
				break
			}
		}
		out = append(out, s[:cut])
		s = strings.TrimLeft(s[cut:], " ")
	}
	if s != "" {
		out = append(out, s)
	}
	return out
}
