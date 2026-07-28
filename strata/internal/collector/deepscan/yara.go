// Package deepscan — YARA 子集 (M7.1 增强版)
//
// 设计哲学:
//   - BYO (Bring Your Own rules) — Strata 仓库内置 0 条规则, 不替操作员做规则选择
//   - 引擎能力优先于规则收录: 把规则写对的代价低, 找一个能跑你规则的引擎代价高
//   - 纯 Go (CGO_ENABLED=0), 不引 libyara
//   - 文本/正则模式后端用标准库 regexp (RE2); hex 走自写字节级 NFA
//     (Go regexp 会把 []byte 当 UTF-8 解 rune, 单 raw 字节 >=0x80 变 RuneError; 二进制扫描必须绕开)
//
// 支持的 YARA 子集 (M7.1):
//   strings:
//     $a = "text" [nocase]                   字面串 + 大小写不敏感
//     $b = { 4D 5A ?? FE }                   hex + 单字节通配
//     $c = { 4D 5A [4-8] 50 45 }             hex 跳跃 [N] / [N-M] / [-]
//     $d = { 4D 5A ( 4C 01 | 64 86 ) }       hex 选择 (A | B), 支持嵌套与多分支
//     $e = /eval\s*\(/                       正则 (Go RE2; ~90% YARA 规则兼容)
//     $f = /pattern/i                        正则修饰符 i (大小写) / s (. 匹配换行)
//   condition:
//     any of them                            任一命中
//     all of them                            全部命中
//     $a                                     单字符串引用
//     $a and $b                              与
//     $a or $b                               或
//     ($a or $b) and $c                      嵌套括号
//     2 of them                              N 选 K
//     2 of ($a, $b, $c)                      N 选自指定集合
//
// 不支持 (上游 YARA 也不常用; 后续按需补):
//   - filesize / entrypoint / hash 等模块函数
//   - 次数计数 #a > N / 偏移 @a[1] / 长度 !a
//   - import "pe" / "elf" 等模块
//   - global rule / private rule / meta 段(meta 解析后忽略)
package deepscan

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

// ─── 数据模型 ───

type yaraString struct {
	id string
	// 文本/正则模式: 编译到 Go regexp; 仅对文本数据安全(rune 解码)
	regex *regexp.Regexp
	// hex 模式: 自写的字节级 NFA, 不经 regexp (规避 regexp 把 raw byte 解为 UTF-8 的坑)
	hex []hexTok
}

type yaraCondOp int

const (
	condAnyOf yaraCondOp = iota
	condAllOf
	condStringRef
	condAnd
	condOr
	condNOf     // N of (subset)
	condCompare // expr OP expr   (M7.x)
)

type yaraCond struct {
	op       yaraCondOp
	stringID string     // condStringRef
	children []yaraCond // condAnd / condOr
	// condNOf
	count  int      // N
	subset []string // 空 = 全部 (即 "N of them")
	// condCompare (M7.x)
	cmp *cmpExpr
}

// cmpExpr — 比较表达式 (左右各一个 valueExpr, 与运算符)
type cmpExpr struct {
	op    string // "==" "!=" ">" ">=" "<" "<="
	left  *valueExpr
	right *valueExpr
}

// valueExpr — 求值表达式 (函数调用 / 字段访问 / 字面值 / 内置变量)
//
// M7.x 限制: 不支持算术/位运算; 比较两侧的 valueExpr 只能是
//   - 字面值: int / float / string
//   - filesize (内置 64-bit int)
//   - module.field 或 module.field.subfield
//   - module.func(arg1, arg2, ...)
//   - module.field[N]
type valueExpr struct {
	kind   valueKind
	intVal int64
	fltVal float64
	strVal string
	// kindIdent: 模块路径 (例如 ["pe", "number_of_sections"] 或 ["filesize"])
	idents []string
	// kindIndex: 跟随 idents 的下标
	index  int
	hasIdx bool
	// kindFnCall: 函数参数列表
	args []*valueExpr
}

type valueKind int

const (
	valInt valueKind = iota
	valFloat
	valString
	valIdentChain // module.field 或 filesize
	valFnCall     // module.fn(args)
)

type YaraRule struct {
	Name    string
	Strings []yaraString
	Cond    yaraCond
}

type YaraEngine struct {
	rules []YaraRule
}

// YaraMatch — 单次扫描的命中
type YaraMatch struct {
	Rule    string   `json:"rule"`
	Strings []string `json:"strings,omitempty"` // 命中的 $id 列表
}

// ─── 公共 API ───

// LoadRulesDir — 加载目录下所有 .yar / .yara 规则
func LoadRulesDir(dir string) (*YaraEngine, error) {
	e := &YaraEngine{}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		n := strings.ToLower(ent.Name())
		if !strings.HasSuffix(n, ".yar") && !strings.HasSuffix(n, ".yara") {
			continue
		}
		path := filepath.Join(dir, ent.Name())
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("读规则 %s: %w", path, err)
		}
		rules, err := parseRules(string(data))
		if err != nil {
			return nil, fmt.Errorf("解析 %s: %w", path, err)
		}
		e.rules = append(e.rules, rules...)
	}
	return e, nil
}

// LoadRulesString — 测试/嵌入用: 直接从字符串编译
func LoadRulesString(src string) (*YaraEngine, error) {
	e := &YaraEngine{}
	rules, err := parseRules(src)
	if err != nil {
		return nil, err
	}
	e.rules = rules
	return e, nil
}

func (e *YaraEngine) RuleCount() int { return len(e.rules) }

// Scan — 扫一个文件, 返回命中的规则列表
func (e *YaraEngine) Scan(r io.Reader) ([]YaraMatch, error) {
	if len(e.rules) == 0 {
		return nil, nil
	}
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	return e.ScanBytes(data), nil
}

func (e *YaraEngine) ScanBytes(data []byte) []YaraMatch {
	var out []YaraMatch
	for _, rule := range e.rules {
		hits := map[string]bool{}
		for _, s := range rule.Strings {
			if s.regex != nil {
				if s.regex.Match(data) {
					hits[s.id] = true
				}
			} else if len(s.hex) > 0 {
				if hexScan(data, s.hex) {
					hits[s.id] = true
				}
			}
		}
		// M7.x: 每个 rule 一个独立 evalCtx (module 解析缓存 per-rule per-file)
		ctx := &evalCtx{
			data:     data,
			filesize: int64(len(data)),
			hits:     hits,
			allIDs:   ruleStringIDs(&rule),
		}
		ok, err := evalCondCtx(&rule.Cond, ctx)
		if err != nil {
			// 求值错 (典型: 非 PE 文件用 pe.* 字段) → 规则不命中, 不抛出
			continue
		}
		if ok {
			ids := make([]string, 0, len(hits))
			for id := range hits {
				ids = append(ids, id)
			}
			out = append(out, YaraMatch{Rule: rule.Name, Strings: ids})
		}
	}
	return out
}

// ─── hex 字节级匹配 (绕开 Go regexp 的 UTF-8 假设) ───
//
// 滑窗起点 + 递归 backtracking; hex 模式短(典型 <32 atoms), 性能足够
// 不用 Go regexp 因为 regexp 把 []byte 当 UTF-8 解 rune, 单 raw 字节 >= 0x80 会变 RuneError

func hexScan(data []byte, toks []hexTok) bool {
	if len(toks) == 0 {
		return false
	}
	maxStart := len(data)
	for start := 0; start <= maxStart; start++ {
		if hexMatchAt(data, start, toks) {
			return true
		}
	}
	return false
}

func hexMatchAt(data []byte, pos int, toks []hexTok) bool {
	if len(toks) == 0 {
		return true
	}
	t := toks[0]
	rest := toks[1:]
	switch t.kind {
	case kByte:
		if pos >= len(data) || data[pos] != t.b {
			return false
		}
		return hexMatchAt(data, pos+1, rest)
	case kWild:
		if pos >= len(data) {
			return false
		}
		return hexMatchAt(data, pos+1, rest)
	case kJump:
		mn := t.minN
		mx := t.maxN
		remain := len(data) - pos
		if mx < 0 || mx > remain {
			mx = remain
		}
		if mn > remain {
			return false
		}
		// lazy: 从短到长尝试 (后续 atom 锚定即停)
		for k := mn; k <= mx; k++ {
			if hexMatchAt(data, pos+k, rest) {
				return true
			}
		}
		return false
	case kAlt:
		for _, alt := range t.alts {
			combined := make([]hexTok, 0, len(alt)+len(rest))
			combined = append(combined, alt...)
			combined = append(combined, rest...)
			if hexMatchAt(data, pos, combined) {
				return true
			}
		}
		return false
	}
	return false
}

func ruleStringIDs(r *YaraRule) []string {
	ids := make([]string, 0, len(r.Strings))
	for _, s := range r.Strings {
		ids = append(ids, s.id)
	}
	return ids
}

// ─── condition 求值 ───

// evalCondCtx — 求一个 cond 子句; 支持 M7.x 的 compare/module 表达式
// 求值错 (例如非 PE 文件碰 pe.imports) 返回 (false, err); 调用方一律视为规则不命中
func evalCondCtx(c *yaraCond, ctx *evalCtx) (bool, error) {
	switch c.op {
	case condStringRef:
		return ctx.hits[c.stringID], nil
	case condAnyOf:
		return len(ctx.hits) > 0, nil
	case condAllOf:
		if len(ctx.allIDs) == 0 {
			return false, nil
		}
		for _, id := range ctx.allIDs {
			if !ctx.hits[id] {
				return false, nil
			}
		}
		return true, nil
	case condAnd:
		for i := range c.children {
			ok, err := evalCondCtx(&c.children[i], ctx)
			if err != nil {
				return false, err
			}
			if !ok {
				return false, nil
			}
		}
		return true, nil
	case condOr:
		for i := range c.children {
			ok, err := evalCondCtx(&c.children[i], ctx)
			if err == nil && ok {
				return true, nil
			}
			// 单分支出错不阻塞: 例如 (pe.x and $a) or ($b),  PE parse 失败的左分支应当 false 不传播
		}
		return false, nil
	case condNOf:
		set := c.subset
		if len(set) == 0 {
			set = ctx.allIDs
		}
		k := 0
		for _, id := range set {
			if ctx.hits[id] {
				k++
			}
		}
		return k >= c.count, nil
	case condCompare:
		return evalCompare(ctx, c.cmp)
	}
	return false, nil
}

// ─── 规则文件解析 (基于位置的 tokenizer; 正确处理单行规则与跨行段) ───
//
// 算法:
//   1. stripComments 去注释 (字符串/正则/hex 内的 // 不动)
//   2. 主循环: 找下一个 `rule NAME [: tags] { ... }`, body 用大括号配对 (跳 ""/// /{}内)
//   3. body 内找 meta:/strings:/condition: 三段位置 (TopLevel 时识别, 跳过字符串/正则/hex)
//   4. strings 段按 `$id =` 边界切, 每段独立解析
//   5. condition 段整段送 condition parser

func parseRules(src string) ([]YaraRule, error) {
	src = stripComments(src)
	var out []YaraRule
	p := 0
	for {
		skipWS(src, &p)
		if p >= len(src) {
			break
		}
		if !matchKeyword(src, &p, "rule") {
			return nil, fmt.Errorf("pos=%d: 期望 'rule', 实得 %q", p, snippet(src, p))
		}
		skipWS(src, &p)
		name := readIdent(src, &p)
		if name == "" {
			return nil, fmt.Errorf("pos=%d: rule 缺少名称", p)
		}
		// 可选: ": tag1 tag2"
		skipWS(src, &p)
		if p < len(src) && src[p] == ':' {
			p++
			for p < len(src) && src[p] != '{' {
				p++
			}
		}
		skipWS(src, &p)
		if p >= len(src) || src[p] != '{' {
			return nil, fmt.Errorf("rule %s: 缺少 '{'", name)
		}
		p++
		body, err := readRuleBody(src, &p)
		if err != nil {
			return nil, fmt.Errorf("rule %s: %w", name, err)
		}
		r := YaraRule{Name: name}
		if err := parseRuleBody(body, &r); err != nil {
			return nil, fmt.Errorf("rule %s: %w", name, err)
		}
		out = append(out, r)
	}
	return out, nil
}

func skipWS(s string, p *int) {
	for *p < len(s) {
		c := s[*p]
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' {
			*p++
		} else {
			break
		}
	}
}

func matchKeyword(s string, p *int, kw string) bool {
	if *p+len(kw) > len(s) {
		return false
	}
	if s[*p:*p+len(kw)] != kw {
		return false
	}
	// 后续须为非 ident 字符
	if *p+len(kw) < len(s) && isIdentChar(s[*p+len(kw)]) {
		return false
	}
	*p += len(kw)
	return true
}

func readIdent(s string, p *int) string {
	start := *p
	for *p < len(s) && isIdentChar(s[*p]) {
		*p++
	}
	return s[start:*p]
}

func snippet(s string, p int) string {
	end := p + 20
	if end > len(s) {
		end = len(s)
	}
	return s[p:end]
}

// readRuleBody — 从 `{` 之后读到匹配的 `}`, 期间跳过字符串/正则/hex
func readRuleBody(s string, p *int) (string, error) {
	start := *p
	depth := 1
	for *p < len(s) {
		c := s[*p]
		switch c {
		case '"':
			*p++
			for *p < len(s) {
				if s[*p] == '\\' && *p+1 < len(s) {
					*p += 2
					continue
				}
				if s[*p] == '"' {
					*p++
					break
				}
				*p++
			}
		case '/':
			if prevNonWSIsAssign(s, *p) {
				*p++
				for *p < len(s) {
					if s[*p] == '\\' && *p+1 < len(s) {
						*p += 2
						continue
					}
					if s[*p] == '/' {
						*p++
						break
					}
					*p++
				}
			} else {
				*p++
			}
		case '{':
			depth++
			*p++
		case '}':
			depth--
			*p++
			if depth == 0 {
				return s[start : *p-1], nil
			}
		default:
			*p++
		}
	}
	return "", errors.New("rule 大括号未关闭")
}

func prevNonWSIsAssign(s string, end int) bool {
	for i := end - 1; i >= 0; i-- {
		c := s[i]
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' {
			continue
		}
		return c == '='
	}
	return false
}

// parseRuleBody — 解析 rule body 内的 meta/strings/condition 三段
func parseRuleBody(body string, r *YaraRule) error {
	metaP, strP, condP := findSectionStarts(body)
	// 切段
	type sec struct {
		name string
		s, e int
	}
	var secs []sec
	if metaP >= 0 {
		secs = append(secs, sec{"meta", metaP + len("meta:"), len(body)})
	}
	if strP >= 0 {
		secs = append(secs, sec{"strings", strP + len("strings:"), len(body)})
	}
	if condP >= 0 {
		secs = append(secs, sec{"condition", condP + len("condition:"), len(body)})
	}
	// 按起点排序; 每段的 end = 下一段的起始 keyword 位置
	for i := range secs {
		for j := i + 1; j < len(secs); j++ {
			if secs[j].s < secs[i].s {
				secs[i], secs[j] = secs[j], secs[i]
			}
		}
	}
	// 修正 end
	keywordLen := map[string]int{"meta": 5, "strings": 8, "condition": 10}
	for i := range secs {
		if i+1 < len(secs) {
			secs[i].e = secs[i+1].s - keywordLen[secs[i+1].name]
		}
	}
	for _, sx := range secs {
		body := strings.TrimSpace(body[sx.s:sx.e])
		switch sx.name {
		case "meta":
			// 忽略 meta
		case "strings":
			if err := parseStringsSection(body, r); err != nil {
				return err
			}
		case "condition":
			c, err := parseCondition(body, r.Strings)
			if err != nil {
				return err
			}
			r.Cond = c
		}
	}
	if condP < 0 {
		r.Cond = yaraCond{op: condAnyOf}
	}
	return nil
}

// findSectionStarts — 找 meta:/strings:/condition: 在 TopLevel 出现的起点
// (跳过字符串/正则/hex 内的伪命中)
func findSectionStarts(body string) (metaP, strP, condP int) {
	metaP, strP, condP = -1, -1, -1
	p := 0
	for p < len(body) {
		c := body[p]
		switch c {
		case '"':
			p++
			for p < len(body) {
				if body[p] == '\\' && p+1 < len(body) {
					p += 2
					continue
				}
				if body[p] == '"' {
					p++
					break
				}
				p++
			}
		case '/':
			if prevNonWSIsAssign(body, p) {
				p++
				for p < len(body) {
					if body[p] == '\\' && p+1 < len(body) {
						p += 2
						continue
					}
					if body[p] == '/' {
						p++
						break
					}
					p++
				}
			} else {
				p++
			}
		case '{':
			// hex 块 — 找匹配 }
			p++
			depth := 1
			for p < len(body) && depth > 0 {
				if body[p] == '{' {
					depth++
				} else if body[p] == '}' {
					depth--
				}
				p++
			}
		default:
			if metaP < 0 && matchSectionKeyword(body, p, "meta:") {
				metaP = p
				p += len("meta:")
				continue
			}
			if strP < 0 && matchSectionKeyword(body, p, "strings:") {
				strP = p
				p += len("strings:")
				continue
			}
			if condP < 0 && matchSectionKeyword(body, p, "condition:") {
				condP = p
				p += len("condition:")
				continue
			}
			p++
		}
	}
	return
}

func matchSectionKeyword(s string, p int, kw string) bool {
	if p+len(kw) > len(s) {
		return false
	}
	if s[p:p+len(kw)] != kw {
		return false
	}
	// 前必须是非 ident (避免误识别 "foometa:")
	if p > 0 && isIdentChar(s[p-1]) {
		return false
	}
	return true
}

// parseStringsSection — 按 `$id =` 边界切, 每段是一条 string 声明
// 例如 "$a = \"x\" $b = { 4D 5A } $c = /re/i"
func parseStringsSection(body string, r *YaraRule) error {
	// 找所有 `$` (top-level) 作为段分隔
	type pos struct{ at int }
	var starts []pos
	p := 0
	for p < len(body) {
		c := body[p]
		switch c {
		case '"':
			p++
			for p < len(body) {
				if body[p] == '\\' && p+1 < len(body) {
					p += 2
					continue
				}
				if body[p] == '"' {
					p++
					break
				}
				p++
			}
		case '/':
			if prevNonWSIsAssign(body, p) {
				p++
				for p < len(body) {
					if body[p] == '\\' && p+1 < len(body) {
						p += 2
						continue
					}
					if body[p] == '/' {
						p++
						break
					}
					p++
				}
			} else {
				p++
			}
		case '{':
			p++
			depth := 1
			for p < len(body) && depth > 0 {
				if body[p] == '{' {
					depth++
				} else if body[p] == '}' {
					depth--
				}
				p++
			}
		case '$':
			// $ 须在段首位置 (前为 ws 或起点)
			if p == 0 || isWS(body[p-1]) {
				starts = append(starts, pos{p})
			}
			p++
		default:
			p++
		}
	}
	for i, s := range starts {
		end := len(body)
		if i+1 < len(starts) {
			end = starts[i+1].at
		}
		line := strings.TrimSpace(body[s.at:end])
		ys, err := parseStringLine(line)
		if err != nil {
			return err
		}
		if ys != nil {
			r.Strings = append(r.Strings, *ys)
		}
	}
	return nil
}

func isWS(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r'
}

// stripComments — 移除 // 行注释 与 /* … */ 块注释 (字符串外)
func stripComments(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	i := 0
	inStr := false
	inRe := false
	inHex := false
	for i < len(s) {
		c := s[i]
		if inStr {
			b.WriteByte(c)
			if c == '\\' && i+1 < len(s) {
				b.WriteByte(s[i+1])
				i += 2
				continue
			}
			if c == '"' {
				inStr = false
			}
			i++
			continue
		}
		if inRe {
			b.WriteByte(c)
			if c == '\\' && i+1 < len(s) {
				b.WriteByte(s[i+1])
				i += 2
				continue
			}
			if c == '/' {
				inRe = false
			}
			i++
			continue
		}
		if inHex {
			b.WriteByte(c)
			if c == '}' {
				inHex = false
			}
			i++
			continue
		}
		// 行注释
		if c == '/' && i+1 < len(s) && s[i+1] == '/' {
			for i < len(s) && s[i] != '\n' {
				i++
			}
			continue
		}
		// 块注释
		if c == '/' && i+1 < len(s) && s[i+1] == '*' {
			i += 2
			for i+1 < len(s) && !(s[i] == '*' && s[i+1] == '/') {
				i++
			}
			i += 2
			continue
		}
		if c == '"' {
			inStr = true
			b.WriteByte(c)
			i++
			continue
		}
		if c == '/' {
			// 可能是正则开头: 仅在 = / 或空白后视为正则
			inRe = true
			b.WriteByte(c)
			i++
			continue
		}
		if c == '{' {
			inHex = true
			b.WriteByte(c)
			i++
			continue
		}
		b.WriteByte(c)
		i++
	}
	return b.String()
}

// parseStringLine — 解析 $id = "text" [mods]  或  $id = { hex }  或  $id = /regex/[mods]
func parseStringLine(line string) (*yaraString, error) {
	if !strings.HasPrefix(line, "$") {
		return nil, nil
	}
	eq := strings.IndexByte(line, '=')
	if eq < 0 {
		return nil, fmt.Errorf("字符串行缺少 '=': %q", line)
	}
	id := strings.TrimSpace(line[1:eq])
	if id == "" {
		return nil, fmt.Errorf("空字符串 id: %q", line)
	}
	rest := strings.TrimSpace(line[eq+1:])
	if rest == "" {
		return nil, fmt.Errorf("空字符串体: %q", line)
	}
	s := &yaraString{id: id}
	switch rest[0] {
	case '"':
		end := findStringEnd(rest)
		if end < 0 {
			return nil, fmt.Errorf("text 字符串未闭合: %q", line)
		}
		text, err := unquote(rest[:end+1])
		if err != nil {
			return nil, err
		}
		mods := strings.TrimSpace(rest[end+1:])
		nocase := strings.Contains(mods, "nocase")
		pat := regexp.QuoteMeta(text)
		if nocase {
			pat = "(?i)" + pat
		}
		re, err := regexp.Compile(pat)
		if err != nil {
			return nil, fmt.Errorf("$%s: 编译文本失败: %w", id, err)
		}
		s.regex = re
	case '{':
		end := strings.LastIndexByte(rest, '}')
		if end <= 0 {
			return nil, fmt.Errorf("hex 字符串未闭合: %q", line)
		}
		toks, err := tokenizeHex(rest[1:end])
		if err != nil {
			return nil, fmt.Errorf("$%s: hex 解析失败: %w", id, err)
		}
		if len(toks) == 0 {
			return nil, fmt.Errorf("$%s: hex 模式为空", id)
		}
		s.hex = toks
	case '/':
		// 找配对的 / (跳过 \/)
		end := findRegexEnd(rest)
		if end < 0 {
			return nil, fmt.Errorf("正则未闭合: %q", line)
		}
		body := rest[1:end]
		mods := strings.TrimSpace(rest[end+1:])
		var flags strings.Builder
		flags.WriteString("(?")
		// 默认开启 s (. 匹配 \n) 以贴近 YARA 二进制扫描语义
		hasI := strings.Contains(mods, "i")
		hasS := strings.Contains(mods, "s")
		if hasI {
			flags.WriteByte('i')
		}
		// 默认 dotall (YARA 在二进制流上 . 匹配任意, 等价 (?s))
		if hasS || !hasS {
			flags.WriteByte('s')
		}
		flags.WriteByte(')')
		re, err := regexp.Compile(flags.String() + body)
		if err != nil {
			return nil, fmt.Errorf("$%s: 编译正则失败: %w", id, err)
		}
		s.regex = re
	default:
		return nil, fmt.Errorf("未识别的字符串形式: %q", line)
	}
	return s, nil
}

func findStringEnd(s string) int {
	if len(s) == 0 || s[0] != '"' {
		return -1
	}
	for i := 1; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
			continue
		}
		if s[i] == '"' {
			return i
		}
	}
	return -1
}

func findRegexEnd(s string) int {
	if len(s) == 0 || s[0] != '/' {
		return -1
	}
	for i := 1; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
			continue
		}
		if s[i] == '/' {
			return i
		}
	}
	return -1
}

func unquote(q string) (string, error) {
	if len(q) < 2 || q[0] != '"' || q[len(q)-1] != '"' {
		return "", fmt.Errorf("非引号字符串: %q", q)
	}
	inner := q[1 : len(q)-1]
	var b strings.Builder
	for i := 0; i < len(inner); i++ {
		c := inner[i]
		if c != '\\' || i+1 >= len(inner) {
			b.WriteByte(c)
			continue
		}
		i++
		switch inner[i] {
		case 'n':
			b.WriteByte('\n')
		case 't':
			b.WriteByte('\t')
		case 'r':
			b.WriteByte('\r')
		case '\\':
			b.WriteByte('\\')
		case '"':
			b.WriteByte('"')
		case '0':
			b.WriteByte(0)
		case 'x':
			if i+2 >= len(inner) {
				return "", fmt.Errorf("\\x 转义不全")
			}
			v, err := strconv.ParseUint(inner[i+1:i+3], 16, 8)
			if err != nil {
				return "", err
			}
			b.WriteByte(byte(v))
			i += 2
		default:
			b.WriteByte('\\')
			b.WriteByte(inner[i])
		}
	}
	return b.String(), nil
}

// ─── hex pattern → Go regexp pattern ───
//
// 翻译规则:
//   单字节 4D       → \x4d
//   ??              → .              (在 (?s) 下匹配任意)
//   [N]             → .{N}
//   [N-M]           → .{N,M}
//   [-]             → .*?            (lazy; 否则 N-N 容易爆)
//   ( A B | C D )   → (?:\xA\xB|\xC\xD)
//
// 注: 大小写不敏感对 hex 无意义, 全按二进制等价处理

type hexTok struct {
	kind hexTokKind
	// kByte
	b byte
	// kJump
	minN, maxN int // maxN<0 = ∞
	// kAlt: 各分支 = 子 token 流
	alts [][]hexTok
}

type hexTokKind int

const (
	kByte hexTokKind = iota
	kWild
	kJump
	kAlt
)

func tokenizeHex(body string) ([]hexTok, error) {
	body = strings.TrimSpace(body)
	pos := 0
	return parseHexTokens(body, &pos, 0)
}

// depth 用于 (...) 嵌套退出检测
func parseHexTokens(body string, pos *int, depth int) ([]hexTok, error) {
	var out []hexTok
	for *pos < len(body) {
		c := body[*pos]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			*pos++
		case c == ')':
			if depth == 0 {
				return nil, fmt.Errorf("hex: 多余的 ')' (pos=%d)", *pos)
			}
			return out, nil
		case c == '|':
			if depth == 0 {
				return nil, fmt.Errorf("hex: 顶层 '|' 非法 (pos=%d)", *pos)
			}
			return out, nil
		case c == '(':
			*pos++
			alt, err := parseHexAlt(body, pos)
			if err != nil {
				return nil, err
			}
			out = append(out, hexTok{kind: kAlt, alts: alt})
		case c == '[':
			j, err := parseHexJump(body, pos)
			if err != nil {
				return nil, err
			}
			out = append(out, j)
		case c == '?':
			if *pos+1 >= len(body) || body[*pos+1] != '?' {
				return nil, fmt.Errorf("hex: 单个 '?' 非法, 期望 '??'  (pos=%d)", *pos)
			}
			out = append(out, hexTok{kind: kWild})
			*pos += 2
		case isHexDigit(c):
			if *pos+1 >= len(body) || !isHexDigit(body[*pos+1]) {
				return nil, fmt.Errorf("hex: 字节须 2 位 hex (pos=%d)", *pos)
			}
			b, err := hexByte(body[*pos : *pos+2])
			if err != nil {
				return nil, err
			}
			out = append(out, hexTok{kind: kByte, b: b})
			*pos += 2
		default:
			return nil, fmt.Errorf("hex: 非法字符 %q (pos=%d)", c, *pos)
		}
	}
	return out, nil
}

func parseHexAlt(body string, pos *int) ([][]hexTok, error) {
	var alts [][]hexTok
	for {
		toks, err := parseHexTokens(body, pos, 1)
		if err != nil {
			return nil, err
		}
		alts = append(alts, toks)
		if *pos >= len(body) {
			return nil, errors.New("hex: 选择 '(' 未关闭")
		}
		if body[*pos] == '|' {
			*pos++
			continue
		}
		if body[*pos] == ')' {
			*pos++
			return alts, nil
		}
		return nil, fmt.Errorf("hex: 选择体内非法 %q (pos=%d)", body[*pos], *pos)
	}
}

func parseHexJump(body string, pos *int) (hexTok, error) {
	if body[*pos] != '[' {
		return hexTok{}, fmt.Errorf("hex: 期望 '['")
	}
	end := strings.IndexByte(body[*pos:], ']')
	if end < 0 {
		return hexTok{}, errors.New("hex: '[' 未关闭")
	}
	inner := strings.TrimSpace(body[*pos+1 : *pos+end])
	*pos += end + 1
	if inner == "" || inner == "-" {
		return hexTok{kind: kJump, minN: 0, maxN: -1}, nil
	}
	if !strings.Contains(inner, "-") {
		n, err := strconv.Atoi(inner)
		if err != nil {
			return hexTok{}, fmt.Errorf("hex jump: %q 不是数字", inner)
		}
		return hexTok{kind: kJump, minN: n, maxN: n}, nil
	}
	parts := strings.SplitN(inner, "-", 2)
	mn, err := strconv.Atoi(strings.TrimSpace(parts[0]))
	if err != nil {
		return hexTok{}, fmt.Errorf("hex jump min: %w", err)
	}
	maxStr := strings.TrimSpace(parts[1])
	if maxStr == "" {
		return hexTok{kind: kJump, minN: mn, maxN: -1}, nil
	}
	mx, err := strconv.Atoi(maxStr)
	if err != nil {
		return hexTok{}, fmt.Errorf("hex jump max: %w", err)
	}
	if mx < mn {
		return hexTok{}, fmt.Errorf("hex jump: max<%d min=%d", mx, mn)
	}
	return hexTok{kind: kJump, minN: mn, maxN: mx}, nil
}

func isHexDigit(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func hexByte(s string) (byte, error) {
	if len(s) != 2 {
		return 0, fmt.Errorf("hex byte 长度: %q", s)
	}
	hi, e1 := hexDigit(s[0])
	if e1 != nil {
		return 0, e1
	}
	lo, e2 := hexDigit(s[1])
	if e2 != nil {
		return 0, e2
	}
	return hi<<4 | lo, nil
}

func hexDigit(c byte) (byte, error) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', nil
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, nil
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, nil
	}
	return 0, fmt.Errorf("非 hex 字符: %q", c)
}

// ─── condition parser (递归下降) ───
//
// 语法 (M7.1):
//   expr   := orExpr
//   orExpr := andExpr ('or' andExpr)*
//   andExpr:= atom    ('and' atom)*
//   atom   := '(' expr ')'
//          |  '$' IDENT
//          |  NUMBER 'of' ofRhs
//          |  'any' 'of' ofRhs
//          |  'all' 'of' ofRhs
//   ofRhs  := 'them' | '(' '$' IDENT (',' '$' IDENT)* ')'

type condParser struct {
	toks []string
	pos  int
}

func parseCondition(s string, strs []yaraString) (yaraCond, error) {
	toks, err := tokenizeCond(s)
	if err != nil {
		return yaraCond{}, err
	}
	p := &condParser{toks: toks}
	c, err := p.parseExpr()
	if err != nil {
		return yaraCond{}, err
	}
	if p.pos < len(p.toks) {
		return yaraCond{}, fmt.Errorf("condition 多余 token: %v", p.toks[p.pos:])
	}
	return c, nil
}

func tokenizeCond(s string) ([]string, error) {
	var out []string
	i := 0
	for i < len(s) {
		c := s[i]
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' {
			i++
			continue
		}
		// 标点 / 单字符
		if c == '(' || c == ')' || c == ',' || c == '.' || c == '[' || c == ']' {
			out = append(out, string(c))
			i++
			continue
		}
		// 比较运算符: == != >= <= > <
		if c == '=' && i+1 < len(s) && s[i+1] == '=' {
			out = append(out, "==")
			i += 2
			continue
		}
		if c == '!' && i+1 < len(s) && s[i+1] == '=' {
			out = append(out, "!=")
			i += 2
			continue
		}
		if c == '>' || c == '<' {
			if i+1 < len(s) && s[i+1] == '=' {
				out = append(out, s[i:i+2])
				i += 2
				continue
			}
			out = append(out, string(c))
			i++
			continue
		}
		// 字符串字面值 "..."
		if c == '"' {
			end := i + 1
			for end < len(s) {
				if s[end] == '\\' && end+1 < len(s) {
					end += 2
					continue
				}
				if s[end] == '"' {
					break
				}
				end++
			}
			if end >= len(s) {
				return nil, fmt.Errorf("condition: 字符串未闭合 (pos=%d)", i)
			}
			// 含引号原样作为一个 token, 求值时再 unquote
			out = append(out, s[i:end+1])
			i = end + 1
			continue
		}
		// $ 前缀字符串引用
		if c == '$' {
			j := i + 1
			for j < len(s) && (isIdentChar(s[j]) || s[j] == '*') {
				j++
			}
			out = append(out, s[i:j])
			i = j
			continue
		}
		// 数字: 整数 / hex (0x...) / 浮点 (含 . 一次)
		if c >= '0' && c <= '9' {
			j := i
			// hex
			if c == '0' && j+1 < len(s) && (s[j+1] == 'x' || s[j+1] == 'X') {
				j += 2
				for j < len(s) && isHexDigit(s[j]) {
					j++
				}
				out = append(out, s[i:j])
				i = j
				continue
			}
			seenDot := false
			for j < len(s) {
				if s[j] >= '0' && s[j] <= '9' {
					j++
					continue
				}
				if s[j] == '.' && !seenDot && j+1 < len(s) && s[j+1] >= '0' && s[j+1] <= '9' {
					seenDot = true
					j++
					continue
				}
				break
			}
			out = append(out, s[i:j])
			i = j
			continue
		}
		if isIdentChar(c) {
			j := i
			for j < len(s) && isIdentChar(s[j]) {
				j++
			}
			// 保留模块名大小写, 但关键字 (and/or/of/them/any/all/not) 转小写做匹配
			tok := s[i:j]
			lt := strings.ToLower(tok)
			switch lt {
			case "and", "or", "of", "them", "any", "all", "not", "true", "false":
				out = append(out, lt)
			default:
				out = append(out, tok) // 保持原大小写: 模块名/字段名
			}
			i = j
			continue
		}
		return nil, fmt.Errorf("condition: 非法字符 %q (pos=%d)", c, i)
	}
	return out, nil
}

func isIdentChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
}

func (p *condParser) peek() string {
	if p.pos >= len(p.toks) {
		return ""
	}
	return p.toks[p.pos]
}

func (p *condParser) consume() string {
	if p.pos >= len(p.toks) {
		return ""
	}
	t := p.toks[p.pos]
	p.pos++
	return t
}

func (p *condParser) expect(t string) error {
	if p.peek() != t {
		return fmt.Errorf("condition: 期望 %q, 实得 %q", t, p.peek())
	}
	p.pos++
	return nil
}

func (p *condParser) parseExpr() (yaraCond, error) {
	return p.parseOr()
}

func (p *condParser) parseOr() (yaraCond, error) {
	left, err := p.parseAnd()
	if err != nil {
		return yaraCond{}, err
	}
	if p.peek() != "or" {
		return left, nil
	}
	out := yaraCond{op: condOr, children: []yaraCond{left}}
	for p.peek() == "or" {
		p.consume()
		right, err := p.parseAnd()
		if err != nil {
			return yaraCond{}, err
		}
		out.children = append(out.children, right)
	}
	return out, nil
}

func (p *condParser) parseAnd() (yaraCond, error) {
	left, err := p.parseCmp()
	if err != nil {
		return yaraCond{}, err
	}
	if p.peek() != "and" {
		return left, nil
	}
	out := yaraCond{op: condAnd, children: []yaraCond{left}}
	for p.peek() == "and" {
		p.consume()
		right, err := p.parseCmp()
		if err != nil {
			return yaraCond{}, err
		}
		out.children = append(out.children, right)
	}
	return out, nil
}

// parseCmp — 比较层 (在 and 与原子之间)
// 优先尝试 parseAtom (现有 cond 原子: $id, any/all of, N of, (expr)); 失败则当 value-expr 走比较
// 注意: $id 是 bool-typed cond, 不能跟比较运算符; 比较只在 value-expr 之间
func (p *condParser) parseCmp() (yaraCond, error) {
	t := p.peek()
	// 现有 cond 原子: 不走比较
	if t == "(" || strings.HasPrefix(t, "$") || t == "any" || t == "all" {
		return p.parseAtom()
	}
	// "N of ..." 也是 cond 原子: 当后面是 "of" 时才是
	if isDigits(t) && p.peekN(1) == "of" {
		return p.parseAtom()
	}
	// 否则尝试 value-expr OP value-expr
	left, err := p.parseValue()
	if err != nil {
		return yaraCond{}, err
	}
	opTok := p.peek()
	if !isCmpOp(opTok) {
		return yaraCond{}, fmt.Errorf("condition: 表达式 %q 后须跟比较运算符 (==, !=, <, <=, >, >=)", flattenValue(left))
	}
	p.consume()
	right, err := p.parseValue()
	if err != nil {
		return yaraCond{}, err
	}
	return yaraCond{
		op:  condCompare,
		cmp: &cmpExpr{op: opTok, left: left, right: right},
	}, nil
}

func (p *condParser) peekN(n int) string {
	if p.pos+n >= len(p.toks) {
		return ""
	}
	return p.toks[p.pos+n]
}

func isCmpOp(t string) bool {
	switch t {
	case "==", "!=", ">", ">=", "<", "<=":
		return true
	}
	return false
}

// parseAtom — 现有 cond 原子 (布尔值)
func (p *condParser) parseAtom() (yaraCond, error) {
	t := p.peek()
	if t == "" {
		return yaraCond{}, errors.New("condition: 意外结束")
	}
	if t == "(" {
		p.consume()
		c, err := p.parseExpr()
		if err != nil {
			return yaraCond{}, err
		}
		if err := p.expect(")"); err != nil {
			return yaraCond{}, err
		}
		return c, nil
	}
	if strings.HasPrefix(t, "$") {
		p.consume()
		return yaraCond{op: condStringRef, stringID: t[1:]}, nil
	}
	if t == "any" || t == "all" {
		p.consume()
		if err := p.expect("of"); err != nil {
			return yaraCond{}, err
		}
		subset, err := p.parseOfRhs()
		if err != nil {
			return yaraCond{}, err
		}
		if t == "any" {
			if len(subset) == 0 {
				return yaraCond{op: condAnyOf}, nil
			}
			return yaraCond{op: condNOf, count: 1, subset: subset}, nil
		}
		// "all"
		if len(subset) == 0 {
			return yaraCond{op: condAllOf}, nil
		}
		return yaraCond{op: condNOf, count: len(subset), subset: subset}, nil
	}
	if isDigits(t) {
		n, _ := strconv.Atoi(t)
		p.consume()
		if err := p.expect("of"); err != nil {
			return yaraCond{}, err
		}
		subset, err := p.parseOfRhs()
		if err != nil {
			return yaraCond{}, err
		}
		return yaraCond{op: condNOf, count: n, subset: subset}, nil
	}
	return yaraCond{}, fmt.Errorf("condition: 不支持的原子 %q", t)
}

// parseValue — 解析一个 value-expr (字面值 / filesize / module.field / module.func(...))
func (p *condParser) parseValue() (*valueExpr, error) {
	t := p.peek()
	if t == "" {
		return nil, errors.New("condition: value-expr 意外结束")
	}
	// 字符串字面值
	if len(t) >= 2 && t[0] == '"' && t[len(t)-1] == '"' {
		p.consume()
		s, err := unquote(t)
		if err != nil {
			return nil, err
		}
		return &valueExpr{kind: valString, strVal: s}, nil
	}
	// 数字 / hex / 浮点
	if t != "" && (t[0] >= '0' && t[0] <= '9') {
		p.consume()
		if strings.HasPrefix(t, "0x") || strings.HasPrefix(t, "0X") {
			n, err := strconv.ParseInt(t[2:], 16, 64)
			if err != nil {
				return nil, fmt.Errorf("非法 hex 数 %q: %w", t, err)
			}
			return &valueExpr{kind: valInt, intVal: n}, nil
		}
		if strings.Contains(t, ".") {
			f, err := strconv.ParseFloat(t, 64)
			if err != nil {
				return nil, fmt.Errorf("非法浮点数 %q: %w", t, err)
			}
			return &valueExpr{kind: valFloat, fltVal: f}, nil
		}
		n, err := strconv.ParseInt(t, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("非法整数 %q: %w", t, err)
		}
		return &valueExpr{kind: valInt, intVal: n}, nil
	}
	// 否则视为 ident_chain (module.field 或 filesize 或 module.fn(...))
	if !isIdentStart(t) {
		return nil, fmt.Errorf("condition: 不识别的 value-expr token %q", t)
	}
	return p.parseIdentChain()
}

func (p *condParser) parseIdentChain() (*valueExpr, error) {
	first := p.consume()
	idents := []string{first}
	for p.peek() == "." {
		p.consume()
		nxt := p.peek()
		if !isIdentStart(nxt) {
			return nil, fmt.Errorf("condition: '.' 后须 ident, 实得 %q", nxt)
		}
		idents = append(idents, p.consume())
	}
	// 函数调用?
	if p.peek() == "(" {
		p.consume()
		var args []*valueExpr
		if p.peek() != ")" {
			for {
				v, err := p.parseValue()
				if err != nil {
					return nil, err
				}
				args = append(args, v)
				if p.peek() == "," {
					p.consume()
					continue
				}
				break
			}
		}
		if err := p.expect(")"); err != nil {
			return nil, err
		}
		return &valueExpr{kind: valFnCall, idents: idents, args: args}, nil
	}
	// 数组下标?  (单层数字下标; module.field[N])
	ve := &valueExpr{kind: valIdentChain, idents: idents}
	if p.peek() == "[" {
		p.consume()
		if !isDigits(p.peek()) {
			return nil, fmt.Errorf("condition: '[' 后须整数下标, 实得 %q", p.peek())
		}
		n, _ := strconv.Atoi(p.consume())
		if err := p.expect("]"); err != nil {
			return nil, err
		}
		ve.hasIdx = true
		ve.index = n
		// 下标后还可能继续 ident 链 (e.g. pe.sections[0].name)
		for p.peek() == "." {
			p.consume()
			nxt := p.peek()
			if !isIdentStart(nxt) {
				return nil, fmt.Errorf("condition: '.' 后须 ident, 实得 %q", nxt)
			}
			ve.idents = append(ve.idents, p.consume())
		}
	}
	return ve, nil
}

func isIdentStart(t string) bool {
	if t == "" {
		return false
	}
	c := t[0]
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
}

// flattenValue — 错误信息友好打印 value-expr
func flattenValue(v *valueExpr) string {
	if v == nil {
		return "?"
	}
	switch v.kind {
	case valInt:
		return strconv.FormatInt(v.intVal, 10)
	case valFloat:
		return strconv.FormatFloat(v.fltVal, 'g', -1, 64)
	case valString:
		return fmt.Sprintf("%q", v.strVal)
	case valIdentChain:
		s := strings.Join(v.idents, ".")
		if v.hasIdx {
			s += fmt.Sprintf("[%d]", v.index)
		}
		return s
	case valFnCall:
		return strings.Join(v.idents, ".") + "(...)"
	}
	return "?"
}

// 返回 subset; 空 = "them" (即全部字符串)
func (p *condParser) parseOfRhs() ([]string, error) {
	if p.peek() == "them" {
		p.consume()
		return nil, nil
	}
	if p.peek() != "(" {
		return nil, fmt.Errorf("of 期望 'them' 或 '(', 实得 %q", p.peek())
	}
	p.consume()
	var ids []string
	for {
		t := p.peek()
		if !strings.HasPrefix(t, "$") {
			return nil, fmt.Errorf("of 子集期望 $id, 实得 %q", t)
		}
		p.consume()
		ids = append(ids, t[1:])
		if p.peek() == "," {
			p.consume()
			continue
		}
		break
	}
	if err := p.expect(")"); err != nil {
		return nil, err
	}
	return ids, nil
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// init — 占位以避免 unused import 警告
func init() {
	_ = unicode.IsLetter
}
