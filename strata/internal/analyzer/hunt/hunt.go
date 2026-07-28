// Package hunt — 离线 SQL 风格狩猎 (对 L0 索引做即席查询)
//
// 不引 SQLite, 自实现极简表达式引擎; 支持的字段/运算符:
//   字段: path, size, mode, uid, gid, mtime, atime, ctime, btime, link_to, nlink
//   运算符: == / != / > / >= / < / <= / LIKE (% 通配) / AND / OR
//   字面: 数字 / "字符串" / now-Ns/m/h/d / 0xHEX
//
// 例:
//   strata hunt evidence/ "path LIKE '/tmp/%' AND (mode & 0111) != 0 AND mtime > now-48h"
//   strata hunt evidence/ "size > 1048576 AND path LIKE '/home/%/.ssh/%'"
//   strata hunt evidence/ "uid == 0 AND path LIKE '/home/%'"
package hunt

import (
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"strata/internal/analyzer/evidence"
	"strata/internal/collector/index"
)

// Run — 主入口
// 输出: 命中条目流式打印到 out(每行一个 path + 关键字段)
func Run(bundleDir, query string, out io.Writer) (int, error) {
	b, err := evidence.Load(bundleDir, evidence.LoadOpts{NoVerify: false})
	if err != nil {
		return 0, err
	}
	if b.IndexJSONLPath == "" {
		return 0, fmt.Errorf("证据包内无 index.jsonl, 无法 hunt")
	}
	expr, err := parseExpr(query)
	if err != nil {
		return 0, fmt.Errorf("查询语法错误: %w", err)
	}
	hits := 0
	err = evidence.StreamIndex(b.IndexJSONLPath, func(e *index.FileEntry) bool {
		if !expr.eval(e) {
			return true
		}
		hits++
		fmt.Fprintf(out, "%s\t%d\t0%o\tuid=%d\t%s\n",
			timeFmt(e.MtimeNs), e.Size, e.Mode&0o777, e.UID, e.Path)
		return true
	})
	return hits, err
}

func timeFmt(ns int64) string {
	if ns == 0 {
		return "-"
	}
	return time.Unix(0, ns).UTC().Format("2006-01-02T15:04:05Z")
}

// ─── 极简表达式引擎 ───
// 语法 (递归下降):
//   expr   ::= or
//   or     ::= and ('OR' and)*
//   and    ::= unary ('AND' unary)*
//   unary  ::= '(' expr ')' | atom
//   atom   ::= field op value
//   op     ::= == | != | > | >= | < | <= | LIKE | & (位与, 后接 != 0)
//
// 简化: 用空格分词 + 单字符引号识别;
//   "path LIKE '/tmp/%'"  → 三 token
//   "(mode & 0111) != 0"  → 七 token

type node interface{ eval(e *index.FileEntry) bool }

type orN struct{ ch []node }
type andN struct{ ch []node }
type cmpN struct {
	field string
	op    string
	value interface{} // int64 / string / bool
}

func (o *orN) eval(e *index.FileEntry) bool {
	for _, c := range o.ch {
		if c.eval(e) {
			return true
		}
	}
	return false
}
func (a *andN) eval(e *index.FileEntry) bool {
	for _, c := range a.ch {
		if !c.eval(e) {
			return false
		}
	}
	return true
}
func (c *cmpN) eval(e *index.FileEntry) bool { return evalCmp(c, e) }

func parseExpr(q string) (node, error) {
	tokens := tokenize(q)
	p := &parser{tokens: tokens}
	n, err := p.parseOr()
	if err != nil {
		return nil, err
	}
	if p.pos != len(p.tokens) {
		return nil, fmt.Errorf("末尾多余 token: %v", p.tokens[p.pos:])
	}
	return n, nil
}

type parser struct {
	tokens []string
	pos    int
}

func (p *parser) peek() string {
	if p.pos >= len(p.tokens) {
		return ""
	}
	return p.tokens[p.pos]
}
func (p *parser) take() string {
	t := p.peek()
	p.pos++
	return t
}

func (p *parser) parseOr() (node, error) {
	left, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	if strings.EqualFold(p.peek(), "OR") {
		o := &orN{ch: []node{left}}
		for strings.EqualFold(p.peek(), "OR") {
			p.take()
			n, err := p.parseAnd()
			if err != nil {
				return nil, err
			}
			o.ch = append(o.ch, n)
		}
		return o, nil
	}
	return left, nil
}
func (p *parser) parseAnd() (node, error) {
	left, err := p.parseUnary()
	if err != nil {
		return nil, err
	}
	if strings.EqualFold(p.peek(), "AND") {
		a := &andN{ch: []node{left}}
		for strings.EqualFold(p.peek(), "AND") {
			p.take()
			n, err := p.parseUnary()
			if err != nil {
				return nil, err
			}
			a.ch = append(a.ch, n)
		}
		return a, nil
	}
	return left, nil
}
func (p *parser) parseUnary() (node, error) {
	if p.peek() == "(" {
		p.take()
		n, err := p.parseOr()
		if err != nil {
			return nil, err
		}
		if p.take() != ")" {
			return nil, fmt.Errorf("缺少右括号")
		}
		return n, nil
	}
	return p.parseAtom()
}

// 原子: field op value  或  (field & N) != 0
func (p *parser) parseAtom() (node, error) {
	field := p.take()
	op := p.take()
	// 位与: field & N != 0 → 当成特殊 op "bitand!=0"
	if op == "&" {
		bitsTok := p.take()
		bits, err := parseNum(bitsTok)
		if err != nil {
			return nil, err
		}
		cmpOp := p.take()
		zeroTok := p.take()
		if cmpOp != "!=" || zeroTok != "0" {
			return nil, fmt.Errorf("位与表达式应为 'field & N != 0', 实得 '%s %s'", cmpOp, zeroTok)
		}
		return &cmpN{field: field, op: "bitand!=0", value: bits}, nil
	}
	valTok := p.take()
	val, err := parseValue(valTok)
	if err != nil {
		return nil, err
	}
	return &cmpN{field: field, op: op, value: val}, nil
}

func parseValue(tok string) (interface{}, error) {
	if len(tok) >= 2 && (tok[0] == '\'' || tok[0] == '"') {
		return tok[1 : len(tok)-1], nil
	}
	// now-Ns/m/h/d  或  now
	if strings.HasPrefix(tok, "now") {
		return parseTimeExpr(tok)
	}
	n, err := parseNum(tok)
	if err == nil {
		return n, nil
	}
	return tok, nil
}

func parseNum(s string) (int64, error) {
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		return strconv.ParseInt(s[2:], 16, 64)
	}
	if len(s) > 1 && s[0] == '0' && s[1] != '.' && !strings.ContainsAny(s, "89") {
		// 0111 之类八进制
		if v, err := strconv.ParseInt(s, 8, 64); err == nil {
			return v, nil
		}
	}
	return strconv.ParseInt(s, 10, 64)
}

// "now" 或 "now-1h" → Unix ns
func parseTimeExpr(s string) (int64, error) {
	now := time.Now().UnixNano()
	if s == "now" {
		return now, nil
	}
	if !strings.HasPrefix(s, "now-") {
		return 0, fmt.Errorf("时间表达式只支持 now / now-Nunit")
	}
	rest := s[4:]
	if len(rest) < 2 {
		return 0, fmt.Errorf("时间数量缺单位: %q", s)
	}
	unit := rest[len(rest)-1]
	numStr := rest[:len(rest)-1]
	n, err := strconv.Atoi(numStr)
	if err != nil {
		return 0, fmt.Errorf("时间数量非整数: %q", s)
	}
	var dur time.Duration
	switch unit {
	case 's':
		dur = time.Duration(n) * time.Second
	case 'm':
		dur = time.Duration(n) * time.Minute
	case 'h':
		dur = time.Duration(n) * time.Hour
	case 'd':
		dur = time.Duration(n) * 24 * time.Hour
	default:
		return 0, fmt.Errorf("时间单位仅支持 s/m/h/d, 实得 %q", string(unit))
	}
	return now - int64(dur), nil
}

// 词法: 空格切分 + 单/双引号保留 + 把 (/) 切成独立 token
func tokenize(q string) []string {
	var toks []string
	var cur strings.Builder
	inStr := byte(0)
	flush := func() {
		if cur.Len() > 0 {
			toks = append(toks, cur.String())
			cur.Reset()
		}
	}
	for i := 0; i < len(q); i++ {
		c := q[i]
		if inStr != 0 {
			cur.WriteByte(c)
			if c == inStr {
				flush()
				inStr = 0
			}
			continue
		}
		switch c {
		case ' ', '\t':
			flush()
		case '(', ')':
			flush()
			toks = append(toks, string(c))
		case '\'', '"':
			flush()
			cur.WriteByte(c)
			inStr = c
		default:
			cur.WriteByte(c)
		}
	}
	flush()
	return toks
}

// ─── eval ───

func evalCmp(c *cmpN, e *index.FileEntry) bool {
	switch c.field {
	case "path":
		return strOp(c.op, e.Path, c.value)
	case "link_to":
		return strOp(c.op, e.LinkTo, c.value)
	case "size":
		return numOp(c.op, e.Size, c.value)
	case "mode":
		return numOp(c.op, int64(e.Mode), c.value)
	case "uid":
		return numOp(c.op, int64(e.UID), c.value)
	case "gid":
		return numOp(c.op, int64(e.GID), c.value)
	case "nlink":
		return numOp(c.op, int64(e.Nlink), c.value)
	case "mtime":
		return numOp(c.op, e.MtimeNs, c.value)
	case "atime":
		return numOp(c.op, e.AtimeNs, c.value)
	case "ctime":
		return numOp(c.op, e.CtimeNs, c.value)
	case "btime":
		return numOp(c.op, e.BtimeNs, c.value)
	}
	return false
}

func strOp(op, left string, right interface{}) bool {
	r, _ := right.(string)
	switch op {
	case "==":
		return left == r
	case "!=":
		return left != r
	case "LIKE", "like":
		return likeMatch(left, r)
	}
	return false
}

func numOp(op string, left int64, right interface{}) bool {
	r, ok := right.(int64)
	if !ok {
		return false
	}
	switch op {
	case "==":
		return left == r
	case "!=":
		return left != r
	case ">":
		return left > r
	case ">=":
		return left >= r
	case "<":
		return left < r
	case "<=":
		return left <= r
	case "bitand!=0":
		return left&r != 0
	}
	return false
}

// SQL LIKE: % = 任意串, _ = 单字符
func likeMatch(s, pat string) bool {
	// 转为分段简单匹配, 避免引入正则
	parts := strings.Split(pat, "%")
	// 处理 _ 单字符匹配: 把每段 _ 视为占位
	pos := 0
	for i, seg := range parts {
		if i == 0 && !strings.HasPrefix(pat, "%") {
			// 必须从开头匹配
			if !segMatchPrefix(s[pos:], seg) {
				return false
			}
			pos += len(seg)
			continue
		}
		if i == len(parts)-1 && !strings.HasSuffix(pat, "%") {
			// 必须以此结尾
			return segMatchSuffix(s[pos:], seg)
		}
		// 任意位置匹配
		idx := segIndex(s[pos:], seg)
		if idx < 0 {
			return false
		}
		pos += idx + len(seg)
	}
	return true
}

func segMatchPrefix(s, seg string) bool {
	if len(s) < len(seg) {
		return false
	}
	for i := 0; i < len(seg); i++ {
		if seg[i] == '_' {
			continue
		}
		if s[i] != seg[i] {
			return false
		}
	}
	return true
}
func segMatchSuffix(s, seg string) bool {
	if len(s) < len(seg) {
		return false
	}
	off := len(s) - len(seg)
	for i := 0; i < len(seg); i++ {
		if seg[i] == '_' {
			continue
		}
		if s[off+i] != seg[i] {
			return false
		}
	}
	return true
}
func segIndex(s, seg string) int {
	if seg == "" {
		return 0
	}
	upto := len(s) - len(seg)
	for i := 0; i <= upto; i++ {
		if segMatchPrefix(s[i:], seg) {
			return i
		}
	}
	return -1
}

// 防止 os 包警告
var _ = os.Stdout
