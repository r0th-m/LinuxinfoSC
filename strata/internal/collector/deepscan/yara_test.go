package deepscan

import (
	"strings"
	"testing"
)

// helper: 用规则源 + 数据扫一次, 返回命中的规则名集合
func scanWith(t *testing.T, rules string, data []byte) map[string]bool {
	t.Helper()
	e, err := LoadRulesString(rules)
	if err != nil {
		t.Fatalf("LoadRulesString: %v", err)
	}
	matches := e.ScanBytes(data)
	out := map[string]bool{}
	for _, m := range matches {
		out[m.Rule] = true
	}
	return out
}

func mustParse(t *testing.T, rules string) *YaraEngine {
	t.Helper()
	e, err := LoadRulesString(rules)
	if err != nil {
		t.Fatalf("LoadRulesString: %v", err)
	}
	return e
}

// ─── 基础: text / nocase / 多规则 ───

func TestText_Basic(t *testing.T) {
	h := scanWith(t, `
rule R_eval {
  strings: $a = "eval("
  condition: $a
}`, []byte(`<?php eval($_POST['x']); ?>`))
	if !h["R_eval"] {
		t.Fatal("eval( 未命中")
	}
}

func TestText_NoCase(t *testing.T) {
	h := scanWith(t, `
rule R_Eval_NC {
  strings: $a = "EVAL" nocase
  condition: $a
}`, []byte(`some Eval here`))
	if !h["R_Eval_NC"] {
		t.Fatal("nocase 未命中")
	}
}

func TestText_NoMatch(t *testing.T) {
	h := scanWith(t, `
rule R_no {
  strings: $a = "needle"
  condition: $a
}`, []byte("haystack"))
	if h["R_no"] {
		t.Fatal("不应命中")
	}
}

// ─── hex: 字节 / 通配 ───

func TestHex_Exact(t *testing.T) {
	h := scanWith(t, `
rule R_mz { strings: $a = { 4D 5A 90 00 } condition: $a }`,
		[]byte{0x4D, 0x5A, 0x90, 0x00, 0xFF})
	if !h["R_mz"] {
		t.Fatal("MZ 未命中")
	}
}

func TestHex_Wildcard(t *testing.T) {
	h := scanWith(t, `
rule R_w { strings: $a = { 4D 5A ?? 00 } condition: $a }`,
		[]byte{0x4D, 0x5A, 0xAB, 0x00})
	if !h["R_w"] {
		t.Fatal("?? 未命中")
	}
}

// ─── M7.1 新增: hex 跳跃 ───

func TestHex_JumpFixed(t *testing.T) {
	// [4] = 跳 4 字节
	data := []byte{0x4D, 0x5A, 1, 2, 3, 4, 0x50, 0x45}
	h := scanWith(t, `
rule R_j { strings: $a = { 4D 5A [4] 50 45 } condition: $a }`, data)
	if !h["R_j"] {
		t.Fatal("[4] 跳跃未命中")
	}
}

func TestHex_JumpRange(t *testing.T) {
	data := []byte{0x4D, 0x5A, 1, 2, 3, 4, 5, 6, 0x50, 0x45}
	h := scanWith(t, `
rule R_jr { strings: $a = { 4D 5A [4-8] 50 45 } condition: $a }`, data)
	if !h["R_jr"] {
		t.Fatal("[4-8] 范围跳跃未命中")
	}
	// out of range
	data2 := []byte{0x4D, 0x5A, 1, 2, 0x50, 0x45} // 只 2 字节
	h2 := scanWith(t, `
rule R_jr { strings: $a = { 4D 5A [4-8] 50 45 } condition: $a }`, data2)
	if h2["R_jr"] {
		t.Fatal("[4-8] 不应命中 2 字节填充")
	}
}

func TestHex_JumpOpen(t *testing.T) {
	data := []byte{0x4D, 0x5A}
	for i := 0; i < 200; i++ {
		data = append(data, byte(i))
	}
	data = append(data, 0x50, 0x45)
	h := scanWith(t, `
rule R_jo { strings: $a = { 4D 5A [-] 50 45 } condition: $a }`, data)
	if !h["R_jo"] {
		t.Fatal("[-] 开放跳跃未命中")
	}
}

// ─── M7.1 新增: hex 选择 ───

func TestHex_Alt(t *testing.T) {
	rules := `
rule R_pe { strings: $a = { 4D 5A ( 4C 01 | 64 86 ) } condition: $a }`
	// i386 magic
	if h := scanWith(t, rules, []byte{0x4D, 0x5A, 0x4C, 0x01}); !h["R_pe"] {
		t.Fatal("PE32 magic 未命中")
	}
	// x64 magic
	if h := scanWith(t, rules, []byte{0x4D, 0x5A, 0x64, 0x86}); !h["R_pe"] {
		t.Fatal("PE32+ magic 未命中")
	}
	// 其它
	if h := scanWith(t, rules, []byte{0x4D, 0x5A, 0xAA, 0xBB}); h["R_pe"] {
		t.Fatal("不应命中其它 magic")
	}
}

func TestHex_AltWithJump(t *testing.T) {
	// 选择内可含跳跃
	rules := `
rule R_mix { strings: $a = { 4D ( 5A [2] 50 | 5B 00 ) } condition: $a }`
	// 分支 1: 4D 5A x x 50
	if h := scanWith(t, rules, []byte{0x4D, 0x5A, 0, 0, 0x50}); !h["R_mix"] {
		t.Fatal("alt 含 jump 分支 1 未命中")
	}
	// 分支 2: 4D 5B 00
	if h := scanWith(t, rules, []byte{0x4D, 0x5B, 0x00}); !h["R_mix"] {
		t.Fatal("alt 含 jump 分支 2 未命中")
	}
}

// ─── M7.1 新增: 正则 ───

func TestRegex_Basic(t *testing.T) {
	h := scanWith(t, `
rule R_re { strings: $a = /eval\s*\(/ condition: $a }`,
		[]byte(`x = eval (foo)`))
	if !h["R_re"] {
		t.Fatal("正则未命中")
	}
}

func TestRegex_CaseInsensitive(t *testing.T) {
	h := scanWith(t, `
rule R_rei { strings: $a = /backdoor/i condition: $a }`,
		[]byte(`a BackDoor here`))
	if !h["R_rei"] {
		t.Fatal("正则 i 修饰符未命中")
	}
}

// ─── condition: 嵌套括号 + and/or 优先级 ───

func TestCond_Parens(t *testing.T) {
	rules := `
rule R_p {
  strings:
    $a = "foo"
    $b = "bar"
    $c = "baz"
  condition: ($a or $b) and $c
}`
	if h := scanWith(t, rules, []byte("foo baz")); !h["R_p"] {
		t.Fatal("(foo|bar) and baz: foo+baz 应命中")
	}
	if h := scanWith(t, rules, []byte("bar baz")); !h["R_p"] {
		t.Fatal("bar+baz 应命中")
	}
	if h := scanWith(t, rules, []byte("foo bar")); h["R_p"] {
		t.Fatal("缺 baz 不应命中")
	}
}

func TestCond_AndOrPrecedence(t *testing.T) {
	// 标准 YARA 是 and 高于 or; 我们的 grammar 也保持: parseOr -> parseAnd
	rules := `
rule R_o {
  strings:
    $a = "A"
    $b = "B"
    $c = "C"
  condition: $a or $b and $c
}`
	// $b and $c 不成立; 但 $a 单独成立 → 整体真
	if h := scanWith(t, rules, []byte("only A here")); !h["R_o"] {
		t.Fatal("a or (b and c): a 单独应命中")
	}
	// $b and $c 成立 → 整体真
	if h := scanWith(t, rules, []byte("B and C")); !h["R_o"] {
		t.Fatal("a or (b and c): b+c 应命中")
	}
	// 只有 b 不成立
	if h := scanWith(t, rules, []byte("only B here")); h["R_o"] {
		t.Fatal("a or (b and c): 只 b 不应命中")
	}
}

// ─── condition: N of (...) ───

func TestCond_NOfThem(t *testing.T) {
	rules := `
rule R_n {
  strings:
    $a = "AA"
    $b = "BB"
    $c = "CC"
  condition: 2 of them
}`
	if h := scanWith(t, rules, []byte("AA + BB")); !h["R_n"] {
		t.Fatal("2 of them: AA+BB 应命中")
	}
	if h := scanWith(t, rules, []byte("only AA")); h["R_n"] {
		t.Fatal("只 AA 不应命中 2 of them")
	}
}

func TestCond_NOfSubset(t *testing.T) {
	rules := `
rule R_ns {
  strings:
    $a = "AA"
    $b = "BB"
    $c = "CC"
  condition: 2 of ($a, $b)
}`
	if h := scanWith(t, rules, []byte("AA + BB but no CC")); !h["R_ns"] {
		t.Fatal("2 of ($a,$b) 应命中 AA+BB")
	}
	if h := scanWith(t, rules, []byte("AA + CC")); h["R_ns"] {
		t.Fatal("AA+CC 不在子集应不命中")
	}
}

func TestCond_AnyAllOfThem(t *testing.T) {
	rules := `
rule R_any { strings: $a = "XX" $b = "YY" condition: any of them }
rule R_all { strings: $a = "XX" $b = "YY" condition: all of them }`
	if h := scanWith(t, rules, []byte("just XX here")); !h["R_any"] {
		t.Fatal("any of them: XX 应命中")
	}
	if h := scanWith(t, rules, []byte("just XX here")); h["R_all"] {
		t.Fatal("all of them: 缺 YY 不应命中")
	}
	if h := scanWith(t, rules, []byte("XX and YY")); !h["R_all"] {
		t.Fatal("all of them: XX+YY 应命中")
	}
}

// ─── 多规则 / 多字符串 一次扫 ───

func TestMultiRule(t *testing.T) {
	rules := `
rule R_a { strings: $a = "AAA" condition: $a }
rule R_b { strings: $b = "BBB" condition: $b }
`
	h := scanWith(t, rules, []byte("AAA and BBB"))
	if !h["R_a"] || !h["R_b"] {
		t.Fatalf("两规则应均命中, 实得 %v", h)
	}
}

// ─── 注释 / meta 段 ───

func TestComments(t *testing.T) {
	rules := `
// 行注释
/* 块
   注释 */
rule R_c {
  meta:
    author = "tester"
  strings:
    $a = "hello" // 行尾注释
  condition: $a
}`
	if h := scanWith(t, rules, []byte("say hello world")); !h["R_c"] {
		t.Fatal("有注释的规则未命中")
	}
}

// ─── 真实模式: webshell 探测 ───

func TestRealistic_WebShell(t *testing.T) {
	rules := `
rule WebShell_PHP_EvalPost {
  strings:
    $a = "eval(" nocase
    $b = /\$_(POST|GET|REQUEST|COOKIE)/
  condition: $a and $b
}`
	data := []byte(`<?php if(isset($_POST["cmd"])) { Eval($_POST["cmd"]); } ?>`)
	if h := scanWith(t, rules, data); !h["WebShell_PHP_EvalPost"] {
		t.Fatal("PHP webshell 模板未命中")
	}
}

// ─── 错误处理: 非法规则不让默默吞 ───

func TestError_UnclosedString(t *testing.T) {
	_, err := LoadRulesString(`rule R { strings: $a = "no end condition: $a }`)
	if err == nil {
		t.Fatal("未闭合的 text 字符串应报错")
	}
	if !strings.Contains(err.Error(), "未闭合") &&
		!strings.Contains(err.Error(), "未关闭") &&
		!strings.Contains(err.Error(), "缺少") {
		t.Fatalf("错误信息不友好: %v", err)
	}
}

func TestError_BadHex(t *testing.T) {
	_, err := LoadRulesString(`rule R { strings: $a = { ZZ } condition: $a }`)
	if err == nil {
		t.Fatal("非法 hex 应报错")
	}
}

func TestError_BadCondition(t *testing.T) {
	_, err := LoadRulesString(`rule R { strings: $a = "x" condition: $a and }`)
	if err == nil {
		t.Fatal("尾部 'and' 应报错")
	}
}

// ─── 引擎接口: 计数 / 空规则 ───

func TestEngine_EmptyRules(t *testing.T) {
	e := mustParse(t, ``)
	if e.RuleCount() != 0 {
		t.Fatalf("空规则源应 0 规则, 实得 %d", e.RuleCount())
	}
	if m := e.ScanBytes([]byte("anything")); len(m) != 0 {
		t.Fatalf("空规则集扫描应无命中, 实得 %v", m)
	}
}
