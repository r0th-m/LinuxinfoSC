// Strata YARA 模块函数支持 (M7.x: math + hash + elf + pe)
//
// 设计:
//   - module 是个轻量接口: 解析一次 → 缓存于 evalCtx, 比较多次复用
//   - 不引外部 dep: math 自实现, hash/elf/pe 用 Go stdlib (crypto/*, debug/elf, debug/pe)
//   - 不破坏 "零外部命令" (无 fork/exec) / "CGO=0" (纯 Go) / "轻依赖" (仍只 x/sys)
//
// 边界:
//   - 函数调用支持单层: math.entropy(0, filesize) ✓; math.entropy(0, filesize-1) ✗ (无算术)
//   - 字段访问支持单/双层: elf.number_of_sections ✓; pe.sections[0].name ✓
//   - 不支持迭代器 (any/all/for/of) 跨数组, 一律靠 [N] 下标
package deepscan

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"strings"
)

// evalCtx — condition 求值时的上下文 (绑定数据 + 缓存的 module 解析)
type evalCtx struct {
	data     []byte
	filesize int64
	hits     map[string]bool
	allIDs   []string

	// module 解析缓存 (lazy)
	elfInfo   *elfModInfo
	peInfo    *peModInfo
	elfErr    error
	peErr     error
	elfLoaded bool
	peLoaded  bool
}

// callModuleFunc — 调用 module.fn(args)
func callModuleFunc(ctx *evalCtx, idents []string, args []*valueExpr) (any, error) {
	if len(idents) < 2 {
		return nil, fmt.Errorf("函数调用须 module.fn 形式: %v", idents)
	}
	mod := idents[0]
	fn := idents[1]
	// 求值参数
	vargs := make([]any, 0, len(args))
	for _, a := range args {
		v, err := evalValue(ctx, a)
		if err != nil {
			return nil, err
		}
		vargs = append(vargs, v)
	}
	switch strings.ToLower(mod) {
	case "math":
		return modMathCall(ctx, fn, vargs)
	case "hash":
		return modHashCall(ctx, fn, vargs)
	case "pe":
		return modPeCall(ctx, fn, vargs)
	}
	return nil, fmt.Errorf("不支持的 module: %s", mod)
}

// readModuleField — 求 module.field 或 module.field.sub 或 module.array[N].field
func readModuleField(ctx *evalCtx, v *valueExpr) (any, error) {
	idents := v.idents
	if len(idents) == 0 {
		return nil, fmt.Errorf("空 ident chain")
	}
	// 单 ident: 内置变量
	if len(idents) == 1 {
		switch strings.ToLower(idents[0]) {
		case "filesize":
			return ctx.filesize, nil
		case "true":
			return int64(1), nil
		case "false":
			return int64(0), nil
		}
		return nil, fmt.Errorf("未知内置变量: %s", idents[0])
	}
	mod := strings.ToLower(idents[0])
	switch mod {
	case "elf":
		return modElfField(ctx, idents[1:], v)
	case "pe":
		return modPeField(ctx, idents[1:], v)
	}
	return nil, fmt.Errorf("不支持的 module: %s", idents[0])
}

// evalValue — 求一个 valueExpr 的值
// 返回 any: int64 / float64 / string
func evalValue(ctx *evalCtx, v *valueExpr) (any, error) {
	switch v.kind {
	case valInt:
		return v.intVal, nil
	case valFloat:
		return v.fltVal, nil
	case valString:
		return v.strVal, nil
	case valFnCall:
		return callModuleFunc(ctx, v.idents, v.args)
	case valIdentChain:
		return readModuleField(ctx, v)
	}
	return nil, fmt.Errorf("未知 valueExpr kind: %v", v.kind)
}

// evalCompare — 求一个比较表达式
func evalCompare(ctx *evalCtx, c *cmpExpr) (bool, error) {
	l, err := evalValue(ctx, c.left)
	if err != nil {
		return false, err
	}
	r, err := evalValue(ctx, c.right)
	if err != nil {
		return false, err
	}
	return compareValues(c.op, l, r)
}

// compareValues — 类型兼容比较 (int↔int / float↔float / int↔float 提升 / string↔string)
func compareValues(op string, a, b any) (bool, error) {
	// string == string
	as, aOk := a.(string)
	bs, bOk := b.(string)
	if aOk && bOk {
		switch op {
		case "==":
			return as == bs, nil
		case "!=":
			return as != bs, nil
		}
		return false, fmt.Errorf("string 不支持 %s 比较", op)
	}
	if aOk != bOk {
		return false, fmt.Errorf("类型不兼容: %T %s %T", a, op, b)
	}
	// 数值: 统一升 float
	af, err := toFloat(a)
	if err != nil {
		return false, err
	}
	bf, err := toFloat(b)
	if err != nil {
		return false, err
	}
	switch op {
	case "==":
		return af == bf, nil
	case "!=":
		return af != bf, nil
	case ">":
		return af > bf, nil
	case ">=":
		return af >= bf, nil
	case "<":
		return af < bf, nil
	case "<=":
		return af <= bf, nil
	}
	return false, fmt.Errorf("未知比较运算符: %s", op)
}

func toFloat(v any) (float64, error) {
	switch x := v.(type) {
	case int64:
		return float64(x), nil
	case int:
		return float64(x), nil
	case int32:
		return float64(x), nil
	case uint64:
		return float64(x), nil
	case uint32:
		return float64(x), nil
	case float64:
		return x, nil
	case float32:
		return float64(x), nil
	}
	return 0, fmt.Errorf("无法转 float: %T", v)
}

// ─── math 模块 ───

func modMathCall(ctx *evalCtx, fn string, args []any) (any, error) {
	switch strings.ToLower(fn) {
	case "entropy":
		// math.entropy(offset, length)
		if len(args) != 2 {
			return nil, fmt.Errorf("math.entropy 需 2 参数, 实得 %d", len(args))
		}
		off, err := toInt(args[0])
		if err != nil {
			return nil, fmt.Errorf("math.entropy arg0: %w", err)
		}
		length, err := toInt(args[1])
		if err != nil {
			return nil, fmt.Errorf("math.entropy arg1: %w", err)
		}
		return computeEntropy(ctx.data, off, length), nil
	case "in_range":
		// math.in_range(test, lo, hi)
		if len(args) != 3 {
			return nil, fmt.Errorf("math.in_range 需 3 参数")
		}
		tv, err := toFloat(args[0])
		if err != nil {
			return nil, err
		}
		lo, err := toFloat(args[1])
		if err != nil {
			return nil, err
		}
		hi, err := toFloat(args[2])
		if err != nil {
			return nil, err
		}
		if tv >= lo && tv <= hi {
			return int64(1), nil
		}
		return int64(0), nil
	}
	return nil, fmt.Errorf("math.%s 未实现", fn)
}

func toInt(v any) (int64, error) {
	switch x := v.(type) {
	case int64:
		return x, nil
	case int:
		return int64(x), nil
	case float64:
		return int64(x), nil
	}
	return 0, fmt.Errorf("无法转 int: %T", v)
}

// computeEntropy — Shannon 熵 (单位 bit, 0~8 之间)
func computeEntropy(data []byte, off, length int64) float64 {
	if off < 0 || off >= int64(len(data)) {
		return 0
	}
	end := off + length
	if length < 0 || end > int64(len(data)) {
		end = int64(len(data))
	}
	if off == end {
		return 0
	}
	var freq [256]int64
	for i := off; i < end; i++ {
		freq[data[i]]++
	}
	total := float64(end - off)
	var h float64
	for _, n := range freq {
		if n == 0 {
			continue
		}
		p := float64(n) / total
		h -= p * math.Log2(p)
	}
	return h
}

// ─── hash 模块 ───

func modHashCall(ctx *evalCtx, fn string, args []any) (any, error) {
	if len(args) != 2 {
		return nil, fmt.Errorf("hash.%s 需 2 参数 (offset, length)", fn)
	}
	off, err := toInt(args[0])
	if err != nil {
		return nil, err
	}
	length, err := toInt(args[1])
	if err != nil {
		return nil, err
	}
	if off < 0 || off > int64(len(ctx.data)) {
		return "", nil
	}
	end := off + length
	if length < 0 || end > int64(len(ctx.data)) {
		end = int64(len(ctx.data))
	}
	slice := ctx.data[off:end]
	switch strings.ToLower(fn) {
	case "md5":
		s := md5.Sum(slice)
		return hex.EncodeToString(s[:]), nil
	case "sha1":
		s := sha1.Sum(slice)
		return hex.EncodeToString(s[:]), nil
	case "sha256":
		s := sha256.Sum256(slice)
		return hex.EncodeToString(s[:]), nil
	}
	return nil, fmt.Errorf("hash.%s 未实现", fn)
}
