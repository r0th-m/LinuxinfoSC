// YARA elf 模块 — 用 Go stdlib `debug/elf` 解析
//
// 支持字段 (M7.x v1):
//   elf.number_of_sections            int
//   elf.number_of_segments            int
//   elf.entry_point                   int
//   elf.type                          int (1=REL/2=EXEC/3=DYN/4=CORE)
//   elf.machine                       int (3=386, 62=x86_64, 183=AArch64 等)
//   elf.sections[N].name              string
//   elf.sections[N].size              int
//   elf.sections[N].virtual_address   int
//   elf.segments[N].type              int
//   elf.symbols[N].name               string  (动态符号表)
//
// YARA 上游还有 elf.dynamic.* / elf.symtab.*; v1 不实现 (代码量优先)

package deepscan

import (
	"bytes"
	"debug/elf"
	"fmt"
	"strings"
)

type elfModInfo struct {
	file     *elf.File
	sections []*elf.Section
	symbols  []elf.Symbol
}

func loadElfModule(ctx *evalCtx) (*elfModInfo, error) {
	if ctx.elfLoaded {
		return ctx.elfInfo, ctx.elfErr
	}
	ctx.elfLoaded = true
	if len(ctx.data) < 4 || string(ctx.data[:4]) != "\x7fELF" {
		ctx.elfErr = fmt.Errorf("不是 ELF 文件")
		return nil, ctx.elfErr
	}
	f, err := elf.NewFile(bytes.NewReader(ctx.data))
	if err != nil {
		ctx.elfErr = fmt.Errorf("ELF parse: %w", err)
		return nil, ctx.elfErr
	}
	info := &elfModInfo{file: f, sections: f.Sections}
	// 动态符号表
	if syms, err := f.DynamicSymbols(); err == nil {
		info.symbols = syms
	}
	ctx.elfInfo = info
	return info, nil
}

func modElfField(ctx *evalCtx, path []string, v *valueExpr) (any, error) {
	info, err := loadElfModule(ctx)
	if err != nil {
		return nil, err
	}
	field := strings.ToLower(path[0])

	// 顶层字段 (无下标)
	if !v.hasIdx {
		switch field {
		case "number_of_sections":
			return int64(len(info.sections)), nil
		case "number_of_segments":
			return int64(len(info.file.Progs)), nil
		case "entry_point":
			return int64(info.file.Entry), nil
		case "type":
			return int64(info.file.Type), nil
		case "machine":
			return int64(info.file.Machine), nil
		}
		return nil, fmt.Errorf("elf.%s 未实现或需下标", field)
	}

	// 带下标: sections[N].xxx / segments[N].xxx / symbols[N].xxx
	idx := v.index
	switch field {
	case "sections":
		if idx < 0 || idx >= len(info.sections) {
			return nil, fmt.Errorf("elf.sections[%d] 越界 (共 %d)", idx, len(info.sections))
		}
		sec := info.sections[idx]
		if len(path) < 2 {
			return nil, fmt.Errorf("elf.sections[%d] 缺子字段 (.name/.size/.virtual_address)", idx)
		}
		switch strings.ToLower(path[1]) {
		case "name":
			return sec.Name, nil
		case "size":
			return int64(sec.Size), nil
		case "virtual_address":
			return int64(sec.Addr), nil
		case "offset":
			return int64(sec.Offset), nil
		}
		return nil, fmt.Errorf("elf.sections[].%s 未实现", path[1])
	case "segments":
		if idx < 0 || idx >= len(info.file.Progs) {
			return nil, fmt.Errorf("elf.segments[%d] 越界 (共 %d)", idx, len(info.file.Progs))
		}
		seg := info.file.Progs[idx]
		if len(path) < 2 {
			return int64(seg.Type), nil
		}
		switch strings.ToLower(path[1]) {
		case "type":
			return int64(seg.Type), nil
		case "virtual_address":
			return int64(seg.Vaddr), nil
		case "file_size":
			return int64(seg.Filesz), nil
		case "memory_size":
			return int64(seg.Memsz), nil
		}
		return nil, fmt.Errorf("elf.segments[].%s 未实现", path[1])
	case "symbols":
		if idx < 0 || idx >= len(info.symbols) {
			return nil, fmt.Errorf("elf.symbols[%d] 越界 (共 %d)", idx, len(info.symbols))
		}
		sym := info.symbols[idx]
		if len(path) < 2 {
			return sym.Name, nil
		}
		switch strings.ToLower(path[1]) {
		case "name":
			return sym.Name, nil
		case "value":
			return int64(sym.Value), nil
		case "size":
			return int64(sym.Size), nil
		}
		return nil, fmt.Errorf("elf.symbols[].%s 未实现", path[1])
	}
	return nil, fmt.Errorf("elf.%s[]: 未知数组", field)
}
