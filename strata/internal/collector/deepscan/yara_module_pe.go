// YARA pe 模块 — 用 Go stdlib `debug/pe` 解析 PE/COFF (Windows EXE/DLL/SYS)
//
// 支持字段 (M7.x v1):
//   pe.number_of_sections          int
//   pe.machine                     int (0x14C=I386, 0x8664=AMD64, 0xAA64=ARM64)
//   pe.timestamp                   int
//   pe.characteristics             int
//   pe.entry_point                 int   (= OptionalHeader.AddressOfEntryPoint)
//   pe.image_base                  int   (= OptionalHeader.ImageBase)
//   pe.sections[N].name            string
//   pe.sections[N].size            int   (= SizeOfRawData)
//   pe.sections[N].virtual_address int
//   pe.sections[N].virtual_size    int
//   pe.number_of_imports           int   (导入的 DLL 个数)
//
// 函数:
//   pe.imports(dll, fn)            int 1=找到 / 0=没找到
//
// 不实现 (v1): 签名链 / 资源段 / overlay / RICH header / version_info

package deepscan

import (
	"bytes"
	"debug/pe"
	"fmt"
	"strings"
)

type peModInfo struct {
	file     *pe.File
	sections []*pe.Section
	// 导入: dll → [函数名,...]
	imports map[string][]string

	// 来自 OptionalHeader (32 或 64)
	entryPoint uint32
	imageBase  uint64
}

func loadPeModule(ctx *evalCtx) (*peModInfo, error) {
	if ctx.peLoaded {
		return ctx.peInfo, ctx.peErr
	}
	ctx.peLoaded = true

	// PE: 头是 "MZ" 标识 (0x4D 0x5A)
	if len(ctx.data) < 64 || ctx.data[0] != 'M' || ctx.data[1] != 'Z' {
		ctx.peErr = fmt.Errorf("不是 PE 文件 (缺 MZ 头)")
		return nil, ctx.peErr
	}
	f, err := pe.NewFile(bytes.NewReader(ctx.data))
	if err != nil {
		ctx.peErr = fmt.Errorf("PE parse: %w", err)
		return nil, ctx.peErr
	}
	info := &peModInfo{file: f, sections: f.Sections}

	// OptionalHeader 32/64 不同字段
	switch oh := f.OptionalHeader.(type) {
	case *pe.OptionalHeader32:
		info.entryPoint = oh.AddressOfEntryPoint
		info.imageBase = uint64(oh.ImageBase)
	case *pe.OptionalHeader64:
		info.entryPoint = oh.AddressOfEntryPoint
		info.imageBase = oh.ImageBase
	}

	// 导入表 (debug/pe 的 ImportedSymbols 返回 "func.Func@DLL" 这种 stringy 格式)
	info.imports = map[string][]string{}
	if symbols, err := f.ImportedSymbols(); err == nil {
		for _, sym := range symbols {
			// "MessageBoxA.user32.dll"  →  ["MessageBoxA", "user32.dll"]
			// 取最后一个 "." 作为 DLL 分隔
			i := strings.LastIndex(sym, ".")
			if i < 0 {
				continue
			}
			fn := sym[:i]
			dll := strings.ToLower(sym[i+1:])
			// stdlib 把 ".dll" 视为 DLL 名整体; 已含 .dll, 保持原样
			info.imports[dll] = append(info.imports[dll], fn)
		}
	}

	ctx.peInfo = info
	return info, nil
}

func modPeField(ctx *evalCtx, path []string, v *valueExpr) (any, error) {
	info, err := loadPeModule(ctx)
	if err != nil {
		return nil, err
	}
	field := strings.ToLower(path[0])

	if !v.hasIdx {
		switch field {
		case "number_of_sections":
			return int64(len(info.sections)), nil
		case "machine":
			return int64(info.file.Machine), nil
		case "timestamp":
			return int64(info.file.TimeDateStamp), nil
		case "characteristics":
			return int64(info.file.Characteristics), nil
		case "entry_point":
			return int64(info.entryPoint), nil
		case "image_base":
			return int64(info.imageBase), nil
		case "number_of_imports":
			return int64(len(info.imports)), nil
		}
		return nil, fmt.Errorf("pe.%s 未实现或需下标", field)
	}

	idx := v.index
	switch field {
	case "sections":
		if idx < 0 || idx >= len(info.sections) {
			return nil, fmt.Errorf("pe.sections[%d] 越界 (共 %d)", idx, len(info.sections))
		}
		sec := info.sections[idx]
		if len(path) < 2 {
			return sec.Name, nil
		}
		switch strings.ToLower(path[1]) {
		case "name":
			return sec.Name, nil
		case "size":
			return int64(sec.Size), nil
		case "virtual_address":
			return int64(sec.VirtualAddress), nil
		case "virtual_size":
			return int64(sec.VirtualSize), nil
		case "raw_data_offset":
			return int64(sec.Offset), nil
		case "characteristics":
			return int64(sec.Characteristics), nil
		}
		return nil, fmt.Errorf("pe.sections[].%s 未实现", path[1])
	}
	return nil, fmt.Errorf("pe.%s[]: 未知数组", field)
}

// modPeCall — pe.imports(dll, fn)
func modPeCall(ctx *evalCtx, fn string, args []any) (any, error) {
	info, err := loadPeModule(ctx)
	if err != nil {
		// 不是 PE: imports 返回 0 而非报错 (规则常对非 PE 触发, 应当静默不命中)
		return int64(0), nil
	}
	switch strings.ToLower(fn) {
	case "imports":
		if len(args) != 2 {
			return nil, fmt.Errorf("pe.imports 需 2 参数 (dll, fn)")
		}
		dll, ok1 := args[0].(string)
		fnName, ok2 := args[1].(string)
		if !ok1 || !ok2 {
			return nil, fmt.Errorf("pe.imports 参数须是 string")
		}
		dll = strings.ToLower(dll)
		fns, ok := info.imports[dll]
		if !ok {
			return int64(0), nil
		}
		for _, f := range fns {
			if f == fnName {
				return int64(1), nil
			}
		}
		return int64(0), nil
	}
	return nil, fmt.Errorf("pe.%s 未实现", fn)
}
