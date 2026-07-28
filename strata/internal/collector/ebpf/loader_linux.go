//go:build linux

// Package ebpf — BPF ELF 加载 + syscall 包装 (纯 Go, 仅 stdlib + golang.org/x/sys)
//
// 实现的最小子集:
//   - 解析 clang -target bpf 产物 .o
//   - legacy "maps" section 风格 (struct bpf_map_def, 20 字节/map)
//   - tracepoint/syscalls/... section 风格 (clang 把 SEC("tracepoint/...") 落成 ELF section)
//   - 程序内对 maps 符号的 BPF_PSEUDO_MAP_FD 重定位 (R_BPF_64_64)
//   - BPF_PROG_LOAD / BPF_MAP_CREATE
//   - tracepoint 通过 perf_event_open(PERF_TYPE_TRACEPOINT) + PERF_EVENT_IOC_SET_BPF attach
//
// 故意不实现:
//   - CO-RE / BTF relocation (硬编码 tracepoint layout 已足)
//   - kprobe / uprobe (本期只 tracepoint)
//   - 复杂 map 类型 (HASH/ARRAY) — 只 RINGBUF 一种
package ebpf

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

// ─── BPF syscall 常量 (与 <linux/bpf.h> 对齐) ───
// x/sys/unix 已提供大多数, 但部分新常量补全在此

const (
	bpfPseudoMapFD = 1 // bpf_insn.src_reg 取此值表示 imm 是 map fd

	// instruction opcode (用于识别 ld_imm64)
	bpfLdDw   = 0x18 // BPF_LD | BPF_DW | BPF_IMM
	bpfLdImm  = 0x00

	// ELF 重定位类型 (x86_64 BPF)
	rBPF6464   = 1 // R_BPF_64_64: 16 字节 ld_imm64 的低 4 字节 imm 重写
	rBPF6432   = 10 // R_BPF_64_32

	// /sys/kernel/debug/tracing/events/{cat}/{evt}/id 的根
	traceFSDebug = "/sys/kernel/debug/tracing"
	traceFSStd   = "/sys/kernel/tracing"
)

// BPF 指令 (8 字节)
type bpfInsn struct {
	Code   uint8
	Regs   uint8 // bit 0..3 = dst_reg, bit 4..7 = src_reg
	Offset int16
	Imm    int32
}

func (i bpfInsn) SrcReg() uint8 { return i.Regs >> 4 }
func (i *bpfInsn) SetSrcReg(r uint8) {
	i.Regs = (i.Regs & 0x0F) | (r << 4)
}

// ─── ELF 解析 ───

// MapDef — legacy struct bpf_map_def, 与 bpf/*.c 端定义一致
type MapDef struct {
	Type       uint32
	KeySize    uint32
	ValueSize  uint32
	MaxEntries uint32
	MapFlags   uint32
}

// MapInfo — 解析出的 map 元信息 + 加载后的 fd
type MapInfo struct {
	Name   string
	Def    MapDef
	SymIdx int // ELF 符号表里的 index, 用于匹配 relocation
	FD     int // 加载后 BPF_MAP_CREATE 返回的 fd
}

// ProgInfo — 解析出的 BPF 程序
type ProgInfo struct {
	SecName  string  // 完整 SEC 名, 如 "tracepoint/syscalls/sys_enter_execve"
	License  string  // 必须 "GPL" / "Dual MIT/GPL"
	Insns    []bpfInsn // 程序指令
	SecIdx   int     // section index
	FD       int     // BPF_PROG_LOAD 返回 fd
	AttachFD int     // perf_event_open 返回 fd (attach 后用 close 解除)
}

// Collection — 一个 .o 解析出的完整对象集
type Collection struct {
	Maps        []*MapInfo
	Progs       []*ProgInfo
	relSections map[string][]byte // SEC name → .relSEC raw bytes
	symbols     []elf.Symbol
}

// ParseELF — 解析 BPF .o 字节流
func ParseELF(data []byte) (*Collection, error) {
	f, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("ELF parse: %w", err)
	}
	defer f.Close()

	if f.Machine != elf.EM_BPF {
		return nil, fmt.Errorf("不是 BPF ELF: machine=%v", f.Machine)
	}

	col := &Collection{}

	// 1. 找 license section
	if sec := f.Section("license"); sec != nil {
		b, err := sec.Data()
		if err != nil {
			return nil, fmt.Errorf("read license: %w", err)
		}
		license := strings.TrimRight(string(b), "\x00")
		if license == "" {
			license = "GPL"
		}
		// 保存全局 license, 每个 prog 都用
		col.Maps = col.Maps // 占位
		// 暂存在变量里, 后面 Prog 填
		defer func(l string) {
			for _, p := range col.Progs {
				p.License = l
			}
		}(license)
	}

	// 2. 解析符号表 (找 maps 符号 + 程序入口)
	syms, err := f.Symbols()
	if err != nil {
		return nil, fmt.Errorf("read symbols: %w", err)
	}

	// 3. 找 "maps" section → 切成 MapDef 数组
	var mapsSec *elf.Section
	var mapsSecIdx int
	for idx, sec := range f.Sections {
		if sec.Name == "maps" || sec.Name == ".maps" {
			mapsSec = sec
			mapsSecIdx = idx
			break
		}
	}
	if mapsSec != nil {
		data, err := mapsSec.Data()
		if err != nil {
			return nil, fmt.Errorf("read maps section: %w", err)
		}
		const defSize = int(unsafe.Sizeof(MapDef{}))
		if len(data)%defSize != 0 {
			return nil, fmt.Errorf("maps section 长度 %d 非 %d 倍数", len(data), defSize)
		}
		// 每个 map 一个全局符号, 指向 maps section + offset
		nMaps := len(data) / defSize
		col.Maps = make([]*MapInfo, 0, nMaps)

		// 为每个 map symbol 创建 entry
		for symIdx, s := range syms {
			if int(s.Section) != mapsSecIdx {
				continue
			}
			if s.Size == 0 {
				continue
			}
			off := int(s.Value)
			if off+defSize > len(data) {
				return nil, fmt.Errorf("map %s offset %d 越界", s.Name, off)
			}
			var md MapDef
			if err := binary.Read(bytes.NewReader(data[off:off+defSize]), binary.LittleEndian, &md); err != nil {
				return nil, err
			}
			col.Maps = append(col.Maps, &MapInfo{
				Name:   s.Name,
				Def:    md,
				SymIdx: symIdx + 1, // ELF 符号表 1-indexed
			})
		}
	}

	// 4. 收程序 section (SEC("tracepoint/..." / "kprobe/..." / etc)
	for idx, sec := range f.Sections {
		if sec.Type != elf.SHT_PROGBITS {
			continue
		}
		if !isProgSection(sec.Name) {
			continue
		}
		raw, err := sec.Data()
		if err != nil {
			return nil, fmt.Errorf("read prog %s: %w", sec.Name, err)
		}
		insns, err := bytesToInsns(raw)
		if err != nil {
			return nil, fmt.Errorf("decode %s: %w", sec.Name, err)
		}
		prog := &ProgInfo{
			SecName: sec.Name,
			Insns:   insns,
			SecIdx:  idx,
		}
		col.Progs = append(col.Progs, prog)
	}

	// 5. 收 .rel<progsec> 节字节; 真正应用 relocation 推迟到 maps 加载后
	//    (ParseELF 时 map.FD 还是 0, 无法写 imm)
	col.relSections = map[string][]byte{}
	for _, prog := range col.Progs {
		relName := ".rel" + prog.SecName
		for _, sec := range f.Sections {
			if sec.Name == relName {
				data, err := sec.Data()
				if err != nil {
					return nil, err
				}
				col.relSections[prog.SecName] = data
				break
			}
		}
	}
	col.symbols = syms
	return col, nil
}

// ApplyRelocations — 在 maps 已 BPF_MAP_CREATE 拿到 fd 后, 把 prog 内对 map 的引用
// 改写成 BPF_PSEUDO_MAP_FD + map_fd
func (c *Collection) ApplyRelocations() error {
	for _, prog := range c.Progs {
		rdata, ok := c.relSections[prog.SecName]
		if !ok {
			continue
		}
		if err := applyRelocationsBytes(rdata, prog, c.Maps, c.symbols); err != nil {
			return fmt.Errorf("rel %s: %w", prog.SecName, err)
		}
	}
	return nil
}

func isProgSection(name string) bool {
	prefixes := []string{
		"tracepoint/",
		"tp/",
		"raw_tracepoint/",
		"raw_tp/",
		"kprobe/",
		"kretprobe/",
		"uprobe/",
		"uretprobe/",
		"perf_event",
		"socket",
		"xdp",
		"tc",
		"cgroup_skb",
	}
	for _, p := range prefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

func bytesToInsns(raw []byte) ([]bpfInsn, error) {
	if len(raw)%8 != 0 {
		return nil, fmt.Errorf("insn 流长度 %d 非 8 倍数", len(raw))
	}
	n := len(raw) / 8
	out := make([]bpfInsn, n)
	for i := 0; i < n; i++ {
		out[i].Code = raw[i*8]
		out[i].Regs = raw[i*8+1]
		out[i].Offset = int16(binary.LittleEndian.Uint16(raw[i*8+2 : i*8+4]))
		out[i].Imm = int32(binary.LittleEndian.Uint32(raw[i*8+4 : i*8+8]))
	}
	return out, nil
}

func applyRelocationsBytes(rdata []byte, prog *ProgInfo, maps []*MapInfo, syms []elf.Symbol) error {
	// 每条 rel = sizeof(Rel64) = 16 字节 (offset u64 + info u64)
	const relSize = 16
	if len(rdata)%relSize != 0 {
		return fmt.Errorf(".rel 长度 %d 非 %d 倍数", len(rdata), relSize)
	}
	for off := 0; off < len(rdata); off += relSize {
		rOff := binary.LittleEndian.Uint64(rdata[off : off+8])
		rInfo := binary.LittleEndian.Uint64(rdata[off+8 : off+16])
		relType := uint32(rInfo & 0xffffffff)
		relSym := int(rInfo >> 32) // ELF 符号表 index (1-indexed in rel records)

		// 我们只处理 ld_imm64 类型重定位 (16 字节指令, 占两条 insn 槽)
		if relType != rBPF6464 {
			continue
		}
		insnIdx := int(rOff / 8)
		if insnIdx >= len(prog.Insns) {
			return fmt.Errorf("rel insn idx %d 越界 (prog len %d)", insnIdx, len(prog.Insns))
		}
		if prog.Insns[insnIdx].Code != bpfLdDw {
			return fmt.Errorf("rel @ insn %d 非 ld_imm64 (code=0x%x)", insnIdx, prog.Insns[insnIdx].Code)
		}

		// ELF 符号表 index 0 是 STN_UNDEF (reserved), debug/elf.Symbols() 不返回它,
		// 所以 r_info_sym=1 对应 syms[0]
		if relSym < 1 || relSym > len(syms) {
			return fmt.Errorf("rel sym idx %d 越界 (syms len %d)", relSym, len(syms))
		}
		symName := syms[relSym-1].Name
		var mp *MapInfo
		for _, m := range maps {
			if m.Name == symName {
				mp = m
				break
			}
		}
		if mp == nil {
			return fmt.Errorf("rel: 找不到 map 符号 %q", symName)
		}
		if mp.FD == 0 {
			return fmt.Errorf("rel: map %q 尚未加载 (fd=0)", symName)
		}
		// 改 src_reg = BPF_PSEUDO_MAP_FD, imm = fd
		prog.Insns[insnIdx].SetSrcReg(bpfPseudoMapFD)
		prog.Insns[insnIdx].Imm = int32(mp.FD)
	}
	return nil
}

// ─── BPF syscall 包装 ───

// MapCreate — BPF_MAP_CREATE
func MapCreate(m *MapInfo) error {
	// struct bpf_attr.map_create (5.8+) layout:
	//   u32 map_type
	//   u32 key_size
	//   u32 value_size
	//   u32 max_entries
	//   u32 map_flags
	//   ... (后面字段留 0)
	// 我们走 48 字节 attr 即可
	var attr struct {
		MapType    uint32
		KeySize    uint32
		ValueSize  uint32
		MaxEntries uint32
		MapFlags   uint32
		_pad       [28]byte // 凑足 48 字节
	}
	attr.MapType = m.Def.Type
	attr.KeySize = m.Def.KeySize
	attr.ValueSize = m.Def.ValueSize
	attr.MaxEntries = m.Def.MaxEntries
	attr.MapFlags = m.Def.MapFlags

	fd, _, err := unix.Syscall(unix.SYS_BPF,
		uintptr(unix.BPF_MAP_CREATE),
		uintptr(unsafe.Pointer(&attr)),
		unsafe.Sizeof(attr))
	if err != 0 {
		return fmt.Errorf("BPF_MAP_CREATE %s: %w", m.Name, err)
	}
	m.FD = int(fd)
	return nil
}

// ProgLoad — BPF_PROG_LOAD
// progType 形如 BPF_PROG_TYPE_TRACEPOINT (=5)
// 返回 (fd, log_buf)。log_buf 是 verifier 输出, 失败时打印有助 debug
func ProgLoad(progType uint32, insns []bpfInsn, license string) (int, string, error) {
	logBuf := make([]byte, 64*1024)
	insnBytes := insnsToBytes(insns)

	// struct bpf_attr.prog_load (5.x):
	//   u32 prog_type
	//   u32 insn_cnt
	//   u64 insns      (ptr)
	//   u64 license    (ptr)
	//   u32 log_level
	//   u32 log_size
	//   u64 log_buf    (ptr)
	//   u32 kern_version
	//   u32 prog_flags
	//   char prog_name[16]
	//   u32 prog_ifindex
	//   u32 expected_attach_type
	//   ... 其余 0
	licenseBytes := append([]byte(license), 0)

	var attr struct {
		ProgType    uint32
		InsnCnt     uint32
		Insns       uint64
		License     uint64
		LogLevel    uint32
		LogSize     uint32
		LogBuf      uint64
		KernVersion uint32
		ProgFlags   uint32
		ProgName    [16]byte
		ProgIfindex uint32
		ExpectedAT  uint32
		_pad        [56]byte
	}
	attr.ProgType = progType
	attr.InsnCnt = uint32(len(insns))
	attr.Insns = uint64(uintptr(unsafe.Pointer(&insnBytes[0])))
	attr.License = uint64(uintptr(unsafe.Pointer(&licenseBytes[0])))
	attr.LogLevel = 1
	attr.LogSize = uint32(len(logBuf))
	attr.LogBuf = uint64(uintptr(unsafe.Pointer(&logBuf[0])))

	fd, _, errno := unix.Syscall(unix.SYS_BPF,
		uintptr(unix.BPF_PROG_LOAD),
		uintptr(unsafe.Pointer(&attr)),
		unsafe.Sizeof(attr))
	logStr := strings.TrimRight(string(logBuf), "\x00")
	if errno != 0 {
		return -1, logStr, fmt.Errorf("BPF_PROG_LOAD: %w (verifier log: %s)", errno, snippet(logStr, 500))
	}
	return int(fd), logStr, nil
}

func insnsToBytes(insns []bpfInsn) []byte {
	buf := make([]byte, len(insns)*8)
	for i, ins := range insns {
		buf[i*8] = ins.Code
		buf[i*8+1] = ins.Regs
		binary.LittleEndian.PutUint16(buf[i*8+2:i*8+4], uint16(ins.Offset))
		binary.LittleEndian.PutUint32(buf[i*8+4:i*8+8], uint32(ins.Imm))
	}
	return buf
}

func snippet(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}

// ─── tracepoint attach (perf_event_open + ioctl) ───

// tracepointID — 读 /sys/kernel/tracing/events/{cat}/{evt}/id
func tracepointID(category, name string) (int, error) {
	for _, root := range []string{traceFSStd, traceFSDebug} {
		p := filepath.Join(root, "events", category, name, "id")
		if data, err := os.ReadFile(p); err == nil {
			s := strings.TrimSpace(string(data))
			n, err := strconv.Atoi(s)
			if err != nil {
				return 0, fmt.Errorf("解析 tracepoint id %s: %w", p, err)
			}
			return n, nil
		}
	}
	return 0, fmt.Errorf("tracepoint %s/%s 不存在 (检查 /sys/kernel/tracing 是否挂载, 须 root)", category, name)
}

// AttachTracepoint — 把 progFD attach 到 category/name 这个 tracepoint
// 返回 perf_event fd; 调用方需在程序退出前 close(attachFD) 解除 attach
func AttachTracepoint(progFD int, category, name string) (int, error) {
	id, err := tracepointID(category, name)
	if err != nil {
		return -1, err
	}
	// perf_event_attr (Linux 5.x): 把 type=PERF_TYPE_TRACEPOINT, config=id 设上即可
	attr := unix.PerfEventAttr{
		Type:        unix.PERF_TYPE_TRACEPOINT,
		Size:        uint32(unsafe.Sizeof(unix.PerfEventAttr{})),
		Config:      uint64(id),
		Sample_type: unix.PERF_SAMPLE_RAW,
		Wakeup:      1,
	}
	pfd, err := unix.PerfEventOpen(&attr, -1, 0, -1, unix.PERF_FLAG_FD_CLOEXEC)
	if err != nil {
		return -1, fmt.Errorf("perf_event_open(%s/%s): %w", category, name, err)
	}
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL,
		uintptr(pfd),
		uintptr(unix.PERF_EVENT_IOC_SET_BPF),
		uintptr(progFD)); errno != 0 {
		unix.Close(pfd)
		return -1, fmt.Errorf("PERF_EVENT_IOC_SET_BPF: %w", errno)
	}
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL,
		uintptr(pfd),
		uintptr(unix.PERF_EVENT_IOC_ENABLE),
		0); errno != 0 {
		unix.Close(pfd)
		return -1, fmt.Errorf("PERF_EVENT_IOC_ENABLE: %w", errno)
	}
	return pfd, nil
}

// progTypeFromSection — 从 SEC 名推 BPF prog type
func progTypeFromSection(sec string) (uint32, error) {
	switch {
	case strings.HasPrefix(sec, "tracepoint/"), strings.HasPrefix(sec, "tp/"):
		return uint32(unix.BPF_PROG_TYPE_TRACEPOINT), nil
	case strings.HasPrefix(sec, "raw_tracepoint/"), strings.HasPrefix(sec, "raw_tp/"):
		return uint32(unix.BPF_PROG_TYPE_RAW_TRACEPOINT), nil
	case strings.HasPrefix(sec, "kprobe/"), strings.HasPrefix(sec, "kretprobe/"):
		return uint32(unix.BPF_PROG_TYPE_KPROBE), nil
	}
	return 0, fmt.Errorf("不支持的 SEC 前缀: %q", sec)
}

// tracepointFromSection — "tracepoint/syscalls/sys_enter_execve" → ("syscalls", "sys_enter_execve")
func tracepointFromSection(sec string) (cat, name string, err error) {
	for _, p := range []string{"tracepoint/", "tp/"} {
		if strings.HasPrefix(sec, p) {
			rest := strings.TrimPrefix(sec, p)
			parts := strings.SplitN(rest, "/", 2)
			if len(parts) != 2 {
				return "", "", fmt.Errorf("tracepoint SEC 格式错: %q (期望 tracepoint/<cat>/<name>)", sec)
			}
			return parts[0], parts[1], nil
		}
	}
	return "", "", errors.New("非 tracepoint SEC")
}

// LoadAndAttachAll — 一站式: 解析 ELF → 创 map → 应用 relocation → 加载 prog → attach tracepoint
// 返回 Collection 供调用方读 ringbuf; 程序退出时调 col.Close() 解所有 attach + 关 fd
func LoadAndAttachAll(elfBytes []byte) (*Collection, error) {
	col, err := ParseELF(elfBytes)
	if err != nil {
		return nil, err
	}
	// 1. 创建所有 maps (拿 FD)
	for _, m := range col.Maps {
		if err := MapCreate(m); err != nil {
			col.Close()
			return nil, err
		}
	}
	// 2. 应用 relocation (现在 map FD 已就绪)
	if err := col.ApplyRelocations(); err != nil {
		col.Close()
		return nil, err
	}
	// 3. 把每个 prog 加载, 然后 attach
	for _, p := range col.Progs {
		if p.License == "" {
			p.License = "GPL"
		}
		pt, err := progTypeFromSection(p.SecName)
		if err != nil {
			col.Close()
			return nil, err
		}
		fd, _, err := ProgLoad(pt, p.Insns, p.License)
		if err != nil {
			col.Close()
			return nil, err
		}
		p.FD = fd
		// 仅 tracepoint 自动 attach (kprobe/uprobe 走不同路径)
		if pt == uint32(unix.BPF_PROG_TYPE_TRACEPOINT) {
			cat, name, err := tracepointFromSection(p.SecName)
			if err != nil {
				col.Close()
				return nil, err
			}
			afd, err := AttachTracepoint(fd, cat, name)
			if err != nil {
				col.Close()
				return nil, err
			}
			p.AttachFD = afd
		}
	}
	return col, nil
}

// Close — 解所有 attach, 关所有 fd
func (c *Collection) Close() {
	for _, p := range c.Progs {
		if p.AttachFD > 0 {
			unix.Close(p.AttachFD)
		}
		if p.FD > 0 {
			unix.Close(p.FD)
		}
	}
	for _, m := range c.Maps {
		if m.FD > 0 {
			unix.Close(m.FD)
		}
	}
}

// MapFD — 通过名字找 map fd (供 ringbuf consumer 用)
func (c *Collection) MapFD(name string) (int, error) {
	for _, m := range c.Maps {
		if m.Name == name {
			if m.FD == 0 {
				return 0, fmt.Errorf("map %q 未加载", name)
			}
			return m.FD, nil
		}
	}
	return 0, fmt.Errorf("找不到 map %q", name)
}
