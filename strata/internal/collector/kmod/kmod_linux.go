//go:build linux

// Package kmod — 加载内核模块 (LKM) 清单 + 段地址 + 三视角对账
//
// rootkit 经典:
//   - 隐藏自己的模块名 (从 /proc/modules 摘除)
//   - hook syscall table / VFS readdir 改 /sys/module 列表
//   - 把自己的符号从 /proc/kallsyms 干掉
//
// 防守端不能信单一视角. 三个独立视角:
//   1. /proc/modules           标准列表 (lsmod 用)
//   2. /sys/module/            sysfs 视角 (modinfo 用)
//   3. /proc/kallsyms          [module_name] 标签符号 (rootkit 难全擦)
// 三视角差异 = 强 rootkit 信号
package kmod

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"strata/internal/collector/chainlog"
)

// Module — 单个内核模块的完整画像
type Module struct {
	Name         string   `json:"name"`
	Size         uint64   `json:"size,omitempty"`           // /proc/modules 字段 2 (内存占用 bytes)
	RefCount     int      `json:"ref_count,omitempty"`      // /proc/modules 字段 3
	Dependencies []string `json:"dependencies,omitempty"`   // /proc/modules 字段 4 (deps 逗号分隔)
	State        string   `json:"state,omitempty"`          // Live / Loading / Unloading
	BaseAddr     string   `json:"base_addr,omitempty"`      // /proc/modules 字段 6 (内存基址 hex)

	// /sys/module/<name>/...
	Sections   map[string]string `json:"sections,omitempty"`  // .text / .bss / .data / .rodata → hex addr
	InitState  string            `json:"init_state,omitempty"` // live / coming / going
	Taint      string            `json:"taint,omitempty"`      // 例 "OE" = out-of-tree + unsigned-external
	SrcVersion string            `json:"src_version,omitempty"` // 编译时签名

	// 磁盘对账
	OnDiskPath   string `json:"on_disk_path,omitempty"`   // 在 /lib/modules/$(uname -r) 里找到的 .ko 路径
	OnDiskSHA256 string `json:"on_disk_sha256,omitempty"` // 找到时算的 SHA256
	OnDiskFound  bool   `json:"on_disk_found"`            // 找到与否的二元结论

	// 三视角对账
	PresentIn []string `json:"present_in"` // {"proc","sys","kallsyms"} 的子集; 长度 <3 = 可疑
}

// Report — kmodules.json 顶层
type Report struct {
	StartedUTC string    `json:"started_utc"`
	EndedUTC   string    `json:"ended_utc"`
	KernelRel  string    `json:"kernel_release"`
	Modules    []Module  `json:"modules"`
	ProcOnly   []string  `json:"only_in_proc,omitempty"`     // 仅在 /proc/modules 出现
	SysOnly    []string  `json:"only_in_sys,omitempty"`      // 仅在 /sys/module 出现 (扣除 builtin)
	KsymOnly   []string  `json:"only_in_kallsyms,omitempty"` // 仅在 /proc/kallsyms 出现 (常见 builtin, 不算强信号)
	SkippedRoot bool     `json:"skipped_non_root,omitempty"`
	KallsymsHidden bool  `json:"kallsyms_hidden,omitempty"` // kptr_restrict=2 时地址被隐藏, 三视角降为二
	// 当 /lib/modules/$(uname -r) 不存在 (典型场景: 自定义/裁剪内核, xanmod 不带 modules 目录),
	// 整组 on_disk 对账失效, analyzer 应跳过 kmod_unknown_on_disk 规则
	KernelModulesDirMissing bool `json:"kernel_modules_dir_missing,omitempty"`
	Errors     []string  `json:"errors,omitempty"`
}

// Collect — 主入口
func Collect(outputDir string) (artefacts []string, err error) {
	rep := &Report{
		StartedUTC: time.Now().UTC().Format(time.RFC3339Nano),
	}
	if data, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		rep.KernelRel = strings.TrimSpace(string(data))
	}

	if os.Geteuid() != 0 {
		rep.SkippedRoot = true
		rep.Errors = append(rep.Errors, "非 root 跑, /proc/modules 字段可能残缺, /sys/module/ 部分目录读不到")
	}

	// 三视角采集
	procMods, perr := readProcModules()
	if perr != nil {
		rep.Errors = append(rep.Errors, "/proc/modules: "+perr.Error())
	}
	sysMods, builtinMods, serr := readSysModules()
	if serr != nil {
		rep.Errors = append(rep.Errors, "/sys/module: "+serr.Error())
	}
	ksymMods, hidden, kerr := readKallsymsModules()
	if kerr != nil {
		rep.Errors = append(rep.Errors, "/proc/kallsyms: "+kerr.Error())
	}
	rep.KallsymsHidden = hidden

	// 合并 + 对账
	allNames := map[string]bool{}
	for n := range procMods {
		allNames[n] = true
	}
	for n := range sysMods {
		allNames[n] = true
	}
	for n := range ksymMods {
		allNames[n] = true
	}

	// 预探 /lib/modules/$(uname -r) 是否存在 (放循环前, 避免每模块都 stat)
	if rep.KernelRel != "" {
		if _, err := os.Stat(filepath.Join("/lib/modules", rep.KernelRel)); err != nil {
			rep.KernelModulesDirMissing = true
		}
	}

	for name := range allNames {
		m := Module{Name: name}
		if pm, ok := procMods[name]; ok {
			m.Size = pm.size
			m.RefCount = pm.refCount
			m.Dependencies = pm.deps
			m.State = pm.state
			m.BaseAddr = pm.baseAddr
			m.PresentIn = append(m.PresentIn, "proc")
		}
		if _, ok := sysMods[name]; ok {
			m.PresentIn = append(m.PresentIn, "sys")
			enrichFromSysfs(&m)
		}
		if _, ok := ksymMods[name]; ok {
			m.PresentIn = append(m.PresentIn, "kallsyms")
		}
		// 磁盘对账 (整个 /lib/modules/$(uname -r) 都没就跳)
		if rep.KernelRel != "" && !rep.KernelModulesDirMissing {
			if p, sha, ok := findOnDisk(rep.KernelRel, name); ok {
				m.OnDiskFound = true
				m.OnDiskPath = p
				m.OnDiskSHA256 = sha
			}
		}
		rep.Modules = append(rep.Modules, m)
	}

	// 对账差集 (用于 analyzer 算 kmod_listing_inconsistent finding)
	// 重要: 只比 loadable 的 sysMods, builtin 不参与 (它们本来就不在 /proc/modules)
	for n := range procMods {
		if _, inSys := sysMods[n]; !inSys {
			rep.ProcOnly = append(rep.ProcOnly, n)
		}
	}
	for n := range sysMods {
		if _, inProc := procMods[n]; !inProc {
			rep.SysOnly = append(rep.SysOnly, n)
		}
	}
	for n := range ksymMods {
		// 仅 kallsyms 出现: 常见 builtin 模块, 不算可疑
		if _, inProc := procMods[n]; inProc {
			continue
		}
		if _, inSys := sysMods[n]; inSys {
			continue
		}
		if _, isBuiltin := builtinMods[n]; isBuiltin {
			continue // builtin 模块本来就在 kallsyms 出现, 不是 only
		}
		rep.KsymOnly = append(rep.KsymOnly, n)
	}

	rep.EndedUTC = time.Now().UTC().Format(time.RFC3339Nano)
	// 关键降级显式留痕: 此前只落在 JSON 标志位里, 日志不可见
	if rep.KallsymsHidden {
		chainlog.Note("kmod.kallsyms_hidden", "KMOD", chainlog.Miss,
			"kallsyms 地址被隐藏 (kptr_restrict=2), 三视角对账降为二视角")
	}
	if rep.KernelModulesDirMissing {
		chainlog.Note("kmod.modules_dir", "KMOD", chainlog.Miss,
			"/lib/modules/$(uname -r) 不存在 (自定义/裁剪内核?), on-disk 对账整组失效")
	}
	// 模块错误汇总进统一日志
	for _, e := range rep.Errors {
		chainlog.RecordAuto("KMOD", e)
	}
	return writeReport(outputDir, rep)
}

// ─── 视角 1: /proc/modules ───

type procModInfo struct {
	size     uint64
	refCount int
	deps     []string
	state    string
	baseAddr string
}

func readProcModules() (map[string]*procModInfo, error) {
	f, err := os.Open("/proc/modules")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	out := map[string]*procModInfo{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		// 例: nvidia 13578240 0 - Live 0x0000000000000000
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		info := &procModInfo{}
		if n, err := strconv.ParseUint(fields[1], 10, 64); err == nil {
			info.size = n
		}
		if n, err := strconv.Atoi(fields[2]); err == nil {
			info.refCount = n
		}
		if fields[3] != "-" {
			info.deps = strings.Split(strings.TrimRight(fields[3], ","), ",")
		}
		info.state = fields[4]
		if len(fields) >= 6 {
			info.baseAddr = fields[5]
		}
		out[fields[0]] = info
	}
	return out, sc.Err()
}

// ─── 视角 2: /sys/module ───

// readSysModules — 返回 (loadable_modules, builtin_modules)
// 区分依据: /sys/module/<name>/sections/ 目录存在 = loadable (.ko 加载);
//          只有 holders/parameters 等 = builtin (编进 vmlinux)
// 这个区分对"三视角对账"至关重要: builtin 本来就不在 /proc/modules, 误报会洪水
func readSysModules() (loadable, builtin map[string]bool, err error) {
	entries, e := os.ReadDir("/sys/module")
	if e != nil {
		return nil, nil, e
	}
	loadable = map[string]bool{}
	builtin = map[string]bool{}
	for _, ent := range entries {
		if !ent.IsDir() {
			continue
		}
		// sections 目录存在 → 真 loaded module
		if _, err := os.Stat(filepath.Join("/sys/module", ent.Name(), "sections")); err == nil {
			loadable[ent.Name()] = true
		} else {
			builtin[ent.Name()] = true
		}
	}
	return loadable, builtin, nil
}

func enrichFromSysfs(m *Module) {
	base := filepath.Join("/sys/module", m.Name)
	// sections (.text/.bss/.data/.rodata 等)
	if entries, err := os.ReadDir(filepath.Join(base, "sections")); err == nil {
		m.Sections = map[string]string{}
		// 只读关键四段, 避免 dump 一堆零碎
		for _, sec := range []string{".text", ".bss", ".data", ".rodata"} {
			if data, err := os.ReadFile(filepath.Join(base, "sections", sec)); err == nil {
				m.Sections[sec] = strings.TrimSpace(string(data))
			}
		}
		// 防 unused 警告
		_ = entries
	}
	if data, err := os.ReadFile(filepath.Join(base, "initstate")); err == nil {
		m.InitState = strings.TrimSpace(string(data))
	}
	if data, err := os.ReadFile(filepath.Join(base, "taint")); err == nil {
		m.Taint = strings.TrimSpace(string(data))
	}
	if data, err := os.ReadFile(filepath.Join(base, "srcversion")); err == nil {
		m.SrcVersion = strings.TrimSpace(string(data))
	}
}

// ─── 视角 3: /proc/kallsyms ───
//
// 行格式: <addr> <type> <name>\t[<module>]
//          ffffffffc0a01000 t mymodule_init\t[mymodule]
// 没 [module] 标签的是内核内置 (builtin) 符号
//
// 若 kernel.kptr_restrict=2 (默认), 非 root 看到的 addr 全是 0; 但 module 标签仍可见

func readKallsymsModules() (modules map[string]bool, addrHidden bool, err error) {
	f, err := os.Open("/proc/kallsyms")
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	modules = map[string]bool{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	allZeroAddr := true
	count := 0
	for sc.Scan() {
		line := sc.Text()
		// addr 检测
		if count < 50 {
			if len(line) >= 16 && line[:16] != "0000000000000000" {
				allZeroAddr = false
			}
			count++
		}
		// 找 [module]
		i := strings.LastIndex(line, "\t[")
		if i < 0 {
			continue
		}
		j := strings.LastIndex(line, "]")
		if j <= i+2 {
			continue
		}
		modules[line[i+2:j]] = true
	}
	return modules, allZeroAddr, sc.Err()
}

// ─── 磁盘对账: /lib/modules/$(uname -r)/{kernel,extra,updates}/...<name>.ko[.zst|.xz|.gz] ───

func findOnDisk(kernelRel, name string) (path, sha256Hex string, found bool) {
	root := filepath.Join("/lib/modules", kernelRel)
	if _, err := os.Stat(root); err != nil {
		return "", "", false
	}
	// 试 4 种后缀
	suffixes := []string{".ko", ".ko.zst", ".ko.xz", ".ko.gz"}
	var hit string
	filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return nil
		}
		baseName := info.Name()
		for _, suf := range suffixes {
			expected := name + suf
			if baseName == expected {
				hit = p
				return io.EOF // 用 EOF 当哨兵中止 walk
			}
			// modprobe 把 _ 换 - (反过来也常见)
			expectedAlt := strings.ReplaceAll(name, "_", "-") + suf
			if baseName == expectedAlt {
				hit = p
				return io.EOF
			}
		}
		return nil
	})
	if hit == "" {
		return "", "", false
	}
	// 算 SHA256 (.ko 通常 KB-MB 级, 不大)
	f, err := os.Open(hit)
	if err != nil {
		return hit, "", true
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return hit, "", true
	}
	return hit, hex.EncodeToString(h.Sum(nil)), true
}

// ─── 输出 ───

func writeReport(outputDir string, rep *Report) ([]string, error) {
	path := filepath.Join(outputDir, "kmodules.json")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, fmt.Errorf("打开 kmodules.json: %w", err)
	}
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	if err := enc.Encode(rep); err != nil {
		f.Close()
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	return []string{"kmodules.json"}, nil
}

// PrintSummary
func PrintSummary(outputDir string) {
	data, err := os.ReadFile(filepath.Join(outputDir, "kmodules.json"))
	if err != nil {
		return
	}
	var rep Report
	if err := json.Unmarshal(data, &rep); err != nil {
		return
	}
	fmt.Fprintln(os.Stderr, "─── kmod 内核模块对账完成 ───")
	fmt.Fprintf(os.Stderr, "  模块总数:    %d (kernel %s)\n", len(rep.Modules), rep.KernelRel)
	notOnDisk := 0
	for _, m := range rep.Modules {
		if !m.OnDiskFound {
			notOnDisk++
		}
	}
	fmt.Fprintf(os.Stderr, "  磁盘缺失:    %d (找不到 .ko)\n", notOnDisk)
	if len(rep.ProcOnly) > 0 || len(rep.SysOnly) > 0 {
		fmt.Fprintf(os.Stderr, "  🔴 视角不一致: proc_only=%d sys_only=%d\n", len(rep.ProcOnly), len(rep.SysOnly))
		for i, n := range rep.ProcOnly {
			if i >= 3 {
				break
			}
			fmt.Fprintf(os.Stderr, "      只在 /proc/modules: %s\n", n)
		}
		for i, n := range rep.SysOnly {
			if i >= 3 {
				break
			}
			fmt.Fprintf(os.Stderr, "      只在 /sys/module:   %s\n", n)
		}
	}
	if rep.KallsymsHidden {
		fmt.Fprintln(os.Stderr, "  ⚠ /proc/kallsyms 地址被隐藏 (kptr_restrict>=1); 三视角对账降为二视角")
	}
	if rep.SkippedRoot {
		fmt.Fprintln(os.Stderr, "  ⚠ 非 root 跑, 模块信息可能残缺")
	}
}
