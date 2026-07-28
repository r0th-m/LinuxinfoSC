// Package triage — 分诊评分器(轻量, 采集器内)
//
// 职责严格限定: 只回答"这个文件值不值得做 L1 深采(哈希/YARA)"
// 不下定性结论(那是分析器 verdict 的活), 召回优先, 宁可错杀
//
// 规则融合: LinIR 评分思想(单点低分组合高分) + Solar 检查项 + 业界 DFIR cheatsheet
package triage

import (
	"strings"

	"strata/internal/collector/index"
)

// Hit — 命中条目, 一个 FileEntry 可有多条
type Hit struct {
	Path    string   `json:"path"`
	Score   int      `json:"score"`
	Reasons []string `json:"reasons"`
	Size    int64    `json:"size"`
}

// Config — 分诊规则配置
type Config struct {
	// 触发深采的最低分(>=)
	Threshold int
	// L1 单次最大深采文件数 (硬上限, 防失控)
	MaxHits int
	// 单文件最大读字节(YARA/哈希时间封顶); 0 = 不限
	MaxFileBytes int64
}

func DefaultConfig() Config {
	return Config{
		Threshold:    10,
		MaxHits:      5000,
		MaxFileBytes: 256 << 20, // 256 MiB
	}
}

// Scorer — 流式打分器(吃 FileEntry, 攒可疑命中)
type Scorer struct {
	cfg  Config
	hits []Hit
}

func New(cfg Config) *Scorer { return &Scorer{cfg: cfg} }

func (s *Scorer) Hits() []Hit { return s.hits }

// OnEntry — 实现 index.EntryTap, 让 L0 walker 旁路喂入(零额外扫盘)
func (s *Scorer) OnEntry(e *index.FileEntry) { s.Score(e) }

// Score — 对单条目评分, >= threshold 则加入命中清单
// 评分采用 LinIR 风格: 单条规则给低分, 多条命中累加触发深采
func (s *Scorer) Score(e *index.FileEntry) {
	if e == nil || e.Path == "" || e.Err != "" {
		return
	}
	// 只关心普通文件(目录/软链/设备等不深采)
	if !isRegular(e.Mode) {
		return
	}
	if len(s.hits) >= s.cfg.MaxHits {
		return
	}

	score := 0
	var reasons []string

	add := func(pts int, why string) {
		score += pts
		reasons = append(reasons, why)
	}

	path := e.Path
	name := lastName(path)
	mode := e.Mode

	// R1: 临时目录里的文件 +5; 是可执行 +5
	if inTempDir(path) {
		add(5, "in-temp-dir")
		if isExec(mode) {
			add(5, "temp-dir-executable")
		}
	}

	// R2: SUID/SGID 文件 +10; 不在标准路径再 +5
	if hasSUID(mode) {
		add(10, "suid")
		if !inStdSystemPath(path) {
			add(5, "suid-nonstd-path")
		}
	}
	if hasSGID(mode) {
		add(8, "sgid")
	}

	// R3: 隐藏可执行(. 开头且 +x)+8 — Linux 后门常见手法
	if strings.HasPrefix(name, ".") && isExec(mode) && !inStdSystemPath(path) {
		add(8, "hidden-executable")
	}

	// R4: 标准系统二进制路径里出现的非包管理器文件 +15(由 verdict 阶段抑制误报)
	//     现阶段仅靠路径前缀, 后续 verdict 用包数据库做 suppress
	if inSystemBinDir(path) && (strings.HasPrefix(name, ".") || isExec(mode)) {
		// 临时简化: 不主动加, 留 verdict 用包基线判
		// 此处仅给"路径异常"的轻提示
		_ = name
	}

	// R5: .so 出现在用户家/tmp/shm — 异常库 +10
	if strings.HasSuffix(name, ".so") || strings.Contains(name, ".so.") {
		if strings.HasPrefix(path, "/home/") || strings.HasPrefix(path, "/root/") ||
			strings.HasPrefix(path, "/tmp/") || strings.HasPrefix(path, "/dev/shm/") {
			add(10, "shared-lib-in-userland")
		}
	}

	// R6: 脚本扩展名出现在 /tmp /dev/shm /var/tmp +5
	if inTempDir(path) {
		for _, ext := range []string{".sh", ".py", ".pl", ".rb", ".elf"} {
			if strings.HasSuffix(name, ext) {
				add(5, "tempdir-script:"+ext)
				break
			}
		}
	}

	// R7: webshell 候选(扩展名包含但不限于) +8
	if isWebshellCandidate(name) {
		add(8, "webshell-candidate")
	}

	// R8: mtime > ctime(mtime 被向后篡改, ctime 是元数据修改时间, 通常不变)+8
	//     注意 ctime 任何属性修改都会更新, 所以 mtime > ctime 是反常
	if e.MtimeNs > 0 && e.CtimeNs > 0 && e.MtimeNs > e.CtimeNs+int64(60e9) {
		add(8, "mtime-after-ctime")
	}

	// R9: 属主异常 — root 拥有的文件在用户家目录下且可执行 +5
	if e.UID == 0 && strings.HasPrefix(path, "/home/") && isExec(mode) {
		add(5, "root-owned-exec-in-home")
	}

	// R10: 极小可执行(可能是 dropper / shellcode loader) — < 4KiB 且 +x
	if isExec(mode) && e.Size > 0 && e.Size < 4096 && !inStdSystemPath(path) {
		add(3, "tiny-executable")
	}

	// R11: 名字纯数字 / 含 "..." / "  " 等迷惑性命名 +5
	if isObfuscatedName(name) {
		add(5, "obfuscated-name")
	}

	if score >= s.cfg.Threshold {
		s.hits = append(s.hits, Hit{
			Path:    path,
			Score:   score,
			Reasons: reasons,
			Size:    e.Size,
		})
	}
}
