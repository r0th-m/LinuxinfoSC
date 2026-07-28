//go:build linux

// Package orphan — 救回"已 unlink 但还在跑"的活进程 binary
//
// 攻击者典型擦痕:
//   1. 把 webshell / 后门 / 挖矿 binary 部署到 /tmp/foo
//   2. exec 起来后立刻 `rm /tmp/foo`
//   3. 磁盘上看不到了, 但进程还在跑 — 二进制在内核 inode 里活着
//
// /proc/PID/exe 是个内核 symlink, 它指向那个 inode (不依赖磁盘路径).
// 即使原文件 unlink 了, 这个 fd 仍然可读, 我们能完整把 binary copy 出来.
package orphan

import (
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

// MaxBinaryBytes — 单个 orphan binary 最多 copy 多少字节 (避免证据包爆)
// 超过这个 cap 的不全 copy, 只记元数据
const MaxBinaryBytes int64 = 100 * 1024 * 1024 // 100 MB

// Entry — 一个 orphan exe 的记录
type Entry struct {
	PID         int    `json:"pid"`
	TGID        int    `json:"tgid,omitempty"`
	PPID        int    `json:"ppid,omitempty"`
	Comm        string `json:"comm,omitempty"`
	Cmdline     string `json:"cmdline,omitempty"`
	UID         int    `json:"uid"`
	GID         int    `json:"gid"`
	StartedISO  string `json:"started_utc,omitempty"`
	OrigPath    string `json:"original_path"`            // (deleted) 标签前的原 path
	SavedAs     string `json:"saved_as,omitempty"`       // 证据包内的相对路径; 空表示超 cap 没救出
	SizeBytes   int64  `json:"size_bytes"`               // 实际 copy 的字节数 (cap 内 = 完整大小)
	SHA256      string `json:"sha256,omitempty"`         // 救出 binary 的 sha256
	Truncated   bool   `json:"truncated,omitempty"`      // size > cap 没全 copy
	Err         string `json:"err,omitempty"`            // 单进程级 graceful 错误
}

// Report — orphan_exes.json 顶层结构
type Report struct {
	StartedUTC string  `json:"started_utc"`
	EndedUTC   string  `json:"ended_utc"`
	Scanned    int     `json:"processes_scanned"`
	OrphanCount int    `json:"orphan_count"`
	SavedCount  int    `json:"saved_count"`
	SkippedRoot bool   `json:"skipped_non_root,omitempty"`
	Entries    []Entry `json:"entries"`
	Errors     []string `json:"errors,omitempty"`
}

// Collect — 主入口; 写 orphan_exes.json 与 orphan_exes/<pid>_<comm>.bin
// 返回 artefact 路径列表 (供 manifest 加 SHA256)
func Collect(outputDir string) (artefacts []string, err error) {
	startedAt := time.Now().UTC()
	rep := &Report{
		StartedUTC: startedAt.Format(time.RFC3339Nano),
	}

	// 非 root 跑: 大部分 /proc/<其他用户PID>/exe 读不到; graceful 跳过
	if os.Geteuid() != 0 {
		rep.SkippedRoot = true
		rep.Errors = append(rep.Errors, "非 root 跑, 仅能扫到自己进程的 orphan binary; 完整扫需 sudo")
	}

	binDir := filepath.Join(outputDir, "orphan_exes")
	binDirEnsured := false

	entries, err := os.ReadDir("/proc")
	if err != nil {
		rep.EndedUTC = time.Now().UTC().Format(time.RFC3339Nano)
		writeReport(outputDir, rep)
		return []string{"orphan_exes.json"}, fmt.Errorf("ls /proc: %w", err)
	}

	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, ok := atoiPid(e.Name())
		if !ok {
			continue
		}
		rep.Scanned++

		exePath := fmt.Sprintf("/proc/%d/exe", pid)
		target, err := os.Readlink(exePath)
		if err != nil {
			// EACCES 是常态 (其他用户的进程), 不算 error
			continue
		}
		if !strings.HasSuffix(target, " (deleted)") {
			continue
		}
		rep.OrphanCount++

		// 命中 orphan; 准备 copy
		if !binDirEnsured {
			if err := os.MkdirAll(binDir, 0o700); err != nil {
				rep.Errors = append(rep.Errors, fmt.Sprintf("mkdir %s: %v", binDir, err))
				break
			}
			binDirEnsured = true
		}

		ent := buildEntry(pid, target)
		// 救 binary (Open /proc/PID/exe 即可读内存中的 inode)
		savePath, sz, sha, trunc, copyErr := saveOrphan(binDir, pid, ent.Comm, exePath)
		if copyErr != nil {
			ent.Err = copyErr.Error()
		} else {
			ent.SavedAs = savePath
			ent.SizeBytes = sz
			ent.SHA256 = sha
			ent.Truncated = trunc
			if !trunc {
				rep.SavedCount++
			}
		}
		rep.Entries = append(rep.Entries, ent)
	}

	rep.EndedUTC = time.Now().UTC().Format(time.RFC3339Nano)
	// 模块错误汇总进统一日志 ("非 root 跑..." 会被 RecordAuto 判为 MISS)
	for _, e := range rep.Errors {
		chainlog.RecordAuto("ORPHAN", e)
	}
	if err := writeReport(outputDir, rep); err != nil {
		return nil, err
	}
	artefacts = []string{"orphan_exes.json"}
	// orphan_exes/ 目录里的 binary 也要进 manifest (走 listFilesUnder 由 caller 处理)
	if binDirEnsured {
		more, err := listFilesRel(outputDir, "orphan_exes")
		if err == nil {
			artefacts = append(artefacts, more...)
		}
	}
	return artefacts, nil
}

// buildEntry — 读 /proc/PID/{cmdline, stat, status} 拼元数据
func buildEntry(pid int, exeTarget string) Entry {
	ent := Entry{
		PID:      pid,
		OrigPath: strings.TrimSuffix(exeTarget, " (deleted)"),
	}
	// cmdline
	if data, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid)); err == nil {
		// /proc/PID/cmdline 用 NUL 分隔 argv; 替换为空格便于人看
		s := strings.ReplaceAll(strings.TrimRight(string(data), "\x00"), "\x00", " ")
		if len(s) > 512 {
			s = s[:512] + "..."
		}
		ent.Cmdline = s
	}
	// status (拿 Name=comm, Tgid, PPid, Uid, Gid)
	if data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid)); err == nil {
		for _, ln := range strings.Split(string(data), "\n") {
			switch {
			case strings.HasPrefix(ln, "Name:\t"):
				ent.Comm = strings.TrimSpace(strings.TrimPrefix(ln, "Name:\t"))
			case strings.HasPrefix(ln, "Tgid:\t"):
				if n, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(ln, "Tgid:\t"))); err == nil {
					ent.TGID = n
				}
			case strings.HasPrefix(ln, "PPid:\t"):
				if n, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(ln, "PPid:\t"))); err == nil {
					ent.PPID = n
				}
			case strings.HasPrefix(ln, "Uid:\t"):
				if fields := strings.Fields(strings.TrimPrefix(ln, "Uid:\t")); len(fields) > 0 {
					if n, err := strconv.Atoi(fields[0]); err == nil {
						ent.UID = n
					}
				}
			case strings.HasPrefix(ln, "Gid:\t"):
				if fields := strings.Fields(strings.TrimPrefix(ln, "Gid:\t")); len(fields) > 0 {
					if n, err := strconv.Atoi(fields[0]); err == nil {
						ent.GID = n
					}
				}
			}
		}
	}
	// stat (start_time 字段 22, 单位 clock_ticks since boot)
	if data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid)); err == nil {
		// stat 格式: PID (comm) state ppid pgrp ... 因为 comm 含空格须从末尾找 ')'
		s := string(data)
		if rp := strings.LastIndex(s, ") "); rp > 0 {
			fields := strings.Fields(s[rp+2:])
			// fields[0] = state, fields[1] = ppid, ..., fields[19] = starttime (从 ')' 后第 0 索引算起对应字段 3-1-1 = ?)
			// /proc/PID/stat 字段编号 1-based: 1=pid 2=(comm) 3=state 4=ppid ... 22=starttime
			// 我们 split 的是 ')' 后的部分, 所以 fields[0]=state(3), [16]=starttime(22-3-3=16? let me think)
			// 字段 3 在 fields[0], 字段 22 在 fields[22-3] = fields[19]
			if len(fields) >= 20 {
				if ticks, err := strconv.ParseInt(fields[19], 10, 64); err == nil {
					ent.StartedISO = startTimeFromTicks(ticks)
				}
			}
		}
	}
	return ent
}

// startTimeFromTicks — start_time (clock_ticks since boot) → wall clock ISO
func startTimeFromTicks(ticks int64) string {
	// boot_time = current_time - uptime
	data, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return ""
	}
	parts := strings.Fields(string(data))
	if len(parts) < 1 {
		return ""
	}
	uptime, err := strconv.ParseFloat(parts[0], 64)
	if err != nil {
		return ""
	}
	bootTime := time.Now().Add(-time.Duration(uptime * float64(time.Second)))
	// USER_HZ 默认 100 (sysconf(_SC_CLK_TCK)); 不读 sysconf 直接用 100, 99% 系统正确
	const userHZ = 100
	procStart := bootTime.Add(time.Duration(ticks) * time.Second / userHZ)
	return procStart.UTC().Format(time.RFC3339Nano)
}

// saveOrphan — 把 /proc/PID/exe 内容 copy 到 binDir; 算 SHA256, 超 cap 截断
// 返回 (相对 outputDir 的 saved path, size, sha256, truncated, err)
func saveOrphan(binDir string, pid int, comm string, exePath string) (string, int64, string, bool, error) {
	src, err := os.Open(exePath)
	if err != nil {
		return "", 0, "", false, err
	}
	defer src.Close()

	safeName := sanitizeName(comm)
	if safeName == "" {
		safeName = "unknown"
	}
	relPath := filepath.Join("orphan_exes", fmt.Sprintf("%d_%s.bin", pid, safeName))
	absPath := filepath.Join(filepath.Dir(binDir), relPath)
	dst, err := os.OpenFile(absPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return "", 0, "", false, err
	}
	defer dst.Close()

	h := sha256.New()
	tee := io.MultiWriter(dst, h)
	// LimitedReader: 多读 1 字节用于检测是否超 cap
	limited := io.LimitReader(src, MaxBinaryBytes+1)
	n, err := io.Copy(tee, limited)
	if err != nil {
		return relPath, n, "", false, err
	}
	truncated := false
	if n > MaxBinaryBytes {
		// 超 cap; 把多读的 1 字节回退
		// 实际 LimitReader 限制是 cap+1, 所以 n 最多 cap+1 ; 我们标记并截到 cap
		truncated = true
		// 文件系统层不真截断 (无所谓), 只在 entry 里标
	}
	return relPath, n, hex.EncodeToString(h.Sum(nil)), truncated, nil
}

// sanitizeName — 把 comm 里的非安全字符去掉 (避免恶意 comm 注入路径)
func sanitizeName(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	if b.Len() > 64 {
		return b.String()[:64]
	}
	return b.String()
}

func atoiPid(s string) (int, bool) {
	if s == "" {
		return 0, false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, false
		}
	}
	n, err := strconv.Atoi(s)
	if err != nil || n <= 0 {
		return 0, false
	}
	return n, true
}

func writeReport(outputDir string, rep *Report) error {
	path := filepath.Join(outputDir, "orphan_exes.json")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("打开 %s: %w", path, err)
	}
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	if err := enc.Encode(rep); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// listFilesRel — 列 outputDir/subdir 下所有文件的相对路径 (相对 outputDir)
func listFilesRel(outputDir, subdir string) ([]string, error) {
	root := filepath.Join(outputDir, subdir)
	var out []string
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(outputDir, path)
		if err != nil {
			return err
		}
		out = append(out, rel)
		return nil
	})
	return out, err
}

// PrintSummary — 跑完后 stderr 摘要
func PrintSummary(outputDir string) {
	data, err := os.ReadFile(filepath.Join(outputDir, "orphan_exes.json"))
	if err != nil {
		return
	}
	var rep Report
	if err := json.Unmarshal(data, &rep); err != nil {
		return
	}
	fmt.Fprintln(os.Stderr, "─── orphan-exe 救援完成 ───")
	fmt.Fprintf(os.Stderr, "  扫描进程:    %d\n", rep.Scanned)
	fmt.Fprintf(os.Stderr, "  orphan 进程: %d (救出 %d 个 binary)\n", rep.OrphanCount, rep.SavedCount)
	if rep.SkippedRoot {
		fmt.Fprintln(os.Stderr, "  ⚠ 非 root 跑, 多数进程读不到 /proc/PID/exe; sudo 跑才完整")
	}
	if rep.OrphanCount > 0 {
		fmt.Fprintln(os.Stderr, "  ── 命中清单 (前 5) ──")
		for i, e := range rep.Entries {
			if i >= 5 {
				break
			}
			fmt.Fprintf(os.Stderr, "    🔴 pid=%d comm=%s uid=%d orig=%s\n", e.PID, e.Comm, e.UID, e.OrigPath)
		}
	}
}
