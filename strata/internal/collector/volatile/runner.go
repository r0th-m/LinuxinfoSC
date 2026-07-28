package volatile

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"strata/internal/collector/chainlog"
)

// Collect — L2 全量采集, 按 RFC3227 在 L0 之前调用
// 返回写出的产物文件名 (供 manifest 计算 sha256)
func Collect(outputDir string) (artefacts []string, err error) {
	startedAt := time.Now().UTC()
	snap := &Snapshot{
		StartedUTC: startedAt.Format(time.RFC3339Nano),
	}
	if h, err := os.Hostname(); err == nil {
		snap.Host = h
	}
	if data, err := os.ReadFile("/proc/sys/kernel/random/boot_id"); err == nil {
		snap.BootID = strings.TrimSpace(string(data))
		snap.BootIDPath = "/proc/sys/kernel/random/boot_id"
	}
	if data, err := os.ReadFile("/proc/sys/kernel/tainted"); err == nil {
		snap.KernelTaint = strings.TrimSpace(string(data))
	}

	if runtime.GOOS == "linux" {
		procs, errs := CollectProcesses()
		snap.Processes = procs
		snap.Errors = append(snap.Errors, errs...)

		conns, errs := CollectConnections()
		snap.Connections = conns
		snap.Errors = append(snap.Errors, errs...)

		pers, errs := CollectPersistence()
		snap.Persistence = pers
		snap.Errors = append(snap.Errors, errs...)

		snap.Triggerable = DeriveTriggerable(pers, procs)
	} else {
		snap.Errors = append(snap.Errors, "L2 当前仅 Linux 实现, 其它平台留 M2.x")
	}

	snap.EndedUTC = time.Now().UTC().Format(time.RFC3339Nano)

	// 模块错误汇总进统一日志 (散在 volatile.json 里的 errors[] 同时进 _COLLECT_ERRORS.log)
	for _, e := range snap.Errors {
		chainlog.RecordAuto("VOLATILE", e)
	}

	path := filepath.Join(outputDir, "volatile.json")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, fmt.Errorf("打开 volatile.json: %w", err)
	}
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	if err := enc.Encode(snap); err != nil {
		f.Close()
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}

	return []string{"volatile.json"}, nil
}

// PrintSummary — 跑完后给 stderr 一段人类可读摘要
func PrintSummary(outputDir string) {
	path := filepath.Join(outputDir, "volatile.json")
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var snap Snapshot
	if err := json.Unmarshal(data, &snap); err != nil {
		return
	}
	fmt.Fprintln(os.Stderr, "─── L2 易失态采集完成 ───")
	fmt.Fprintf(os.Stderr, "  进程:        %d\n", len(snap.Processes))
	fmt.Fprintf(os.Stderr, "  网络连接:    %d\n", len(snap.Connections))
	fmt.Fprintf(os.Stderr, "  持久化项:    systemd=%d timers=%d cron=%d profiles=%d ssh_keys=%d udev=%d\n",
		len(snap.Persistence.SystemdUnits),
		len(snap.Persistence.SystemdTimers),
		len(snap.Persistence.Crontabs),
		len(snap.Persistence.ShellProfiles),
		len(snap.Persistence.SSHKeys),
		len(snap.Persistence.UdevRules))
	fmt.Fprintf(os.Stderr, "  可触发态:    %d\n", len(snap.Triggerable))
	if snap.KernelTaint != "" {
		fmt.Fprintf(os.Stderr, "  内核 taint:  %s\n", snap.KernelTaint)
	}
	if n := len(snap.Errors); n > 0 {
		fmt.Fprintf(os.Stderr, "  采集错误:    %d (前 3 条)\n", n)
		for i, e := range snap.Errors {
			if i >= 3 {
				break
			}
			fmt.Fprintf(os.Stderr, "    - %s\n", e)
		}
	}
}
