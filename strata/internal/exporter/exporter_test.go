package exporter

import (
	"strings"
	"testing"

	"strata/internal/collector/volatile"
)

func TestRenderProcesses(t *testing.T) {
	snap := &volatile.Snapshot{Processes: []volatile.Process{
		{PID: 100, PPID: 1, UID: 0, Comm: "evil", Exe: "/tmp/x", ExeDel: true},
		{PID: 1, PPID: 0, UID: 0, Comm: "systemd", Exe: "/lib/systemd/systemd"},
	}}
	out := renderProcesses(snap)
	// 按 PID 排序 (systemd 在前), 含进程 + 删除 exe 的客观标记
	if !strings.Contains(out, "systemd") || !strings.Contains(out, "⚠exe已删") {
		t.Errorf("进程渲染缺关键内容:\n%s", out)
	}
	if strings.Index(out, "\t1\t") > strings.Index(out, "\t100\t") && strings.Contains(out, "\t1\t") {
		t.Error("进程未按 PID 升序")
	}
}

func TestRenderConnections(t *testing.T) {
	snap := &volatile.Snapshot{Connections: []volatile.Connection{
		{Proto: "tcp", State: "ESTABLISHED", LocalAddr: "10.0.0.1", LocalPort: 5000, RemoteAddr: "1.2.3.4", RemotePort: 443, PID: 9, Comm: "curl"},
		{Proto: "tcp", State: "LISTEN", LocalAddr: "0.0.0.0", LocalPort: 22, PID: 5, Comm: "sshd"},
	}}
	out := renderConnections(snap)
	// LISTEN 应排在 ESTABLISHED 前
	if strings.Index(out, "LISTEN") > strings.Index(out, "ESTABLISHED") {
		t.Error("LISTEN 应优先显示")
	}
	if !strings.Contains(out, "1.2.3.4:443") || !strings.Contains(out, "sshd") {
		t.Errorf("连接渲染缺关键内容:\n%s", out)
	}
}

func TestRenderPersistence(t *testing.T) {
	snap := &volatile.Snapshot{Persistence: volatile.PersistenceData{
		SystemdUnits: []volatile.SystemdUnit{{Name: "evil.service", State: "enabled", ExecStart: "/tmp/bad"}},
		LdSoPreload:  "/tmp/rootkit.so",
	}}
	out := renderPersistence(snap)
	if !strings.Contains(out, "evil.service") || !strings.Contains(out, "ld.so.preload") || !strings.Contains(out, "/tmp/rootkit.so") {
		t.Errorf("持久化渲染缺关键内容:\n%s", out)
	}
}
