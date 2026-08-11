// VShell 规则测试:合成正/负样本,对报告痕迹写,不对值写。
package verdict

import (
	"os"
	"path/filepath"
	"testing"

	"strata/internal/analyzer/evidence"
	"strata/internal/collector/volatile"
)

func TestVShellMarkerAndTmpShell(t *testing.T) {
	dir := t.TempDir()
	idx := filepath.Join(dir, "index.jsonl")
	content := `{"path":"/tmp/log_de.log","size":0}
{"path":"/tmp/bash","size":1234}
{"path":"/tmp/jLm59x0Uizh","size":1150584}
{"path":"/var/tmp/log_de-0.log","size":0}
{"path":"/usr/bin/bash","size":999}
{"path":"/home/user/notes/log_de.log","size":3}
`
	if err := os.WriteFile(idx, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	b := &evidence.Bundle{IndexJSONLPath: idx}
	fs := scoreVShell(b)
	var kinds []string
	for _, f := range fs {
		kinds = append(kinds, f.Kind)
	}
	// 命中: /tmp/log_de.log + /var/tmp/log_de-0.log(marker×2) + /tmp/bash(shell×1)
	if len(fs) != 3 {
		t.Fatalf("应 3 条命中, 实得 %d: %v", len(fs), kinds)
	}
	if countKind(fs, "file-vshell-marker") != 2 {
		t.Errorf("marker 应 2 条(temp 路径限定), 实得 %d", countKind(fs, "file-vshell-marker"))
	}
	if countKind(fs, "file-vshell-tmp-shell") != 1 {
		t.Errorf("tmp-shell 应 1 条, 实得 %d", countKind(fs, "file-vshell-tmp-shell"))
	}
	// 负样本: /usr/bin/bash 与 /home/user/.../log_de.log 不在可写目录, 不命中
	for _, f := range fs {
		if f.Target == "/usr/bin/bash" || f.Target == "/home/user/notes/log_de.log" {
			t.Errorf("负样本误命中: %s", f.Target)
		}
	}
	for _, f := range fs {
		if f.Severity != SevCritical && f.Severity != SevHigh {
			t.Errorf("文件类命中应 critical/high: %+v", f)
		}
	}
}

func TestVShellKworkerMasq(t *testing.T) {
	snap := &volatile.Snapshot{Processes: []volatile.Process{
		{PID: 10, Comm: "[kworker/0:2]", Exe: "/memfd:a (deleted)"}, // 伪装+memfd 双命中
		{PID: 11, Comm: "[kthreadd]", Exe: ""},                      // 真内核线程: 无 exe, 不报
		{PID: 12, Comm: "bash", Exe: "/usr/bin/bash"},               // 正常进程
	}}
	fs := scoreVShellProcs(snap)
	if countKind(fs, "proc-vshell-kworker-masq") != 1 {
		t.Fatalf("kworker 伪装应 1 条: %+v", fs)
	}
	if countKind(fs, "proc-vshell-memfd-exec") != 1 {
		t.Fatalf("memfd 执行应 1 条: %+v", fs)
	}
	for _, f := range fs {
		if f.Target == "pid=11 comm=[kthreadd]" || f.Target == "pid=12 comm=bash" {
			t.Errorf("负样本误命中: %+v", f)
		}
	}
}

func TestVShellTripleConn(t *testing.T) {
	mk := func(pid int, remote string, port int) volatile.Connection {
		return volatile.Connection{Proto: "tcp", State: "ESTABLISHED", PID: pid,
			Comm: "agent", RemoteAddr: remote, RemotePort: port}
	}
	snap := &volatile.Snapshot{
		Processes: []volatile.Process{{PID: 100, Comm: "agent"}},
		Connections: []volatile.Connection{
			mk(100, "203.0.113.9", 16379), mk(100, "203.0.113.9", 16379),
			mk(100, "203.0.113.9", 16379), // 三条同目标 → 命中
			mk(200, "203.0.113.9", 443), mk(200, "203.0.113.9", 443), // 两条 → 不报
		},
	}
	fs := scoreVShellConns(snap)
	if len(fs) != 1 || fs[0].Kind != "conn-vshell-triple-conn" {
		t.Fatalf("triple-conn 应 1 条: %+v", fs)
	}
	if fs[0].Severity != SevMedium {
		t.Errorf("行为形态起手 medium: %+v", fs[0])
	}
}

func TestVShellDNSBypass(t *testing.T) {
	snap := &volatile.Snapshot{Connections: []volatile.Connection{
		{Proto: "udp", State: "", PID: 5, Comm: "curl", RemoteAddr: "8.8.8.8", RemotePort: 53},          // 命中
		{Proto: "udp", State: "", PID: 6, Comm: "curl", RemoteAddr: "127.0.0.53", RemotePort: 53},       // 本机 stub 豁免
		{Proto: "udp", State: "", PID: 7, Comm: "systemd-resolve", RemoteAddr: "1.1.1.1", RemotePort: 53}, // resolver 豁免
		{Proto: "tcp", State: "ESTABLISHED", PID: 8, Comm: "curl", RemoteAddr: "1.1.1.1", RemotePort: 443}, // 非 DNS 端口
		{Proto: "udp", State: "", PID: 9, Comm: "curl", RemoteAddr: "192.168.1.1", RemotePort: 53},      // 内网 DNS 豁免
	}}
	fs := scoreVShellConns(snap)
	if len(fs) != 1 || fs[0].Kind != "conn-vshell-dns-bypass" {
		t.Fatalf("dns-bypass 应恰好 1 条(8.8.8.8): %+v", fs)
	}
}

func TestVShellNilSafety(t *testing.T) {
	// 空包(quick 采无 index/无 volatile)不炸不报
	b := &evidence.Bundle{}
	if fs := scoreVShell(b); len(fs) != 0 {
		t.Fatalf("空包应零命中: %+v", fs)
	}
}

func countKind(fs []Finding, kind string) int {
	n := 0
	for _, f := range fs {
		if f.Kind == kind {
			n++
		}
	}
	return n
}
