// VShell C2 检测规则 (2026-08-11, vshell 深度分析报告沉淀, 4.9.3 破解版在野)。
//
// 规则全部对着报告的实锤痕迹写 (E:\tool\vshell-分析):
//   - file-vshell-marker        (critical): /tmp|/var/tmp|/dev/shm 的 log_de.log 单实例标记
//   - file-vshell-tmp-shell     (high):     /tmp/{sh,bash,zsh} shell 副本 (终端功能落盘)
//   - proc-vshell-kworker-masq  (high):     [kworker] 形态进程名但 exe 链接存在 (用户态伪装内核线程)
//   - proc-vshell-memfd-exec    (high):     exe = /memfd:* (deleted) (memfd_create+fexecve 无落地执行)
//   - conn-vshell-triple-conn   (medium):   同进程同目标 ≥3 条并发 ESTABLISHED (conf/main/chan 上线形态)
//   - conn-vshell-dns-bypass    (medium):   非 resolver 进程直连外网 53/853 (绕系统 resolver)
//
// 证据等级诚实边界:
//   - ebpf 通道 (TC/XDP 挂载) 需要 bpftool/clsact 状态面, strata 采集侧无此项
//     (LinuxSC.sh P1-3 有), 本文件不写无数据源规则;
//   - triple-conn/dns-bypass 是行为形态, 误报面未真机校准, 起手 medium;
//   - 报告标注 [推断] 的内容 (OSS 信箱命名/隧道逐函数行为) 不落规则。
package verdict

import (
	"fmt"
	"strings"

	"strata/internal/analyzer/evidence"
	"strata/internal/collector/index"
	"strata/internal/collector/volatile"
)

// vshell 单实例标记文件名 (报告 §3.4.1/§5.5: stager 与 stageless 两端启动即查)
var vshellMarkerNames = map[string]bool{
	"log_de.log":   true,
	"log_de-0.log": true,
}

// /tmp 下 shell 副本的精确名 (报告 §10.1: 终端功能复制 shell 再 exec)
var vshellTmpShellNames = map[string]bool{
	"/tmp/sh":   true,
	"/tmp/bash": true,
	"/tmp/zsh":  true,
}

// 系统 resolver/合法 DNS 客户端允许清单 (dns-bypass 规则豁免; 对结构写, 可按观察扩充)
var dnsResolverComms = map[string]bool{
	"systemd-resolve": true,
	"systemd-network": true,
	"dnsmasq":         true,
	"named":           true,
	"unbound":         true,
	"systemd":         true,
	"dnscrypt-proxy":  true,
}

func scoreVShell(b *evidence.Bundle) []Finding {
	var out []Finding
	out = append(out, scoreVShellIndex(b)...)
	out = append(out, scoreVShellProcs(b.Volatile)...)
	out = append(out, scoreVShellConns(b.Volatile)...)
	return out
}

// 文件面: 单实例标记 + /tmp shell 副本 (流读 index.jsonl, 不全装内存)
func scoreVShellIndex(b *evidence.Bundle) []Finding {
	if b.IndexJSONLPath == "" {
		return nil
	}
	var markers, shells []string
	_ = evidence.StreamIndex(b.IndexJSONLPath, func(e *index.FileEntry) bool {
		base := e.Path
		if i := strings.LastIndexByte(base, '/'); i >= 0 {
			base = base[i+1:]
		}
		if vshellMarkerNames[base] && inTempPath(e.Path+"/") {
			markers = append(markers, e.Path)
		}
		if vshellTmpShellNames[e.Path] {
			shells = append(shells, e.Path)
		}
		return true
	})
	var out []Finding
	for _, p := range markers {
		out = append(out, Finding{
			ID:         makeID("vshell_marker", 0, p),
			Kind:       "file-vshell-marker",
			Subject:    SubjFile,
			Target:     p,
			Title:      "VShell 单实例标记文件 (log_de.log) 存在于可写目录——存在即曾植入",
			Score:      26,
			Severity:   SevCritical,
			Confidence: ConfHigh,
			Evidence: []Evidence{{
				Source:  "index.jsonl",
				Locator: p,
				Detail:  "vshell 分析报告 §3.4.1/§11.2: 该文件无合法用途, stager/stageless 启动即查",
			}},
			Tags: []string{"vshell", "c2_marker"},
		})
	}
	for _, p := range shells {
		out = append(out, Finding{
			ID:         makeID("vshell_tmpshell", 0, p),
			Kind:       "file-vshell-tmp-shell",
			Subject:    SubjFile,
			Target:     p,
			Title:      "/tmp 下 shell 副本 (VShell 终端功能落盘特征)",
			Score:      20,
			Severity:   SevHigh,
			Confidence: ConfMedium, // 应急工具/运维脚本也可能放 shell 副本, 人审核
			Evidence: []Evidence{{
				Source:  "index.jsonl",
				Locator: p,
				Detail:  "vshell 分析报告 §10.1: 终端启动时复制 shell 到 /tmp 再 exec (规避父进程检测)",
			}},
			Tags: []string{"vshell", "shell_copy"},
		})
	}
	return out
}

// indexEntry 说明:StreamIndex 回调直接吃 *index.FileEntry(顶部 import),
// 不再另做镜像类型。

func scoreVShellProcs(snap *volatile.Snapshot) []Finding {
	if snap == nil {
		return nil
	}
	var out []Finding
	for _, p := range snap.Processes {
		// [kworker] 形态伪装: 名字像内核线程, 但内核线程没有 exe 链接——
		// exe 存在 = 用户态进程冒充 (报告 §3.4.6: argv[0]=[kworker/0:2])
		comm := p.Comm
		if strings.HasPrefix(comm, "[") && strings.HasSuffix(comm, "]") && p.Exe != "" {
			out = append(out, Finding{
				ID:         makeID("vshell_kworker", p.PID, comm),
				Kind:       "proc-vshell-kworker-masq",
				Subject:    SubjProcess,
				Target:     fmt.Sprintf("pid=%d comm=%s", p.PID, comm),
				Title:      "内核线程形态进程名但持有用户态 exe (VShell [kworker] 伪装)",
				Score:      22,
				Severity:   SevHigh,
				Confidence: ConfHigh,
				Evidence: []Evidence{{
					Source:  "volatile.json",
					Locator: fmt.Sprintf("pid=%d", p.PID),
					Detail:  fmt.Sprintf("comm=%s exe=%s——真内核线程无 exe 链接", comm, p.Exe),
				}},
				Tags: []string{"vshell", "masquerade"},
			})
		}
		// memfd 无落地执行: exe 指向已删除的 memfd (报告 §3.4.5: memfd_create("a")+fexecve)
		if strings.HasPrefix(p.Exe, "/memfd:") {
			conf := ConfMedium
			score := 16
			if p.ExeDel { // deleted 的 memfd 是教科书形态, 置信升档
				conf = ConfHigh
				score = 22
			}
			out = append(out, Finding{
				ID:         makeID("vshell_memfd", p.PID, p.Exe),
				Kind:       "proc-vshell-memfd-exec",
				Subject:    SubjProcess,
				Target:     fmt.Sprintf("pid=%d comm=%s", p.PID, p.Comm),
				Title:      "进程从匿名内存文件执行 (memfd, 磁盘无本体——VShell stage 不落盘形态)",
				Score:      score,
				Severity:   SevHigh,
				Confidence: conf,
				Evidence: []Evidence{{
					Source:  "volatile.json",
					Locator: fmt.Sprintf("pid=%d", p.PID),
					Detail:  fmt.Sprintf("exe=%s exe_deleted=%v", p.Exe, p.ExeDel),
				}},
				Tags: []string{"vshell", "fileless", "memfd"},
			})
		}
	}
	return out
}

func scoreVShellConns(snap *volatile.Snapshot) []Finding {
	if snap == nil {
		return nil
	}
	var out []Finding

	// 同进程同目标 ≥3 条并发 ESTABLISHED TCP (报告 §17.1: 上线建 conf/main/chan 三连接)
	type key struct {
		pid   int
		remote string
	}
	groups := map[key][]volatile.Connection{}
	for _, c := range snap.Connections {
		if c.State != "ESTABLISHED" || c.PID == 0 || c.RemoteAddr == "" {
			continue
		}
		if !strings.HasPrefix(c.Proto, "tcp") {
			continue
		}
		k := key{c.PID, fmt.Sprintf("%s:%d", c.RemoteAddr, c.RemotePort)}
		groups[k] = append(groups[k], c)
	}
	for k, conns := range groups {
		if len(conns) < 3 {
			continue
		}
		proc := findProc(snap, k.pid)
		comm := ""
		if proc != nil {
			comm = proc.Comm
		}
		out = append(out, Finding{
			ID:         makeID("vshell_triple", k.pid, k.remote),
			Kind:       "conn-vshell-triple-conn",
			Subject:    SubjConnection,
			Target:     fmt.Sprintf("pid=%d %s → %s ×%d", k.pid, comm, k.remote, len(conns)),
			Title:      "同进程同目标 ≥3 条并发 TCP 长连接 (VShell conf/main/chan 上线形态)",
			Score:      10,
			Severity:   SevMedium,
			Confidence: ConfLow, // 行为形态, 连接池型客户端也可能撞线, 人审核
			Evidence: []Evidence{{
				Source:  "volatile.json",
				Locator: fmt.Sprintf("pid=%d", k.pid),
				Detail:  fmt.Sprintf("目标 %s, 并发 ESTABLISHED %d 条", k.remote, len(conns)),
			}},
			Tags: []string{"vshell", "c2_channel"},
		})
	}

	// 非 resolver 进程直连外网 53/853 (报告 §15.4: DNS 通道绕系统 resolver)
	for _, c := range snap.Connections {
		if c.State == "LISTEN" || c.RemoteAddr == "" {
			continue
		}
		if c.RemotePort != 53 && c.RemotePort != 853 {
			continue
		}
		if isLocal(c.RemoteAddr) || strings.HasPrefix(c.RemoteAddr, "127.") {
			continue // 私网 + 本机回环(含 127.0.0.53 stub)——正常路径, 豁免
		}
		if dnsResolverComms[c.Comm] {
			continue
		}
		out = append(out, Finding{
			ID:         makeID("vshell_dns", c.PID, fmt.Sprintf("%s:%d", c.RemoteAddr, c.RemotePort)),
			Kind:       "conn-vshell-dns-bypass",
			Subject:    SubjConnection,
			Target:     fmt.Sprintf("pid=%d %s → %s:%d", c.PID, c.Comm, c.RemoteAddr, c.RemotePort),
			Title:      "非系统 resolver 进程直连外网 DNS 端口 (VShell DNS 通道绕 resolver 形态)",
			Score:      10,
			Severity:   SevMedium,
			Confidence: ConfLow, // dig/应用内置 DNS 也会撞线, 人审核
			Evidence: []Evidence{{
				Source:  "volatile.json",
				Locator: fmt.Sprintf("inode=%d pid=%d comm=%s", c.Inode, c.PID, c.Comm),
				Detail:  fmt.Sprintf("proto=%s state=%s remote=%s:%d", c.Proto, c.State, c.RemoteAddr, c.RemotePort),
			}},
			Tags: []string{"vshell", "dns_tunnel"},
		})
	}
	return out
}
