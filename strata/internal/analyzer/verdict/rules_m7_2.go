// M7.2 finding 规则:
//   - unlinked_binary_running     (high, orphan-exe)
//   - kmod_listing_inconsistent   (critical, 三视角不一致)
//   - kmod_unknown_on_disk        (medium, .ko 找不到)
//   - kmod_taint_unsigned         (low, taint 含 N/E)
//   - socket_high_queue           (low, tx/rx queue > 阈值)
package verdict

import (
	"fmt"
	"strings"

	"strata/internal/analyzer/evidence"
	"strata/internal/collector/kmod"
	"strata/internal/collector/volatile"
)

// 队列字节阈值 (高于此触发 socket_high_queue)
const socketHighQueueBytes = 10 * 1024 // 10 KB

func scoreOrphanExes(b *evidence.Bundle) []Finding {
	if b.Orphan == nil || len(b.Orphan.Entries) == 0 {
		return nil
	}
	var out []Finding
	for _, e := range b.Orphan.Entries {
		ev := []Evidence{{
			Source:  "orphan_exes.json",
			Locator: fmt.Sprintf("pid=%d", e.PID),
			Detail:  fmt.Sprintf("orig=%s saved=%s size=%d sha256=%s", e.OrigPath, e.SavedAs, e.SizeBytes, e.SHA256),
		}}
		f := Finding{
			ID:         makeID("orphan_exe", e.PID, e.OrigPath),
			Kind:       "proc-orphan-exe",
			Subject:    SubjProcess,
			Target:     fmt.Sprintf("pid=%d %s", e.PID, e.Comm),
			Title:      "活进程的磁盘文件已被删除 (典型攻击者擦痕)",
			Score:      18,
			Severity:   SevHigh,
			Confidence: ConfHigh,
			Evidence:   ev,
			Tags:       []string{"unlinked_binary_running", "anti_forensics"},
		}
		out = append(out, f)
	}
	return out
}

func scoreKmod(b *evidence.Bundle) []Finding {
	if b.Kmod == nil {
		return nil
	}
	var out []Finding

	// 三视角对账不一致 (critical)
	if len(b.Kmod.ProcOnly) > 0 || len(b.Kmod.SysOnly) > 0 {
		details := []string{}
		if len(b.Kmod.ProcOnly) > 0 {
			details = append(details, "只在 /proc/modules: "+strings.Join(b.Kmod.ProcOnly, ","))
		}
		if len(b.Kmod.SysOnly) > 0 {
			details = append(details, "只在 /sys/module: "+strings.Join(b.Kmod.SysOnly, ","))
		}
		f := Finding{
			ID:         makeID("kmod_inconsistent", 0, strings.Join(b.Kmod.ProcOnly, "_")+strings.Join(b.Kmod.SysOnly, "_")),
			Kind:       "kmod-listing-inconsistent",
			Subject:    SubjHost,
			Target:     "kernel modules",
			Title:      "内核模块三视角列表不一致 (强 rootkit 信号)",
			Score:      30,
			Severity:   SevCritical,
			Confidence: ConfHigh,
			Evidence: []Evidence{{
				Source: "kmodules.json",
				Detail: strings.Join(details, "; "),
			}},
			Tags: []string{"kmod_listing_inconsistent", "rootkit"},
		}
		out = append(out, f)
	}

	// per-module: .ko 磁盘缺失 / taint 标记
	// 整个 /lib/modules/$(uname -r) 都没的话, 磁盘对账失效, 跳过 kmod_unknown_on_disk 规则
	skipOnDiskRule := b.Kmod.KernelModulesDirMissing
	for _, m := range b.Kmod.Modules {
		if !skipOnDiskRule && !m.OnDiskFound && m.Name != "" {
			// 排除一些常见 builtin/虚拟模块名
			if isBuiltinLike(m.Name) {
				continue
			}
			f := Finding{
				ID:         makeID("kmod_unknown_disk", 0, m.Name),
				Kind:       "kmod-unknown-on-disk",
				Subject:    SubjHost,
				Target:     "module=" + m.Name,
				Title:      "内核模块已加载但磁盘上找不到 .ko 文件",
				Score:      10,
				Severity:   SevMedium,
				Confidence: ConfMedium,
				Evidence: []Evidence{{
					Source:  "kmodules.json",
					Locator: m.Name,
					Detail:  fmt.Sprintf("base=%s present_in=%v 已尝试 .ko/.ko.zst/.ko.xz/.ko.gz", m.BaseAddr, m.PresentIn),
				}},
				Tags: []string{"kmod_unknown_on_disk"},
			}
			out = append(out, f)
		}
		if hasUnsignedTaint(m) {
			f := Finding{
				ID:         makeID("kmod_taint", 0, m.Name),
				Kind:       "kmod-taint-unsigned",
				Subject:    SubjHost,
				Target:     "module=" + m.Name,
				Title:      "内核模块未签名 / 外部编译 (taint 标记)",
				Score:      5,
				Severity:   SevLow,
				Confidence: ConfHigh,
				Evidence: []Evidence{{
					Source:  "kmodules.json",
					Locator: m.Name,
					Detail:  "taint=" + m.Taint,
				}},
				Tags: []string{"kmod_taint_unsigned"},
			}
			out = append(out, f)
		}
	}
	return out
}

func hasUnsignedTaint(m kmod.Module) bool {
	// taint 含字符 N 或 E 表示未签名 / unsigned-external
	for _, c := range m.Taint {
		if c == 'N' || c == 'E' {
			return true
		}
	}
	return false
}

func isBuiltinLike(name string) bool {
	// 一些发行版会把模块"伪 loaded"进 /proc 但实际编入 vmlinux
	for _, p := range []string{
		"crypto_", "drm_", "snd_", "i915", "amdgpu", "nouveau",
		"video", "pcc_cpufreq", "kvm_", "msr",
	} {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

func scoreSocketQueue(b *evidence.Bundle) []Finding {
	if b.Volatile == nil {
		return nil
	}
	var out []Finding
	for _, c := range b.Volatile.Connections {
		if c.TxQueue < socketHighQueueBytes && c.RxQueue < socketHighQueueBytes {
			continue
		}
		// 跳过 LISTEN socket (rx_queue 表示半连接队列, 不是数据)
		if c.State == "LISTEN" {
			continue
		}
		f := Finding{
			ID: makeID("sock_queue", c.PID, fmt.Sprintf("%s:%d->%s:%d",
				c.LocalAddr, c.LocalPort, c.RemoteAddr, c.RemotePort)),
			Kind:       "conn-socket-high-queue",
			Subject:    SubjConnection,
			Target:     fmt.Sprintf("%s %s:%d→%s:%d", c.Proto, c.LocalAddr, c.LocalPort, c.RemoteAddr, c.RemotePort),
			Title:      "网络连接队列异常大 (待发或待收数据 > 10KB)",
			Score:      4,
			Severity:   SevLow,
			Confidence: ConfMedium,
			Evidence: []Evidence{{
				Source:  "volatile.json",
				Locator: fmt.Sprintf("inode=%d pid=%d comm=%s", c.Inode, c.PID, c.Comm),
				Detail:  fmt.Sprintf("tx_queue=%d rx_queue=%d retrans=%d state=%s", c.TxQueue, c.RxQueue, c.Retrans, c.State),
			}},
			Tags: []string{"socket_high_queue"},
		}
		out = append(out, f)
	}
	return out
}

// 抑制未使用警告
var _ = volatile.Connection{}
