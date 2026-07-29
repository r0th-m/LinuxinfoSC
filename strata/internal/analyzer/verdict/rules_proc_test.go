package verdict

import (
	"testing"

	"strata/internal/collector/volatile"
)

// loginuid 哨兵误判回归: 旧证据包未归一的 2^32-1 不得报 loginuid-mismatch
func TestScoreProcesses_LoginUIDSentinel(t *testing.T) {
	snap := &volatile.Snapshot{Processes: []volatile.Process{
		{PID: 1, Comm: "systemd", UID: 0, LoginUID: 4294967295}, // 哨兵 (旧包形态) → 不报
		{PID: 2, Comm: "sshd", UID: 0, LoginUID: -1},            // 已归一 → 不报
		{PID: 3, Comm: "sudo", UID: 0, LoginUID: 1000},          // 真 mismatch → 报
	}}
	fs := scoreProcesses(snap)
	if len(fs) != 1 {
		t.Fatalf("哨兵应豁免, 只报真 mismatch 1 条, 实得 %d: %+v", len(fs), fs)
	}
	if fs[0].Kind != "proc-loginuid" || fs[0].Target != "pid=3 comm=sudo" {
		t.Errorf("loginuid finding 异常: %+v", fs[0])
	}
}
