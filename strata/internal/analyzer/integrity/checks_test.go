package integrity

import (
	"testing"

	"strata/internal/collector/volatile"
)

// integ-masq POSIX 惯例覆盖: sshd 会话形态 / 登录 shell "-" 前缀不算 masquerade
func TestCheckExeVsCmdline_PosixConventions(t *testing.T) {
	snap := &volatile.Snapshot{Processes: []volatile.Process{
		// ① sshd 会话进程: argv0 固定改写为 "sshd: <user>@<tty>" — 惯例, 不报
		{PID: 100, Comm: "sshd", Exe: "/usr/sbin/sshd", Cmdline: []string{"sshd: root@pts/0,pts/1"}},
		// ② 登录 shell: argv0 "-" 前缀 — 惯例, 不报
		{PID: 101, Comm: "bash", Exe: "/usr/bin/bash", Cmdline: []string{"-bash"}},
		{PID: 102, Comm: "zsh", Exe: "/usr/bin/zsh", Cmdline: []string{"-zsh", "-l"}},
		// ③ 真伪装: exe 是 bash 却自称 rsyslogd — 必须报
		{PID: 103, Comm: "rsyslogd", Exe: "/usr/bin/bash", Cmdline: []string{"/usr/sbin/rsyslogd"}},
	}}
	fs := checkExeVsCmdline(snap)
	if len(fs) != 1 {
		t.Fatalf("应只报真伪装 1 条, 实得 %d: %+v", len(fs), fs)
	}
	if fs[0].Target != "pid=103 comm=rsyslogd" || fs[0].Kind != "integ-masq" {
		t.Errorf("masq finding 异常: %+v", fs[0])
	}
}
