package verdict

import (
	"os"
	"path/filepath"
	"testing"

	"strata/internal/collector/accounts"
)

// §4 — 采集→检测全链: 从 fixture 经 CollectFrom 真解析后, scoreAccounts 须检出后门
func TestScoreAccounts_FromCollectedFixture(t *testing.T) {
	base := t.TempDir()
	write := func(rel, content string) {
		p := filepath.Join(base, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("etc/passwd", "root:x:0:0:root:/root:/bin/bash\nbackdoor:x:0:0::/home/backdoor:/bin/bash\n")
	write("etc/shadow", "root:$6$x$y:19000:0:99999:7:::\nbackdoor::19600:0:99999:7:::\n")

	tags := tagSet(scoreAccounts(accounts.CollectFrom(base)))
	if f, ok := tags["uid0-nonroot"]; !ok || f.Severity != SevCritical {
		t.Error("采集→检测全链未检出 UID=0 后门 (critical)")
	}
	if _, ok := tags["empty-password"]; !ok {
		t.Error("采集→检测全链未检出空密码")
	}
}

func tagSet(fs []Finding) map[string]Finding {
	m := map[string]Finding{}
	for _, f := range fs {
		for _, t := range f.Tags {
			m[t] = f
		}
	}
	return m
}

// §2 — 各类异常都应命中对应规则
func TestScoreAccounts_Hits(t *testing.T) {
	r := &accounts.Report{
		ShadowReadable: true,
		Accounts: []accounts.Account{
			{Name: "root", UID: 0, Shell: "/bin/bash", PasswdState: accounts.PasswdSet},
			{Name: "backdoor", UID: 0, Shell: "/bin/bash", PasswdState: accounts.PasswdEmpty}, // uid0 + 空密码
			{Name: "deploy", UID: 1000, Shell: "/bin/bash", PasswdState: accounts.PasswdSet},
			{Name: "clone", UID: 1000, Shell: "/bin/bash", PasswdState: accounts.PasswdSet}, // 重复 uid1000
			{Name: "hidden", UID: 500, Shell: "/bin/bash", PasswdState: accounts.PasswdSet}, // 系统区间交互 shell
		},
		Groups: []accounts.Group{
			{Name: "sudo", Members: []string{"deploy", "www-data"}}, // www-data 系统账号在 sudo → 异常
		},
		Sudoers: []accounts.SudoRule{
			{Source: "/etc/sudoers.d/x", Subject: "deploy", NoPasswd: true, Raw: "deploy ALL=(ALL) NOPASSWD: ALL"},
		},
		AuthKeys: []accounts.AuthKey{
			{Account: "www-data", KeyType: "ssh-rsa", Fingerprint: "SHA256:xx", Path: "/var/www/.ssh/authorized_keys"},
		},
	}
	tags := tagSet(scoreAccounts(r))

	for _, want := range []string{
		"uid0-nonroot", "empty-password", "duplicate-uid",
		"sysacct-shell", "unexpected-sudo", "nopasswd-sudo", "suspicious-authkey",
	} {
		if _, ok := tags[want]; !ok {
			t.Errorf("规则未命中: %s", want)
		}
	}
	// UID=0 非 root 必须是 critical
	if f := tags["uid0-nonroot"]; f.Severity != SevCritical {
		t.Errorf("uid0-nonroot severity=%s, 期望 critical", f.Severity)
	}
	// 系统账号 sudo / key 的 target 应指向 www-data
	if f := tags["unexpected-sudo"]; f.Target != "sudo/www-data" {
		t.Errorf("unexpected-sudo target=%q", f.Target)
	}
}

// §3 — 纯净系统零误报 (干净系统零分原则)
func TestScoreAccounts_CleanNoNoise(t *testing.T) {
	r := &accounts.Report{
		ShadowReadable: true,
		Accounts: []accounts.Account{
			{Name: "root", UID: 0, Shell: "/bin/bash", PasswdState: accounts.PasswdSet},
			{Name: "daemon", UID: 1, Shell: "/usr/sbin/nologin", PasswdState: accounts.PasswdLocked},
			{Name: "www-data", UID: 33, Shell: "/usr/sbin/nologin", PasswdState: accounts.PasswdLocked},
			{Name: "sshd", UID: 110, Shell: "/usr/sbin/nologin", PasswdState: accounts.PasswdLocked},
			{Name: "deploy", UID: 1000, Shell: "/bin/bash", PasswdState: accounts.PasswdSet}, // 正常管理员
		},
		Groups: []accounts.Group{
			{Name: "sudo", Members: []string{"deploy"}}, // 普通人类账号有 sudo = 正常
		},
		Sudoers: []accounts.SudoRule{
			{Source: "/etc/sudoers", Subject: "%sudo", NoPasswd: false, Raw: "%sudo ALL=(ALL:ALL) ALL"},
		},
	}
	if fs := scoreAccounts(r); len(fs) != 0 {
		t.Errorf("纯净系统应零 finding, 实得 %d: %+v", len(fs), fs)
	}
}

// §3b — 非 root: shadow 不可读时空密码规则不应误报 (无数据不臆测)
func TestScoreAccounts_NoShadowSuppressesPwdRule(t *testing.T) {
	r := &accounts.Report{
		ShadowReadable: false,
		Accounts: []accounts.Account{
			{Name: "backdoor", UID: 0, Shell: "/bin/bash", PasswdState: accounts.PasswdUnknown},
		},
	}
	tags := tagSet(scoreAccounts(r))
	if _, ok := tags["empty-password"]; ok {
		t.Error("shadow 不可读时不应报 empty-password")
	}
	// 但 uid0-nonroot 不依赖 shadow, 仍应命中
	if _, ok := tags["uid0-nonroot"]; !ok {
		t.Error("uid0-nonroot 不依赖 shadow, 应仍命中")
	}
}
