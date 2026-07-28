package accounts

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeFixture — 在 base 下造 etc/passwd 等 + home authorized_keys
func writeFixture(t *testing.T, base string, files map[string]string) {
	t.Helper()
	for rel, content := range files {
		p := filepath.Join(base, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// 一套覆盖 CatScale/Solar 认证面强项的 fixture: 全量账号 + 组 + sudoers(.d) + key
func baseFixture() map[string]string {
	return map[string]string{
		"etc/passwd": strings.Join([]string{
			"root:x:0:0:root:/root:/bin/bash",
			"daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin",
			"www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin",
			"deploy:x:1000:1000:Deploy User:/home/deploy:/bin/bash",
			"backdoor:x:0:0::/home/backdoor:/bin/bash", // UID=0 非 root (留给检测层判)
			"clone:x:1000:1000::/home/clone:/bin/bash", // 重复 UID 1000
			"",
		}, "\n"),
		"etc/shadow": strings.Join([]string{
			"root:$6$abc$def:19000:0:99999:7:::",
			"daemon:*:18000:0:99999:7:::",
			"www-data:!:18000:0:99999:7:::",
			"deploy:$6$xyz$uvw:19500:0:99999:7:::",
			"backdoor::19600:0:99999:7:::", // 空密码
			"",
		}, "\n"),
		"etc/group": strings.Join([]string{
			"root:x:0:",
			"sudo:x:27:deploy",
			"docker:x:998:deploy",
			"www-data:x:33:",
			"",
		}, "\n"),
		"etc/sudoers": strings.Join([]string{
			"# 注释行, 应被跳过",
			"Defaults env_reset", // Defaults 应被跳过
			"root ALL=(ALL:ALL) ALL",
			"%sudo ALL=(ALL:ALL) ALL",
			"",
		}, "\n"),
		"etc/sudoers.d/deploy":             "deploy ALL=(ALL) NOPASSWD: ALL\n",
		"home/deploy/.ssh/authorized_keys": "ssh-ed25519 dGVzdGtleWJsb2I= attacker@kali\ncommand=\"/bin/false\",no-pty ssh-rsa dGVzdA== backdoor@evil\n",
	}
}

func TestCollectFrom_FullInventory(t *testing.T) {
	base := t.TempDir()
	writeFixture(t, base, baseFixture())
	r := CollectFrom(base)

	// 账号: 全量采到 6 个 (不过滤任何"可疑"账号)
	if len(r.Accounts) != 6 {
		t.Fatalf("账号数=%d, 期望 6 (须采全量)", len(r.Accounts))
	}
	byName := map[string]Account{}
	for _, a := range r.Accounts {
		byName[a.Name] = a
	}
	if byName["backdoor"].UID != 0 {
		t.Errorf("backdoor UID=%d, 期望 0", byName["backdoor"].UID)
	}
	if !strings.Contains(byName["www-data"].Shell, "nologin") {
		t.Errorf("www-data shell=%q", byName["www-data"].Shell)
	}
	if byName["deploy"].Gecos != "Deploy User" {
		t.Errorf("deploy gecos=%q", byName["deploy"].Gecos)
	}

	// shadow 已采: 密码状态正确
	if !r.ShadowReadable {
		t.Fatal("ShadowReadable 应为 true")
	}
	checkState := map[string]string{
		"root": PasswdSet, "backdoor": PasswdEmpty, "www-data": PasswdLocked, "daemon": PasswdLocked,
	}
	for name, want := range checkState {
		if got := byName[name].PasswdState; got != want {
			t.Errorf("%s PasswdState=%q, 期望 %q", name, got, want)
		}
	}

	// 组: sudo / docker 成员采到
	groupByName := map[string]Group{}
	for _, g := range r.Groups {
		groupByName[g.Name] = g
	}
	if len(groupByName["sudo"].Members) != 1 || groupByName["sudo"].Members[0] != "deploy" {
		t.Errorf("sudo 组成员=%v", groupByName["sudo"].Members)
	}

	// sudoers: 采到授权行, Defaults/注释被跳过, NOPASSWD 识别
	var hasNopasswd, hasDefaults bool
	for _, s := range r.Sudoers {
		if strings.HasPrefix(s.Raw, "Defaults") {
			hasDefaults = true
		}
		if s.Subject == "deploy" && s.NoPasswd {
			hasNopasswd = true
		}
	}
	if hasDefaults {
		t.Error("Defaults 行不应被当作授权采集")
	}
	if !hasNopasswd {
		t.Error("未识别 sudoers.d/deploy 的 NOPASSWD 授权")
	}
	// root / %sudo / deploy 三条授权
	if len(r.Sudoers) != 3 {
		t.Errorf("sudoers 授权数=%d, 期望 3, 内容=%+v", len(r.Sudoers), r.Sudoers)
	}

	// authorized_keys: 两条都采到, 字段+指纹正确
	if len(r.AuthKeys) != 2 {
		t.Fatalf("authkey 数=%d, 期望 2", len(r.AuthKeys))
	}
	k0 := r.AuthKeys[0]
	if k0.KeyType != "ssh-ed25519" || k0.Comment != "attacker@kali" || k0.Account != "deploy" {
		t.Errorf("key0=%+v", k0)
	}
	if !strings.HasPrefix(k0.Fingerprint, "SHA256:") {
		t.Errorf("key0 指纹=%q", k0.Fingerprint)
	}
	k1 := r.AuthKeys[1]
	if k1.KeyType != "ssh-rsa" || !strings.Contains(k1.Options, "command=") {
		t.Errorf("key1 options 未捕获 command=: %+v", k1)
	}
}

// 非 root: shadow 读不到 → 降级标注, 不报错, 不臆测密码状态
func TestCollectFrom_NoShadowDegrade(t *testing.T) {
	base := t.TempDir()
	f := baseFixture()
	delete(f, "etc/shadow")
	writeFixture(t, base, f)
	r := CollectFrom(base)

	if r.ShadowReadable {
		t.Error("无 shadow 时 ShadowReadable 应为 false")
	}
	if len(r.Accounts) != 6 {
		t.Errorf("账号数=%d, 无 shadow 也应采全 passwd", len(r.Accounts))
	}
	for _, a := range r.Accounts {
		if a.PasswdState != PasswdUnknown {
			t.Errorf("%s 无 shadow 时 PasswdState 应 unknown, 实得 %q", a.Name, a.PasswdState)
		}
	}
	// 不应因缺 shadow 产生 error (那是预期的非 root 场景)
	for _, e := range r.Errors {
		if strings.Contains(e, "shadow") {
			t.Errorf("缺 shadow 不应记 error: %q", e)
		}
	}
}
