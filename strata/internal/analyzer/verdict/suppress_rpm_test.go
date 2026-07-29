package verdict

import (
	"strings"
	"testing"

	"strata/internal/analyzer/evidence"
	"strata/internal/collector/baseline"
)

// rpm 篡改 (含 sha256 算法标注) 产出 file-pkg-tampered, 与 dpkg 同语义
func TestScoreBaseline_Rpm(t *testing.T) {
	r := &baseline.Report{
		PkgSystem: "rpm",
		Tampered: []baseline.TamperedFile{{
			Path:        "/usr/sbin/sshd",
			ExpectedMD5: strings.Repeat("a", 64),
			ActualMD5:   strings.Repeat("b", 64),
			DigestAlgo:  "sha256",
		}},
	}
	fs := scoreBaseline(r)
	if len(fs) != 1 || fs[0].Kind != "file-pkg-tampered" {
		t.Fatalf("rpm 篡改应产出 file-pkg-tampered: %+v", fs)
	}
	if fs[0].Severity != SevCritical {
		t.Errorf("rpm 篡改应为 critical: %+v", fs[0])
	}
}

// rpm 语义下的包基线对账: baseline.json 来自 rpmdb (pkg_system=rpm),
// Verified 集同样驱动 suppress (与 dpkg 同一出口 pkg-baseline-verified)
func TestSuppress_RpmBaselineVerified(t *testing.T) {
	b := &evidence.Bundle{Baseline: &baseline.Report{
		PkgSystem: "rpm",
		Packages:  412,
		Checked:   1830,
		Verified:  []string{"/usr/bin/sudo", "/usr/bin/passwd"},
	}}
	findings := []Finding{
		{Kind: "file-suid", Subject: SubjFile, Target: "/usr/bin/sudo", Tags: []string{"suid"}},
		{Kind: "file-suid", Subject: SubjFile, Target: "/usr/bin/passwd", Tags: []string{"suid"}},
		// rpmdb 未登记 (非发行版原生) → 不抑制
		{Kind: "file-suid", Subject: SubjFile, Target: "/tmp/.x/suid", Tags: []string{"suid"}},
	}
	applySuppress(findings, b)

	if !findings[0].Suppressed || findings[0].SuppressedBy != "pkg-baseline-verified" {
		t.Errorf("rpm verified suid 应被抑制: %+v", findings[0])
	}
	if !findings[1].Suppressed {
		t.Errorf("rpm verified suid 应被抑制: %+v", findings[1])
	}
	if findings[2].Suppressed {
		t.Errorf("rpmdb 未登记文件不应抑制: %+v", findings[2])
	}
}

// hw (CentOS7) 模拟: 真机重采不可行, 用"含 rpm 包基线的合成 baseline +
// hw 同型 finding"验证 18+6 条结构性 FP 的消除路径。
// hw 现状是 pkg_system=rpm 但 checked=0 (rpm 未实现), suppress 全落空;
// 本测试即改造后的预期行为。
func TestSuppress_HwCentOS7Simulation(t *testing.T) {
	// 18 条 file-suid: CentOS7 发行版原生 suid 位二进制 (rpm 登记且摘要一致)
	suidPaths := []string{
		"/usr/bin/sudo", "/usr/bin/passwd", "/usr/bin/chage", "/usr/bin/gpasswd",
		"/usr/bin/newgrp", "/usr/bin/mount", "/usr/bin/umount", "/usr/bin/su",
		"/usr/bin/pkexec", "/usr/bin/crontab", "/usr/bin/at", "/usr/bin/chfn",
		"/usr/bin/chsh", "/usr/bin/ssh-agent", "/usr/bin/wall", "/usr/bin/write",
		"/usr/sbin/unix_chkpwd", "/usr/sbin/pam_timestamp_check",
	}
	// 6 条脚本类: 发行版包自带的系统脚本 (内核参数/初始化类元数据误命中)
	scriptPaths := []string{
		"/etc/rc.d/rc.local", "/etc/sysctl.conf", "/etc/sysconfig/network",
		"/etc/profile.d/lang.sh", "/etc/profile.d/colorls.sh", "/etc/bashrc",
	}
	verified := append(append([]string{}, suidPaths...), scriptPaths...)
	b := &evidence.Bundle{Baseline: &baseline.Report{
		PkgSystem: "rpm",
		Packages:  412,
		Checked:   len(verified),
		Verified:  verified,
	}}

	var findings []Finding
	for _, p := range suidPaths {
		findings = append(findings, Finding{Kind: "file-suid", Subject: SubjFile, Target: p, Tags: []string{"suid"}})
	}
	for _, p := range scriptPaths {
		findings = append(findings, Finding{Kind: "file-etc-script", Subject: SubjFile, Target: p, Tags: []string{"script"}})
	}
	// 对照组: 攻击者落地的 suid 后门, rpmdb 未登记 → 必须留下
	findings = append(findings, Finding{Kind: "file-suid", Subject: SubjFile, Target: "/usr/local/bin/.kworker", Tags: []string{"suid"}})

	applySuppress(findings, b)

	suppressed := 0
	for _, f := range findings[:24] {
		if f.Suppressed && f.SuppressedBy == "pkg-baseline-verified" {
			suppressed++
		}
	}
	if suppressed != 24 {
		t.Errorf("18+6 条结构性 FP 应全部被包基线对账抑制, 实抑制 %d", suppressed)
	}
	if findings[24].Suppressed {
		t.Errorf("未登记后门不应抑制: %+v", findings[24])
	}
}
