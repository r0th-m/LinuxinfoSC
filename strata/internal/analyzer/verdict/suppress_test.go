package verdict

import (
	"testing"

	"strata/internal/analyzer/evidence"
	"strata/internal/collector/baseline"
)

// 包基线对账: 包登记且 md5 一致 → 抑制 suid/webshell 类结构性 FP
func TestSuppress_PkgBaselineVerified(t *testing.T) {
	b := &evidence.Bundle{Baseline: &baseline.Report{
		Verified: []string{"/usr/bin/sudo", "/usr/share/nginx/html/x.php"},
	}}
	findings := []Finding{
		{Kind: "file-suid", Subject: SubjFile, Target: "/usr/bin/sudo", Tags: []string{"suid"}},
		{Kind: "file-webshell-candidate", Subject: SubjFile, Target: "/usr/share/nginx/html/x.php",
			Tags: []string{"webshell-candidate"}},
		// 未登记文件不抑制
		{Kind: "file-suid", Subject: SubjFile, Target: "/opt/dropped/suid-bins", Tags: []string{"suid"}},
		// 已登记但带 YARA 内容命中: 包对账不解释内容签名, 不抑制
		{Kind: "file-suid", Subject: SubjFile, Target: "/usr/bin/sudo",
			Tags: []string{"suid", "yara:generic_shellcode"}},
	}
	applySuppress(findings, b)

	if !findings[0].Suppressed || findings[0].SuppressedBy != "pkg-baseline-verified" {
		t.Errorf("verified suid 应被包基线抑制: %+v", findings[0])
	}
	if !findings[1].Suppressed {
		t.Errorf("verified webshell-candidate 应被包基线抑制: %+v", findings[1])
	}
	if findings[2].Suppressed {
		t.Errorf("未登记文件不应抑制: %+v", findings[2])
	}
	if findings[3].Suppressed {
		t.Errorf("YARA 命中不应被包基线抑制: %+v", findings[3])
	}
}

// 无 baseline 数据 (如 rpm 未实现) 时不得误抑制
func TestSuppress_NoBaselineNoOp(t *testing.T) {
	findings := []Finding{
		{Kind: "file-suid", Subject: SubjFile, Target: "/usr/bin/sudo", Tags: []string{"suid"}},
	}
	applySuppress(findings, &evidence.Bundle{})
	if findings[0].Suppressed {
		t.Errorf("无 baseline 不应抑制: %+v", findings[0])
	}
}

// 采集器自产物排除: LinuxSC_ 输出目录形态 / evidence 契约文件形态
func TestSuppress_CollectorSelfArtefact(t *testing.T) {
	cases := []struct {
		path string
		want bool
	}{
		{"/root/LinuxSC_10.0.0.1_host/Persistence/etc/ld.so.conf", true}, // 输出目录命名 scheme
		{"/tmp/evidence/manifest.json", true},                            // 证据包契约文件
		{"/var/tmp/evidence/manifest.sig", true},                         // 签名契约文件
		{"/home/u/evidence/volatile.json", false},                        // 非契约文件不波及
		{"/etc/manifest.json", false},                                    // 非 evidence 目录不波及
		{"/usr/bin/LinuxSC_config", false},                               // 文件名前缀不算 (判的是目录组件)
	}
	for _, c := range cases {
		if got := isCollectorArtefact(c.path); got != c.want {
			t.Errorf("isCollectorArtefact(%q)=%v, 期望 %v", c.path, got, c.want)
		}
	}
	// 经 applySuppress 出口留痕
	findings := []Finding{{
		Kind: "file-shared-lib-in-userland", Subject: SubjFile,
		Target: "/root/LinuxSC_10.0.0.1_host/Persistence/etc/ld.so.conf",
		Tags:   []string{"shared-lib-in-userland"},
	}}
	applySuppress(findings, &evidence.Bundle{})
	if !findings[0].Suppressed || findings[0].SuppressedBy != "collector-self-artefact" {
		t.Errorf("自产物应抑制并留痕: %+v", findings[0])
	}
}
