package verdict

import (
	"testing"

	"strata/internal/collector/baseline"
)

func TestScoreBaseline(t *testing.T) {
	r := &baseline.Report{
		PkgSystem: "dpkg",
		Tampered: []baseline.TamperedFile{
			{Path: "/usr/bin/ls", ExpectedMD5: "aaa", ActualMD5: "bbb"},
		},
		DevAnomalies: []string{"/dev/.hidden-rk"},
	}
	tags := tagSet(scoreBaseline(r))

	if f, ok := tags["pkg-tampered"]; !ok || f.Severity != SevCritical {
		t.Errorf("篡改应命中 critical, 实得 %+v", f)
	}
	if _, ok := tags["dev-anomaly"]; !ok {
		t.Error("/dev 异常未命中")
	}
}

// 干净系统 (无篡改无异常) 零 finding
func TestScoreBaseline_Clean(t *testing.T) {
	r := &baseline.Report{PkgSystem: "dpkg", Checked: 500}
	if fs := scoreBaseline(r); len(fs) != 0 {
		t.Errorf("干净基线应零 finding, 实得 %d", len(fs))
	}
}
