package baseline

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// testdata/Packages — 真实 rpmdb (Berkeley DB Hash v9, libuuid 单包样本),
// 取自 go-rpmdb 测试数据 (MIT):
// https://github.com/knqyf263/go-rpmdb/tree/master/pkg/testdata/libuuid

func sha256hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// 真实 rpmdb 解析: 路径全绝对、摘要为十六进制、%config/%ghost 已剔除
func TestParseRpmBaseline_RealDB(t *testing.T) {
	bl, npkg, err := parseRpmBaseline("testdata")
	if err != nil {
		t.Fatalf("parseRpmBaseline: %v", err)
	}
	if npkg < 1 {
		t.Fatalf("包记录数=%d, 期望 >=1", npkg)
	}
	if len(bl) == 0 {
		t.Fatal("基线为空")
	}
	for path, exp := range bl {
		if !strings.HasPrefix(path, "/") {
			t.Errorf("非绝对路径: %q", path)
		}
		switch exp.algo {
		case "md5":
			if len(exp.digest) != 32 {
				t.Errorf("%s md5 摘要长度 %d != 32", path, len(exp.digest))
			}
		case "sha256":
			if len(exp.digest) != 64 {
				t.Errorf("%s sha256 摘要长度 %d != 64", path, len(exp.digest))
			}
		default:
			t.Errorf("%s 未知摘要算法 %q", path, exp.algo)
		}
	}
}

// 端到端: rpmdb 机器上 CollectFrom 走 rpm 分支
// (样本内文件磁盘上不存在 → 进 Missing; checked=0 但 pkg_system/packages 必须正确)
func TestCollectFrom_Rpm(t *testing.T) {
	// 不用 t.TempDir: go-rpmdb 的 ndb 探测分支在格式不符时不关文件 (上游 bug,
	// Linux 无害), Windows 上 TempDir RemoveAll 会因文件锁报错 — 改为尽力清理
	base, err := os.MkdirTemp("", "strata-rpm-e2e")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(base) })

	data, err := os.ReadFile("testdata/Packages")
	if err != nil {
		t.Fatalf("读测试 rpmdb: %v", err)
	}
	rpmDir := filepath.Join(base, "var/lib/rpm")
	if err := os.MkdirAll(rpmDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rpmDir, "Packages"), data, 0o644); err != nil {
		t.Fatal(err)
	}

	r := CollectFrom(base, []string{"/"}) // "/" 覆盖全部绝对路径
	if r.PkgSystem != "rpm" {
		t.Fatalf("pkg_system=%s, 期望 rpm", r.PkgSystem)
	}
	if r.Packages < 1 {
		t.Errorf("packages=%d, 期望 >=1", r.Packages)
	}
	if r.Checked != 0 {
		t.Errorf("checked=%d, 期望 0 (文件都不存在)", r.Checked)
	}
	if len(r.Missing) == 0 {
		t.Error("基线声明的文件全部缺失, Missing 应非空")
	}
	if len(r.Tampered) != 0 {
		t.Errorf("不应有篡改: %+v", r.Tampered)
	}
}

// sha256 摘要复核 (rpm 新系 FILEDIGESTALGO=sha256): 一致进 verified, 不符进 tampered 并带算法标注
func TestVerifyAgainst_Sha256(t *testing.T) {
	base := t.TempDir()
	mustWrite(t, filepath.Join(base, "sbin/sshd"), "real-sshd-content")
	mustWrite(t, filepath.Join(base, "bin/ls"), "EVIL-replaced-by-rk")

	bl := map[string]expectation{
		"/sbin/sshd": {digest: sha256hex("real-sshd-content"), algo: "sha256"},
		"/bin/ls":    {digest: sha256hex("original-ls-content"), algo: "sha256"},
	}
	r := &Report{}
	verifyAgainst(base, bl, []string{"/sbin", "/bin"}, r)

	if r.Checked != 2 {
		t.Errorf("checked=%d, 期望 2", r.Checked)
	}
	if len(r.Verified) != 1 || r.Verified[0] != "/sbin/sshd" {
		t.Errorf("verified 集错: %+v", r.Verified)
	}
	if len(r.Tampered) != 1 || r.Tampered[0].Path != "/bin/ls" {
		t.Fatalf("篡改检测错: %+v", r.Tampered)
	}
	if r.Tampered[0].DigestAlgo != "sha256" {
		t.Errorf("篡改条目应标注 digest_algo=sha256: %+v", r.Tampered[0])
	}
}
