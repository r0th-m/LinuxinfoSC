package baseline

import (
	"crypto/md5"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func md5hex(s string) string {
	sum := md5.Sum([]byte(s))
	return hex.EncodeToString(sum[:])
}

func TestCollectFrom_DpkgTamper(t *testing.T) {
	base := t.TempDir()
	mustWrite(t, filepath.Join(base, "bin/ls"), "real-ls-content")     // 与基线一致
	mustWrite(t, filepath.Join(base, "bin/ps"), "EVIL-replaced-by-rk") // 被替换
	mustWrite(t, filepath.Join(base, "usr/bin/find"), "real-find")     // 在 /usr/bin (默认校验目录)

	// 基线: ls/find 用真实 md5; ps 用"原始"md5 (与磁盘上 EVIL 不符)
	md5sums := fmt.Sprintf("%s  bin/ls\n%s  bin/ps\n%s  usr/bin/find\n%s  usr/share/doc/x\n",
		md5hex("real-ls-content"), md5hex("original-ps-content"), md5hex("real-find"), md5hex("doc"))
	mustWrite(t, filepath.Join(base, "var/lib/dpkg/info/coreutils.md5sums"), md5sums)

	r := CollectFrom(base, []string{"/bin", "/usr/bin"})
	if r.PkgSystem != "dpkg" {
		t.Fatalf("pkg_system=%s, 期望 dpkg", r.PkgSystem)
	}
	// 只校验 /bin /usr/bin 内的 (usr/share/doc 不在 → 不算)
	if r.Checked != 3 {
		t.Errorf("checked=%d, 期望 3 (ls/ps/find)", r.Checked)
	}
	if len(r.Tampered) != 1 || r.Tampered[0].Path != "/bin/ps" {
		t.Errorf("篡改检测错, 期望仅 /bin/ps: %+v", r.Tampered)
	}
	// md5 一致的进 Verified (供 verdict 包基线对账抑制), 且排序稳定
	if len(r.Verified) != 2 || r.Verified[0] != "/bin/ls" || r.Verified[1] != "/usr/bin/find" {
		t.Errorf("verified 集错, 期望 [/bin/ls /usr/bin/find]: %+v", r.Verified)
	}
}

func TestCollectFrom_DevAnomaly(t *testing.T) {
	base := t.TempDir()
	mustWrite(t, filepath.Join(base, "var/lib/dpkg/info/x.md5sums"), "")
	mustWrite(t, filepath.Join(base, "dev/.hidden-rk-config"), "evil") // /dev 顶层普通文件

	r := CollectFrom(base, []string{"/bin"})
	found := false
	for _, p := range r.DevAnomalies {
		if p == "/dev/.hidden-rk-config" {
			found = true
		}
	}
	if !found {
		t.Errorf("/dev 普通文件未被标记: %v", r.DevAnomalies)
	}
}

func TestCollectFrom_NoPkgSystem(t *testing.T) {
	base := t.TempDir() // 无 dpkg/rpm
	r := CollectFrom(base, nil)
	if r.PkgSystem != "unknown" {
		t.Errorf("无包系统应为 unknown, 实得 %s", r.PkgSystem)
	}
}

func mustWrite(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}
