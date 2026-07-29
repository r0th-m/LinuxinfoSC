package baseline

import (
	"fmt"
	"os"
	"path/filepath"

	rpmdb "github.com/knqyf263/go-rpmdb/pkg"

	// 注册 "sqlite" database/sql driver: go-rpmdb 的 sqlite 后端 (Fedora 33+ /
	// openEuler 新系的 rpmdb.sqlite) 经 sql.Open("sqlite", ...) 打开, 驱动需消费方引入。
	// 纯 Go (modernc 转译), 无 cgo, 不破坏零 exec / 静态编译纪律。
	_ "github.com/glebarez/go-sqlite"
)

// rpmdb 数据库候选文件名 (go-rpmdb 按内容自动识别格式):
//   - rpmdb.sqlite: sqlite 后端 (Fedora 33+ / openEuler 新系)
//   - Packages:     Berkeley DB 后端 (CentOS/RHEL 7 及更早、Euler 老系)
//   - Packages.db:  个别发行版命名
var rpmDBCandidates = []string{"rpmdb.sqlite", "Packages", "Packages.db"}

// parseRpmBaseline — 读 rpmdb → 全量包文件清单 (绝对路径 -> 期望摘要)。
// 返回 (基线, 包记录数, 错误)。
//
// 对着 rpm 格式语义写 (go-rpmdb 的解析参照 rpm 源码 lib/tagexts.c), 不猜值:
//   - 只收带文件摘要的条目 (目录等无摘要条目跳过)
//   - %config / %ghost 文件跳过: 配置本就会被管理员改、ghost 是运行时生成,
//     两者拿去对账必报结构性 FP (dpkg 侧同理: conffiles 不进 .md5sums)
//   - 摘要算法随包记录 (RPMTAG_FILEDIGESTALGO): CentOS7 是 md5,
//     Fedora/openEuler 新系默认 sha256; 不支持的算法整包跳过, 不降级猜 md5
func parseRpmBaseline(rpmDir string) (map[string]expectation, int, error) {
	var dbPath string
	for _, name := range rpmDBCandidates {
		p := filepath.Join(rpmDir, name)
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() {
			dbPath = p
			break
		}
	}
	if dbPath == "" {
		return nil, 0, fmt.Errorf("rpmdb 目录下未找到数据库文件 (试过 %v)", rpmDBCandidates)
	}

	db, err := rpmdb.Open(dbPath)
	if err != nil {
		return nil, 0, fmt.Errorf("打开 rpmdb %s: %w", dbPath, err)
	}
	defer db.Close()

	pkgs, err := db.ListPackages()
	if err != nil {
		return nil, 0, fmt.Errorf("枚举 rpmdb 包记录: %w", err)
	}

	out := map[string]expectation{}
	for _, pkg := range pkgs {
		if pkg == nil {
			continue
		}
		algo := rpmAlgo(pkg.DigestAlgorithm)
		if algo == "" {
			continue // 摘要算法不支持, 整包跳过 (不猜)
		}
		files, err := pkg.InstalledFiles()
		if err != nil {
			continue // 单包记录损坏不阻断全量
		}
		for _, f := range files {
			if f.Digest == "" {
				continue // 目录/无摘要条目
			}
			if int32(f.Flags)&(rpmdb.RPMFILE_CONFIG|rpmdb.RPMFILE_GHOST) != 0 {
				continue
			}
			out[f.Path] = expectation{digest: f.Digest, algo: algo}
		}
	}
	return out, len(pkgs), nil
}

// rpmAlgo — RPMTAG_FILEDIGESTALGO → 本采集器支持的摘要名; 不支持返回 ""
func rpmAlgo(d rpmdb.DigestAlgorithm) string {
	switch d {
	case rpmdb.PGPHASHALGO_MD5:
		return "md5"
	case rpmdb.PGPHASHALGO_SHA256:
		return "sha256"
	}
	return ""
}
