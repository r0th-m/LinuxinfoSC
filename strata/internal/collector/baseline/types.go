// Package baseline — L1 完整性基线对比 (P1-A)
//
// 取证意图 (见 docs/07 取证问题⑤「系统被动过手脚吗」): rootkit 会替换系统命令
// (ls/ps/netstat/ss 被换成会隐藏自己的版本)。不与"可信基线"比对, 你看到的一切
// 都可能是假的。本采集器用包管理器的文件指纹基线解析对比,
// 检测系统二进制是否被篡改 —— 不调 dpkg/rpm 外部命令 (零 exec 纪律)。
//
// 基线源:
//
//	Debian/Ubuntu: /var/lib/dpkg/info/*.md5sums (纯文本: "<md5>  <相对路径>")
//	RHEL/CentOS/openEuler/Fedora: /var/lib/rpm 下的 rpmdb (Berkeley DB / sqlite,
//	              纯 Go 解析, 经 github.com/knqyf263/go-rpmdb, MIT)
//
// 读文件算摘要用 O_NOATIME (root 下不污染 atime, 符合 strata 取证原则)。
package baseline

// 默认校验目录: 系统命令所在 (rootkit 主战场)。lib 默认不校验 (I/O 大)。
var DefaultDirs = []string{"/bin", "/sbin", "/usr/bin", "/usr/sbin"}

// Report — baseline.json 顶层
type Report struct {
	Host         string         `json:"host"`
	StartedUTC   string         `json:"started_utc"`
	EndedUTC     string         `json:"ended_utc"`
	PkgSystem    string         `json:"pkg_system"`              // dpkg / rpm / unknown
	Packages     int            `json:"packages,omitempty"`      // 读到的包记录数 (诊断"库在但 0 校验"类缺口)
	CheckedDirs  []string       `json:"checked_dirs"`            // 实际校验的目录
	Checked      int            `json:"checked"`                 // 校验文件数
	Verified     []string       `json:"verified,omitempty"`      // 包登记且摘要复核一致 (供 verdict 抑制结构性 FP)
	Tampered     []TamperedFile `json:"tampered"`                // 摘要不匹配 (篡改/替换)
	Missing      []string       `json:"missing,omitempty"`       // 基线声明但文件丢失
	DevAnomalies []string       `json:"dev_anomalies,omitempty"` // /dev 下的普通文件 (rootkit 常藏)
	Errors       []string       `json:"errors,omitempty"`
}

// expectation — 包基线里一个文件的期望摘要
type expectation struct {
	digest string // 十六进制摘要
	algo   string // md5 / sha256 (dpkg 恒 md5; rpm 随包记录 FILEDIGESTALGO)
}

// TamperedFile — 一个与包基线不符的文件
type TamperedFile struct {
	Path        string `json:"path"`
	ExpectedMD5 string `json:"expected_md5"`        // 包基线声明的 (字段名沿用 dpkg 版; 非 md5 时见 digest_algo)
	ActualMD5   string `json:"actual_md5"`          // 实际算出的
	DigestAlgo  string `json:"digest_algo,omitempty"` // 摘要算法, 空 = md5 (rpm 新系常为 sha256)
}
