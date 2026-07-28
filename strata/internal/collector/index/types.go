// Package index — 采集器 L0 全盘轻量索引
// 核心理念: 只采元数据, 不读文件内容; O_NOATIME 不污染时间线; 并发 + 流式
package index

import (
	"flag"
	"fmt"
	"os"
)

// FileEntry — L0 单条元数据 (绝不含文件内容)
type FileEntry struct {
	Path    string `json:"path"`
	Size    int64  `json:"size"`
	Mode    uint32 `json:"mode"` // 含类型位 + 权限位
	UID     uint32 `json:"uid"`
	GID     uint32 `json:"gid"`
	Inode   uint64 `json:"inode"`
	Dev     uint64 `json:"dev"`
	Nlink   uint32 `json:"nlink"`
	MtimeNs int64  `json:"mtime_ns"` // Unix ns
	AtimeNs int64  `json:"atime_ns"`
	CtimeNs int64  `json:"ctime_ns"`
	BtimeNs int64  `json:"btime_ns"` // 出生时间 (statx, 0=不支持)
	LinkTo  string `json:"link_to,omitempty"`
	Err     string `json:"err,omitempty"` // 该项的错误(权限/损坏等), 不阻断遍历
}

// CollectOpts —— collect 子命令参数
type CollectOpts struct {
	Quick     bool
	Target    string
	OutputDir string
	Workers   int
	XDev      bool   // 不跨文件系统
	Excludes  string // 逗号分隔的路径前缀, 跳过 /proc /sys /dev 等
	Force     bool   // 跳过 preflight 失败
	NoEFU     bool
	NoJSONL   bool
	// L1 深采
	NoDeepScan      bool   // 即便非 quick 也跳过 L1
	YaraRulesDir    string // 为空则不跑 YARA(只算哈希)
	TriageThreshold int    // 0=用默认
	MaxFileBytes    int64  // 0=用默认
	// Ed25519 整包签名(M6.1)
	SignKey string // ed25519 私钥 PEM 路径; 非空则 collect 完后签 manifest.json
	// M7.2 内存优先采集开关
	NoOrphanExe bool // 跳过 orphan-exe 救援
	NoKmod      bool // 跳过 kmod inspector
	NoAccounts  bool // 跳过账号/认证面采集 (P0-A)
	NoLoginHist bool // 跳过登录历史采集 (P0-B)
	NoBaseline  bool // 跳过完整性基线对比 (P1-A)
	// 一条龙: collect 后自动跑 analyze + report (空 = 不跑)
	Report string // 同 --format: md / html / pdf / json / all / 逗号组合 (默认空=不跑)
}

// ParseCollectFlags — 标准库 flag 解析(避免 cobra 依赖)
func ParseCollectFlags(args []string) *CollectOpts {
	fs := flag.NewFlagSet("collect", flag.ExitOnError)
	o := &CollectOpts{}
	fs.BoolVar(&o.Quick, "quick", false, "仅跑 L0 全盘轻量索引(M1 主验收路径)")
	fs.StringVar(&o.Target, "target", "/", "遍历根 (默认 /)")
	fs.StringVar(&o.OutputDir, "output", "./strata-evidence", "证据包输出目录")
	fs.IntVar(&o.Workers, "workers", 0, "并发 worker 数 (默认 = CPU 核数)")
	fs.BoolVar(&o.XDev, "xdev", true, "不跨文件系统挂载点")
	fs.StringVar(&o.Excludes, "exclude", "/proc,/sys,/dev,/run,/tmp/.strata-tmp",
		"逗号分隔的路径前缀, 默认跳过虚拟文件系统")
	fs.BoolVar(&o.Force, "force", false, "preflight 失败也继续")
	fs.BoolVar(&o.NoEFU, "no-efu", false, "不导出 .efu 格式")
	fs.BoolVar(&o.NoJSONL, "no-jsonl", false, "不导出 .jsonl 格式")
	fs.BoolVar(&o.NoDeepScan, "no-deepscan", false, "跳过 L1 选择性深采(只跑 L2+L0)")
	fs.StringVar(&o.YaraRulesDir, "yara-rules", "", "YARA 规则目录 (.yar/.yara), 留空仅跑哈希")
	fs.IntVar(&o.TriageThreshold, "triage-threshold", 10, "L0→L1 分诊评分阈值 (>=则深采)")
	fs.Int64Var(&o.MaxFileBytes, "max-file-bytes", 256<<20, "L1 单文件最大读字节(超出截断)")
	fs.StringVar(&o.SignKey, "sign-key", "", "Ed25519 私钥 PEM 路径; 提供则 collect 后对 manifest.json 签名 (产 manifest.sig)")
	fs.BoolVar(&o.NoOrphanExe, "no-orphan-exe", false, "跳过 M7.2 orphan-exe 救援 (默认采集已 unlink 的活进程 binary)")
	fs.BoolVar(&o.NoKmod, "no-kmod", false, "跳过 M7.2 kmod inspector (默认采集 LKM 列表 + 三视角对账)")
	fs.BoolVar(&o.NoAccounts, "no-accounts", false, "跳过账号/认证面采集 (默认采集 passwd/shadow/group/sudoers/authorized_keys)")
	fs.BoolVar(&o.NoLoginHist, "no-loginhist", false, "跳过登录历史采集 (默认采集 wtmp/btmp 登录/失败/重启)")
	fs.BoolVar(&o.NoBaseline, "no-baseline", false, "跳过完整性基线对比 (默认对 dpkg 管理的系统命令做 md5 校验)")
	fs.StringVar(&o.Report, "report", "", "一条龙: 采完直接跑 analyze+report, 出指定格式 (md/html/pdf/json/all 或逗号组合; 空=不跑)")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "用法: strata collect [参数]")
		fs.PrintDefaults()
	}
	_ = fs.Parse(args)
	return o
}
