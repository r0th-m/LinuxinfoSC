// Strata — Linux/macOS DFIR 工具
// 三段架构: 采集器(collector) / 分析器(analyzer) / 输出器(reporter)
// M0+M1 脚手架: 已实现 version/preflight/collect --quick
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"strata/internal/analyzer"
	"strata/internal/analyzer/hunt"
	"strata/internal/collector/accounts"
	"strata/internal/collector/baseline"
	"strata/internal/collector/chainlog"
	"strata/internal/collector/deepscan"
	"strata/internal/collector/ebpf"
	"strata/internal/collector/index"
	"strata/internal/collector/kmod"
	"strata/internal/collector/loginhist"
	"strata/internal/collector/orphan"
	"strata/internal/collector/triage"
	"strata/internal/collector/trust"
	"strata/internal/collector/volatile"
	"strata/internal/exporter"
	"strata/internal/reporter"
	"strata/pkg/signing"
)

var version = "v0.0.1"

const usage = `Strata — Linux/macOS DFIR (采集/分析/输出三段分离, 索引优先)

用法:
  strata <子命令> [参数]

采集器(失陷机, 零依赖):
  preflight                       环境可信度自检 (LD_PRELOAD/ld.so.preload/自身完整性)
  collect --quick                 L0 全盘轻量索引(只元数据, 不读内容)
  collect                         L2+L0+L1 完整采集

分析器(干净机, 离线, 可重跑):
  analyze <evidence-dir>          吃证据包出 verdict.json + timeline.jsonl
                                  (--ruleset <path> 用外置规则集 JSON 覆盖内嵌默认)
  hunt <evidence-dir> "<query>"   对证据包内 L0 索引做 SQL 风格狩猎

输出器:
  report <evidence-dir> [--format json|html|pdf|all]   渲染 JSON/HTML/PDF 报告

持久化追踪 (M7.3, eBPF, Linux only, 须 root):
  trace -o <dir> --duration 10m --events exec,net      捕获 execve / connect / accept 事件流

证据完整性 (M6.1, Ed25519 签名):
  keygen --out <prefix>           生成 ed25519 密钥对 (产 <prefix>.priv.pem + <prefix>.pub.pem)
  collect --sign-key <priv.pem>   collect 后对 manifest.json 签名 (产 manifest.sig + pubkey.ed25519.pem)
  analyze 自动加载 manifest.sig 并验签 (--no-verify 跳过)

其他:
  version                         打印版本
  help                            打印本帮助

示例:
  strata preflight
  strata collect --quick --target /home --output ./evidence
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}

	cmd := os.Args[1]
	args := os.Args[2:]

	switch cmd {
	case "version", "-v", "--version":
		fmt.Printf("strata %s\n", version)

	case "help", "-h", "--help":
		fmt.Print(usage)

	case "preflight":
		runPreflight(args)

	case "collect":
		runCollect(args)

	case "analyze":
		runAnalyze(args)

	case "hunt":
		runHunt(args)

	case "report":
		runReport(args)

	case "export":
		runExport(args)

	case "keygen":
		runKeygen(args)

	case "trace":
		runTrace(args)

	default:
		fmt.Fprintf(os.Stderr, "[strata] 未知子命令: %s\n\n", cmd)
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
}

func runPreflight(args []string) {
	report, err := trust.Run()
	if err != nil {
		fmt.Fprintf(os.Stderr, "[preflight] 失败: %v\n", err)
		os.Exit(1)
	}
	report.PrintHuman(os.Stdout)
	if report.HasCritical() {
		os.Exit(3) // 环境不可信
	}
}

func runCollect(args []string) {
	opts := index.ParseCollectFlags(args)

	// 默认必跑 preflight, 除非 --force; 结果摘要进 manifest footprint (监管链 ③)
	pfSum := &index.PreflightSummary{}
	if !opts.Force {
		report, _ := trust.Run()
		if report != nil {
			pfSum.Ran = true
			for _, f := range report.Findings {
				switch f.Severity {
				case trust.SevCritical:
					pfSum.Critical++
				case trust.SevWarn:
					pfSum.Warn++
				default:
					pfSum.Info++
				}
			}
			if report.HasCritical() {
				report.PrintHuman(os.Stderr)
				fmt.Fprintln(os.Stderr, "\n[collect] preflight 发现严重问题; 使用 --force 强制继续")
				os.Exit(3)
			}
		}
	}
	footprint := index.FootprintFromOpts(opts, pfSum)

	// 硬失败退出前的收尾: 尽力落盘 _COLLECT_ERRORS.log + footprint (manifest 可能还没写)
	finalize := func() {
		if err := index.FinalizeChainLog(opts.OutputDir, footprint); err != nil {
			fmt.Fprintf(os.Stderr, "[collect] 收尾日志写入失败 (graceful): %v\n", err)
		}
	}

	// 创建输出目录(L2 与 L0 共用同一证据包)
	if err := os.MkdirAll(opts.OutputDir, 0o700); err != nil {
		fmt.Fprintf(os.Stderr, "[collect] 创建输出目录失败: %v\n", err)
		os.Exit(1)
	}

	// L2 易失态优先(RFC3227): 除非 --quick 跳过
	var l2Artefacts []string
	if !opts.Quick {
		fmt.Fprintln(os.Stderr, "─── L2 易失态采集 (RFC3227 优先) ───")
		arts, err := volatile.Collect(opts.OutputDir)
		if err != nil {
			chainlog.Record("VOLATILE", chainlog.Fail, "L2 采集失败: "+err.Error())
			finalize()
			fmt.Fprintf(os.Stderr, "[collect] L2 失败: %v\n", err)
			os.Exit(1)
		}
		l2Artefacts = arts
		volatile.PrintSummary(opts.OutputDir)

		// M7.2.1: orphan-exe (已 unlink 的活进程 binary)
		if !opts.NoOrphanExe {
			arts, err := orphan.Collect(opts.OutputDir)
			if err != nil {
				chainlog.Record("ORPHAN", chainlog.Fail, "orphan-exe 采集失败: "+err.Error())
				fmt.Fprintf(os.Stderr, "[collect] orphan-exe 失败 (graceful): %v\n", err)
			}
			l2Artefacts = append(l2Artefacts, arts...)
			orphan.PrintSummary(opts.OutputDir)
		}

		// M7.2.2: kmod inspector (LKM 列表 + 三视角对账)
		if !opts.NoKmod {
			arts, err := kmod.Collect(opts.OutputDir)
			if err != nil {
				chainlog.Record("KMOD", chainlog.Fail, "kmod 采集失败: "+err.Error())
				fmt.Fprintf(os.Stderr, "[collect] kmod 失败 (graceful): %v\n", err)
			}
			l2Artefacts = append(l2Artefacts, arts...)
			kmod.PrintSummary(opts.OutputDir)
		}

		// P0-A: 账号 / 认证面 (passwd/shadow/group/sudoers/authorized_keys)
		if !opts.NoAccounts {
			arts, err := accounts.Collect(opts.OutputDir)
			if err != nil {
				chainlog.Record("ACCOUNTS", chainlog.Fail, "账号采集失败: "+err.Error())
				fmt.Fprintf(os.Stderr, "[collect] 账号采集失败 (graceful): %v\n", err)
			}
			l2Artefacts = append(l2Artefacts, arts...)
			accounts.PrintSummary(opts.OutputDir)
			if err := accounts.WriteReadable(opts.OutputDir); err != nil {
				fmt.Fprintf(os.Stderr, "[collect] 账号可读视图失败 (graceful): %v\n", err)
			}
		}

		// P0-B: 登录历史 (wtmp/btmp)
		if !opts.NoLoginHist {
			arts, err := loginhist.Collect(opts.OutputDir)
			if err != nil {
				chainlog.Record("LOGINHIST", chainlog.Fail, "登录历史采集失败: "+err.Error())
				fmt.Fprintf(os.Stderr, "[collect] 登录历史采集失败 (graceful): %v\n", err)
			}
			l2Artefacts = append(l2Artefacts, arts...)
			loginhist.PrintSummary(opts.OutputDir)
			if err := loginhist.WriteReadable(opts.OutputDir); err != nil {
				fmt.Fprintf(os.Stderr, "[collect] 登录历史可读视图失败 (graceful): %v\n", err)
			}
		}

		// P1-A: 完整性基线对比 (dpkg md5sums, 检测系统二进制被替换)
		if !opts.NoBaseline {
			arts, err := baseline.Collect(opts.OutputDir, nil)
			if err != nil {
				chainlog.Record("BASELINE", chainlog.Fail, "完整性基线采集失败: "+err.Error())
				fmt.Fprintf(os.Stderr, "[collect] 完整性基线采集失败 (graceful): %v\n", err)
			}
			l2Artefacts = append(l2Artefacts, arts...)
			baseline.PrintSummary(opts.OutputDir)
			if err := baseline.WriteReadable(opts.OutputDir); err != nil {
				fmt.Fprintf(os.Stderr, "[collect] 完整性可读视图失败 (graceful): %v\n", err)
			}
		}
	}

	// L0 全盘轻量索引(可选挂分诊 tap)
	var scorer *triage.Scorer
	runL1 := !opts.Quick && !opts.NoDeepScan
	if runL1 {
		cfg := triage.DefaultConfig()
		if opts.TriageThreshold > 0 {
			cfg.Threshold = opts.TriageThreshold
		}
		if opts.MaxFileBytes > 0 {
			cfg.MaxFileBytes = opts.MaxFileBytes
		}
		scorer = triage.New(cfg)
	}

	var l0Err error
	if scorer != nil {
		l0Err = index.RunQuickWithTap(opts, scorer, l2Artefacts...)
	} else {
		l0Err = index.RunQuick(opts, l2Artefacts...)
	}
	if l0Err != nil {
		chainlog.Record("INDEX", chainlog.Fail, "L0 索引失败: "+l0Err.Error())
		finalize()
		fmt.Fprintf(os.Stderr, "[collect] L0 失败: %v\n", l0Err)
		os.Exit(1)
	}

	// L1 选择性深采(只对 triage 命中清单)
	if scorer != nil {
		hits := scorer.Hits()
		fmt.Fprintf(os.Stderr, "─── 分诊评分: %d 项命中(阈值=%d) ───\n", len(hits), opts.TriageThreshold)
		l1Stats, l1Arts, err := runDeepScan(opts, hits)
		if err != nil {
			chainlog.Record("DEEPSCAN", chainlog.Fail, "L1 深采失败: "+err.Error())
			finalize()
			fmt.Fprintf(os.Stderr, "[collect] L1 失败: %v\n", err)
			os.Exit(1)
		}
		deepscan.PrintSummary(l1Stats)
		if err := index.AppendArtefacts(opts.OutputDir, "L2+L0+L1", l1Arts...); err != nil {
			fmt.Fprintf(os.Stderr, "[collect] 更新 manifest 失败: %v\n", err)
		}
	}

	// 监管链收尾 (②③): _COLLECT_ERRORS.log 落盘 + footprint 写入 manifest + 日志纳入固证
	// 必须在签名之前 — 签名覆盖的 manifest 已含 footprint 与日志哈希
	finalize()

	// M6.1: Ed25519 整包签名(签 manifest.json, 它已包含每个 artefact 的 SHA256)
	if opts.SignKey != "" {
		if err := signManifest(opts.OutputDir, opts.SignKey); err != nil {
			fmt.Fprintf(os.Stderr, "[collect] 签名失败: %v\n", err)
			os.Exit(1)
		}
	}

	// 一条龙: --report 时自动跑 analyze + report
	if opts.Report != "" {
		fmt.Fprintln(os.Stderr)
		fmt.Fprintln(os.Stderr, "─── 一条龙: 自动跑 analyze + report ───")
		if err := runChainedAnalyzeReport(opts.OutputDir, opts.Report); err != nil {
			fmt.Fprintf(os.Stderr, "[collect --report] 失败: %v\n", err)
			os.Exit(1)
		}
	}
}

// runChainedAnalyzeReport — collect 后自动跑 analyze + report
// 让用户跑一条命令拿到人友好产出, 不必懂三段架构
func runChainedAnalyzeReport(evdDir, format string) error {
	// 1. analyze
	if err := analyzer.Run(&analyzer.AnalyzeOpts{
		BundleDir:  evdDir,
		OutputDir:  evdDir,
		NoTimeline: false,
	}); err != nil {
		return fmt.Errorf("analyze: %w", err)
	}
	// 2. report
	if err := reporter.Run(&reporter.Opts{
		BundleDir: evdDir,
		OutputDir: evdDir,
		Format:    format,
	}); err != nil {
		return fmt.Errorf("report: %w", err)
	}
	// 3. 打印 hint
	fmt.Fprintln(os.Stderr)
	fmt.Fprintln(os.Stderr, "─── ✓ 一条龙完成,人友好报告已生成 ───")
	for _, ext := range []string{"md", "html", "pdf", "json"} {
		p := filepath.Join(evdDir, "report."+ext)
		if _, err := os.Stat(p); err == nil {
			fmt.Fprintf(os.Stderr, "  📄 %s\n", p)
		}
	}
	return nil
}

// signManifest — 用私钥对 manifest.json 做 ed25519 签名, 同时把公钥复制进证据包
// 让分析者无需带外取得公钥(公钥本身是公开的, 不算泄露)
func signManifest(outputDir, privKeyPath string) error {
	priv, err := signing.LoadPrivateKey(privKeyPath)
	if err != nil {
		return fmt.Errorf("加载私钥: %w", err)
	}
	mfPath := filepath.Join(outputDir, "manifest.json")
	sigPath := filepath.Join(outputDir, "manifest.sig")
	pubPath := filepath.Join(outputDir, "pubkey.ed25519.pem")
	if _, err := signing.SignFile(priv, mfPath, sigPath); err != nil {
		return err
	}
	if err := signing.SavePublicKey(signing.ExtractPublic(priv), pubPath); err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "─── ✓ manifest.json 已用 Ed25519 签名 ───")
	fmt.Fprintf(os.Stderr, "  签名:   %s\n", sigPath)
	fmt.Fprintf(os.Stderr, "  公钥:   %s\n", pubPath)
	return nil
}

func runKeygen(args []string) {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	out := fs.String("out", "strata-key", "密钥文件前缀 (会产 <prefix>.priv.pem + <prefix>.pub.pem)")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "用法: strata keygen [--out <prefix>]")
		fs.PrintDefaults()
	}
	_ = fs.Parse(args)

	pub, priv, err := signing.Generate()
	if err != nil {
		fmt.Fprintf(os.Stderr, "[keygen] 生成失败: %v\n", err)
		os.Exit(1)
	}
	privPath := *out + ".priv.pem"
	pubPath := *out + ".pub.pem"
	if err := signing.SavePrivateKey(priv, privPath); err != nil {
		fmt.Fprintf(os.Stderr, "[keygen] 写私钥失败: %v\n", err)
		os.Exit(1)
	}
	if err := signing.SavePublicKey(pub, pubPath); err != nil {
		fmt.Fprintf(os.Stderr, "[keygen] 写公钥失败: %v\n", err)
		os.Exit(1)
	}
	fmt.Fprintln(os.Stderr, "─── ✓ Ed25519 密钥对已生成 ───")
	fmt.Fprintf(os.Stderr, "  私钥(0600 保密): %s\n", privPath)
	fmt.Fprintf(os.Stderr, "  公钥(0644 公开): %s\n", pubPath)
	fmt.Fprintln(os.Stderr, "  用法: strata collect --sign-key "+privPath+" ...")
}

func runAnalyze(args []string) {
	pos, flags := splitDirAndFlags(args)
	opts := analyzer.ParseAnalyzeFlags(append(flags, pos...))
	if err := analyzer.Run(opts); err != nil {
		fmt.Fprintf(os.Stderr, "[analyze] 失败: %v\n", err)
		os.Exit(1)
	}
}

func runReport(args []string) {
	// 注意: 标准库 flag 包不允许 flag 在位置参数之后;
	// 此处把 evidence-dir 移到末尾(分离 bool 与带 value 的 flag 很麻烦, 用约定: 位置参数仅 1 个 dir)
	pos, flags := splitDirAndFlags(args)
	opts := reporter.ParseFlags(append(flags, pos...))
	if err := reporter.Run(opts); err != nil {
		fmt.Fprintf(os.Stderr, "[report] 失败: %v\n", err)
		os.Exit(1)
	}
}

// runExport — 把证据包导出为 readable/ 下取证人员可读的分类文本视图 (P1-B)
func runExport(args []string) {
	fs := flag.NewFlagSet("export", flag.ExitOnError)
	noVerify := fs.Bool("no-verify", false, "跳过证据包 SHA256 验真")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "用法: strata export <evidence-dir> [--no-verify]")
		fmt.Fprintln(os.Stderr, "  把证据包渲染成 <dir>/readable/ 下的取证人员可读文本视图")
		fs.PrintDefaults()
	}
	pos, flags := splitDirAndFlags(args)
	_ = fs.Parse(flags)
	if len(pos) < 1 {
		fmt.Fprintln(os.Stderr, "错误: 缺少证据包目录参数")
		fs.Usage()
		os.Exit(2)
	}
	outDir, err := exporter.ExportReadable(pos[0], *noVerify)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[export] 失败: %v\n", err)
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr, "─── ✓ 可读视图已生成: %s/ ───\n", outDir)
	if entries, e := os.ReadDir(outDir); e == nil {
		for _, ent := range entries {
			fmt.Fprintf(os.Stderr, "  📄 %s\n", ent.Name())
		}
	}
}

// splitDirAndFlags — 把 args 拆成 (位置参数, flags)
// 位置参数仅识别"已存在的文件/目录路径"; 其余全归 flags
// (避免误把 "--format all" 的 "all" 当成位置参数)
// 带值 flag 的下一个 token 一律归 flags — 即使它是已存在路径
// (--ruleset/--output 的值本就指向存在的文件, 不能吞成位置参数)
func splitDirAndFlags(args []string) (pos, flags []string) {
	valueNext := false
	for _, a := range args {
		if valueNext {
			flags = append(flags, a)
			valueNext = false
			continue
		}
		if valueFlags[a] {
			flags = append(flags, a)
			valueNext = true
			continue
		}
		if _, err := os.Stat(a); err == nil {
			pos = append(pos, a)
		} else {
			flags = append(flags, a)
		}
	}
	return
}

// valueFlags — 带子命令里"带值 flag"的全集 (含单横线形式)
var valueFlags = map[string]bool{
	"--output": true, "-output": true,
	"--window": true, "-window": true,
	"--max-events": true, "-max-events": true,
	"--ruleset": true, "-ruleset": true,
	"--format": true, "-format": true,
}

func runHunt(args []string) {
	if len(args) < 2 {
		fmt.Fprintln(os.Stderr, "用法: strata hunt <evidence-dir> \"<query>\"")
		fmt.Fprintln(os.Stderr, "示例: strata hunt out/ \"path LIKE '/tmp/%' AND mode & 0111 != 0\"")
		os.Exit(2)
	}
	bundleDir := args[0]
	query := args[1]
	n, err := hunt.Run(bundleDir, query, os.Stdout)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[hunt] 失败: %v\n", err)
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr, "─── hunt 命中: %d ───\n", n)
}

func runTrace(args []string) {
	fs := flag.NewFlagSet("trace", flag.ExitOnError)
	out := fs.String("o", "", "输出目录 (必填; trace.jsonl + trace_meta.json 写到此处)")
	dur := fs.Duration("duration", 0, "采集时长 (如 10m / 1h; 0=直到 Ctrl-C)")
	events := fs.String("events", "exec", "事件类型 (逗号分隔): exec / net / all")
	quiet := fs.Bool("quiet", false, "不打印每事件人类可读行")
	maxN := fs.Int("max-events", 0, "事件数上限 (0=无限)")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "用法: sudo strata trace -o <dir> [--duration 10m] [--events exec,net]")
		fmt.Fprintln(os.Stderr, "")
		fmt.Fprintln(os.Stderr, "用 eBPF tracepoint 抓 execve / connect / accept 持久化事件流.")
		fmt.Fprintln(os.Stderr, "须 root (或 CAP_PERFMON+CAP_BPF), 内核 >=5.8.")
		fmt.Fprintln(os.Stderr, "")
		fs.PrintDefaults()
	}
	_ = fs.Parse(args)

	if *out == "" {
		fmt.Fprintln(os.Stderr, "[trace] 缺 -o <dir>")
		fs.Usage()
		os.Exit(2)
	}
	opts := &ebpf.RunOpts{
		OutputDir: *out,
		Duration:  *dur,
		Events:    strings.Split(*events, ","),
		Quiet:     *quiet,
		MaxEvents: *maxN,
	}
	for i, e := range opts.Events {
		opts.Events[i] = strings.TrimSpace(e)
	}
	fmt.Fprintln(os.Stderr, "─── strata trace (eBPF 持久化采集) ───")
	fmt.Fprintf(os.Stderr, "  输出:    %s\n", *out)
	fmt.Fprintf(os.Stderr, "  时长:    %s\n", durString(*dur))
	fmt.Fprintf(os.Stderr, "  事件:    %s\n", *events)
	fmt.Fprintln(os.Stderr)

	report, err := ebpf.Run(opts)
	if err != nil {
		if report != nil {
			fmt.Fprintf(os.Stderr, "[trace] 部分失败: %v (已捕获 %v)\n", err, report.Counts)
		} else {
			fmt.Fprintf(os.Stderr, "[trace] 失败: %v\n", err)
		}
		os.Exit(1)
	}
	fmt.Fprintln(os.Stderr, "─── trace 完成 ───")
	fmt.Fprintf(os.Stderr, "  耗时:    %s\n", report.Duration)
	fmt.Fprintf(os.Stderr, "  事件计数: %v\n", report.Counts)
	fmt.Fprintf(os.Stderr, "  trace.jsonl: %d 字节\n", report.TotalBytes)
}

func durString(d time.Duration) string {
	if d == 0 {
		return "无限 (直到 Ctrl-C)"
	}
	return d.String()
}

func runDeepScan(opts *index.CollectOpts, hits []triage.Hit) (deepscan.Stats, []string, error) {
	dso := deepscan.Opts{
		OutputDir:    opts.OutputDir,
		MaxFileBytes: opts.MaxFileBytes,
		YaraRulesDir: opts.YaraRulesDir,
	}
	arts, st, err := deepscan.Run(hits, dso)
	return st, arts, err
}
