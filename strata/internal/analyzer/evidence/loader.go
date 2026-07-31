// Package evidence — 证据包加载与完整性验证
// 这是分析器的入口: 给一个证据包目录, 验所有 artefact 的 SHA256, 加载到内存模型
//
// 设计要点:
//   - 证据包是不可变输入(分析器只读, 不改写)
//   - 完整性验证默认强制(--no-verify 才跳过), 失败直接报错
//   - 加载到内存的是结构化模型, 不是原始 bytes; index.jsonl 流式不全装内存
package evidence

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"strata/internal/collector/accounts"
	"strata/internal/collector/baseline"
	"strata/internal/collector/index"
	"strata/internal/collector/kmod"
	"strata/internal/collector/loginhist"
	"strata/internal/collector/orphan"
	"strata/internal/collector/triage"
	"strata/internal/collector/volatile"
	"strata/pkg/signing"
)

// Bundle — 已加载的证据包内存模型
type Bundle struct {
	Dir            string
	Manifest       index.Manifest
	Volatile       *volatile.Snapshot
	DeepScan       *DeepScanData // 可能为 nil(quick 采)
	IndexJSONLPath string        // 索引太大不全装内存, 留路径供 hunt/correlate 流读
	IntegrityOK    bool          // SHA256 验真是否通过
	// M6.1: Ed25519 整包签名状态
	Signed       bool   // 证据包是否带 manifest.sig
	SignatureOK  bool   // 签名验证是否通过(Signed=true 时才有意义)
	SignerPubKey string // 公钥指纹(SHA256 of pubkey)
	// M7.2: 内存优先采集 (可能为 nil 当 --no-orphan-exe / --no-kmod 或 quick 时)
	Orphan *orphan.Report
	Kmod   *kmod.Report
	// P0-A: 账号 / 认证面 (可能为 nil 当 --no-accounts 或 quick 时)
	Accounts *accounts.Report
	// P0-B: 登录历史 (可能为 nil 当 --no-loginhist 或 quick 时)
	LoginHist *loginhist.Report
	// P1-A: 完整性基线对比 (可能为 nil 当 --no-baseline 或 quick 时)
	Baseline *baseline.Report
}

// DeepScanData — deepscan.jsonl 反序列化
type DeepScanData struct {
	Findings []DeepScanFinding `json:"findings"`
}

// DeepScanFinding — 与 collector/deepscan.FileFinding 结构对齐
// (在 analyzer 复制一份避免反向 import; 字段保持兼容)
type DeepScanFinding struct {
	Path        string            `json:"path"`
	Size        int64             `json:"size"`
	TriageScore int               `json:"triage_score"`
	Reasons     []string          `json:"triage_reasons"`
	Hashes      Hashes            `json:"hashes,omitempty"`
	YaraHits    []DeepScanYaraHit `json:"yara,omitempty"`
	Truncated   bool              `json:"truncated,omitempty"`
	Err         string            `json:"err,omitempty"`
	DurationMs  int64             `json:"duration_ms"`
}

type Hashes struct {
	SHA256 string `json:"sha256,omitempty"`
	SHA1   string `json:"sha1,omitempty"`
	Bytes  int64  `json:"bytes,omitempty"`
}

type DeepScanYaraHit struct {
	Rule    string   `json:"rule"`
	Strings []string `json:"strings,omitempty"`
}

// LoadOpts — 加载选项
type LoadOpts struct {
	NoVerify    bool   // 跳过 SHA256 验真(不推荐)
	NoSigVerify bool   // 跳过 Ed25519 签名验证(M6.1; --no-verify 同时跳过两者)
	TrustedPub  string // 指定信任的公钥 PEM 路径; 留空则用证据包内 pubkey.ed25519.pem(信任模型: TOFU)
}

// Load — 从一个证据包目录加载, 验真, 反序列化
func Load(dir string, opts LoadOpts) (*Bundle, error) {
	b := &Bundle{Dir: dir}

	// 1. 读 manifest
	mfPath := filepath.Join(dir, "manifest.json")
	mfData, err := os.ReadFile(mfPath)
	if err != nil {
		return nil, fmt.Errorf("读 manifest.json: %w", err)
	}
	if err := json.Unmarshal(mfData, &b.Manifest); err != nil {
		return nil, fmt.Errorf("解析 manifest.json: %w", err)
	}

	// 2. 验真所有 artefact 的 SHA256
	if !opts.NoVerify {
		if err := verifyArtefacts(dir, &b.Manifest); err != nil {
			return nil, err
		}
	}
	b.IntegrityOK = !opts.NoVerify

	// 2b. M6.1: 若有 manifest.sig 则验 Ed25519 签名
	sigPath := filepath.Join(dir, "manifest.sig")
	if _, err := os.Stat(sigPath); err == nil {
		b.Signed = true
		if !opts.NoVerify && !opts.NoSigVerify {
			if err := verifySignature(dir, opts.TrustedPub, b); err != nil {
				return nil, err
			}
		}
	}

	// 3. 加载 volatile.json (若存在)
	for _, a := range b.Manifest.Artefacts {
		if a.Name == "volatile.json" {
			vData, err := os.ReadFile(filepath.Join(dir, a.Name))
			if err != nil {
				return nil, fmt.Errorf("读 volatile.json: %w", err)
			}
			snap := &volatile.Snapshot{}
			if err := json.Unmarshal(vData, snap); err != nil {
				return nil, fmt.Errorf("解析 volatile.json: %w", err)
			}
			b.Volatile = snap
		}
	}

	// 4. 加载 deepscan.jsonl (若存在, 行 JSON)
	for _, a := range b.Manifest.Artefacts {
		if a.Name == "deepscan.jsonl" {
			ds, err := loadDeepScan(filepath.Join(dir, a.Name))
			if err != nil {
				return nil, fmt.Errorf("加载 deepscan: %w", err)
			}
			b.DeepScan = ds
		}
	}

	// 5. 留 index.jsonl 路径给 hunt/correlate 流式读
	idxPath := filepath.Join(dir, "index.jsonl")
	if _, err := os.Stat(idxPath); err == nil {
		b.IndexJSONLPath = idxPath
	}

	// 6. M7.2: orphan_exes.json + kmodules.json (若存在)
	for _, a := range b.Manifest.Artefacts {
		switch a.Name {
		case "orphan_exes.json":
			data, err := os.ReadFile(filepath.Join(dir, a.Name))
			if err == nil {
				r := &orphan.Report{}
				if json.Unmarshal(data, r) == nil {
					b.Orphan = r
				}
			}
		case "kmodules.json":
			data, err := os.ReadFile(filepath.Join(dir, a.Name))
			if err == nil {
				r := &kmod.Report{}
				if json.Unmarshal(data, r) == nil {
					b.Kmod = r
				}
			}
		case "accounts.json":
			data, err := os.ReadFile(filepath.Join(dir, a.Name))
			if err == nil {
				r := &accounts.Report{}
				if json.Unmarshal(data, r) == nil {
					b.Accounts = r
				}
			}
		case "loginhist.json":
			data, err := os.ReadFile(filepath.Join(dir, a.Name))
			if err == nil {
				r := &loginhist.Report{}
				if json.Unmarshal(data, r) == nil {
					b.LoginHist = r
				}
			}
		case "baseline.json":
			data, err := os.ReadFile(filepath.Join(dir, a.Name))
			if err == nil {
				r := &baseline.Report{}
				if json.Unmarshal(data, r) == nil {
					b.Baseline = r
				}
			}
		}
	}

	return b, nil
}

// verifySignature — Ed25519 验签
// 信任模型(M6.1):
//   - opts.TrustedPub 指定 → 用该公钥(操作员显式信任)
//   - 否则 → 用证据包内 pubkey.ed25519.pem (TOFU, 首次信任 + 留指纹)
//
// 注: TOFU 模式只能防"事后篡改 manifest.json 而忘改签名", 不能防"攻击者一并替换 manifest+sig+pub";
// 真正信任锚定需操作员带外管理公钥 (--trusted-pub)。
func verifySignature(dir, trustedPub string, b *Bundle) error {
	pubPath := trustedPub
	if pubPath == "" {
		pubPath = filepath.Join(dir, "pubkey.ed25519.pem")
	}
	pub, err := signing.LoadPublicKey(pubPath)
	if err != nil {
		return fmt.Errorf("加载公钥: %w", err)
	}
	mfPath := filepath.Join(dir, "manifest.json")
	sigPath := filepath.Join(dir, "manifest.sig")
	if err := signing.VerifyFile(pub, mfPath, sigPath); err != nil {
		return err
	}
	b.SignatureOK = true
	// 公钥指纹便于分析师横向对比"是同一签名者"
	h := sha256.Sum256([]byte(pub))
	b.SignerPubKey = hex.EncodeToString(h[:8]) + "..."
	return nil
}

func verifyArtefacts(dir string, mf *index.Manifest) error {
	for _, a := range mf.Artefacts {
		p := filepath.Join(dir, a.Name)
		f, err := os.Open(p)
		if err != nil {
			return fmt.Errorf("打开 artefact %s: %w", a.Name, err)
		}
		h := sha256.New()
		if _, err := io.Copy(h, f); err != nil {
			f.Close()
			return fmt.Errorf("读 artefact %s: %w", a.Name, err)
		}
		f.Close()
		got := hex.EncodeToString(h.Sum(nil))
		if got != a.SHA256 {
			return fmt.Errorf("artefact %s SHA256 不匹配(监管链断裂): 期望 %s, 实得 %s",
				a.Name, a.SHA256, got)
		}
	}
	return nil
}

func loadDeepScan(path string) (*DeepScanData, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	ds := &DeepScanData{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 16<<20)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var f DeepScanFinding
		if err := json.Unmarshal(line, &f); err != nil {
			continue // 单行损坏不阻断(--no-verify 场景下证据可能已被外部篡改)
		}
		ds.Findings = append(ds.Findings, f)
	}
	return ds, sc.Err()
}

// StreamIndex — 流式遍历 L0 索引(供 hunt/correlate 不全装内存)
// fn 返回 false 中止
func StreamIndex(path string, fn func(e *index.FileEntry) bool) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 16<<20)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var e index.FileEntry
		if err := json.Unmarshal(line, &e); err != nil {
			continue // 单行损坏不阻断
		}
		if !fn(&e) {
			return nil
		}
	}
	return sc.Err()
}

// 借类型避免外部用 triage.Hit 时引依赖
var _ = triage.Hit{}
