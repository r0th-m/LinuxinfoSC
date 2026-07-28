package index

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"strata/internal/collector/chainlog"
)

// runQuickForTest — 在临时目录上跑一次 L0, 返回输出目录
func runQuickForTest(t *testing.T) string {
	t.Helper()
	target := t.TempDir()
	if err := os.WriteFile(filepath.Join(target, "a.txt"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(target, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	outDir := t.TempDir()
	opts := &CollectOpts{Quick: true, Target: target, OutputDir: outDir, Workers: 2}
	if err := RunQuick(opts); err != nil {
		t.Fatal(err)
	}
	return outDir
}

func readManifest(t *testing.T, dir string) *Manifest {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var mf Manifest
	if err := json.Unmarshal(data, &mf); err != nil {
		t.Fatal(err)
	}
	return &mf
}

// TestManifestTimezoneAnchor — 监管链 ①: manifest 必须带时区锚点
func TestManifestTimezoneAnchor(t *testing.T) {
	outDir := runQuickForTest(t)
	mf := readManifest(t, outDir)
	if mf.Timezone == "" {
		t.Error("manifest.timezone 为空")
	}
	// tz_offset 是合法时区偏移 (-12h ~ +14h)
	if mf.TzOffset < -12*3600 || mf.TzOffset > 14*3600 {
		t.Errorf("manifest.tz_offset=%d 超出合法范围", mf.TzOffset)
	}
	// 原始 JSON 里 key 名与契约一致
	raw, _ := os.ReadFile(filepath.Join(outDir, "manifest.json"))
	if !strings.Contains(string(raw), `"timezone"`) || !strings.Contains(string(raw), `"tz_offset"`) {
		t.Errorf("manifest 缺 timezone/tz_offset 键:\n%s", raw)
	}
}

// TestFootprintFromOpts — 监管链 ③: 模块启用/跳过清单推导
func TestFootprintFromOpts(t *testing.T) {
	// 完整采集: 全部启用
	fp := FootprintFromOpts(&CollectOpts{}, &PreflightSummary{Ran: true, Warn: 1, Info: 4})
	if len(fp.ModulesSkipped) != 0 {
		t.Errorf("完整采集不应有跳过模块: %v", fp.ModulesSkipped)
	}
	for _, want := range []string{"volatile", "orphan-exe", "kmod", "accounts", "loginhist", "baseline", "index", "deepscan"} {
		if !contains(fp.ModulesEnabled, want) {
			t.Errorf("modules_enabled 缺 %s: %v", want, fp.ModulesEnabled)
		}
	}
	// --quick + --no-kmod: quick 跳过全部 L2/L1
	fp = FootprintFromOpts(&CollectOpts{Quick: true, NoKmod: true}, nil)
	if !contains(fp.ModulesSkipped, "volatile") || !contains(fp.ModulesSkipped, "deepscan") {
		t.Errorf("quick 应跳过 volatile/deepscan: %v", fp.ModulesSkipped)
	}
	if len(fp.ModulesEnabled) != 1 || fp.ModulesEnabled[0] != "index" {
		t.Errorf("quick 只应启用 index: %v", fp.ModulesEnabled)
	}
	// 单跳模块
	fp = FootprintFromOpts(&CollectOpts{NoAccounts: true, NoDeepScan: true}, nil)
	if !contains(fp.ModulesSkipped, "accounts") || !contains(fp.ModulesSkipped, "deepscan") {
		t.Errorf("--no-accounts/--no-deepscan 未进跳过清单: %v", fp.ModulesSkipped)
	}
}

// TestFinalizeChainLog — 监管链 ②③ 收尾: 日志落盘 + footprint 写入 + 日志纳入固证
func TestFinalizeChainLog(t *testing.T) {
	outDir := runQuickForTest(t)

	chainlog.Reset()
	chainlog.Note("index.statx", "INDEX", chainlog.Miss, "statx 失败, 降级 lstat")
	chainlog.Record("VOLATILE", chainlog.Fail, "boom")

	fp := FootprintFromOpts(&CollectOpts{Quick: true}, &PreflightSummary{Ran: true, Info: 3})
	if err := FinalizeChainLog(outDir, fp); err != nil {
		t.Fatal(err)
	}

	// 1. 日志文件存在, 格式对
	logData, err := os.ReadFile(filepath.Join(outDir, chainlog.LogName))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(logData), "[INDEX] MISS") || !strings.Contains(string(logData), "[VOLATILE] FAIL") {
		t.Errorf("_COLLECT_ERRORS.log 内容不符:\n%s", logData)
	}

	// 2. manifest 带 footprint, degradations 只含 MISS
	mf := readManifest(t, outDir)
	if mf.Footprint == nil {
		t.Fatal("manifest.footprint 缺失")
	}
	if !contains(mf.Footprint.ModulesSkipped, "volatile") {
		t.Errorf("footprint 模块清单不符: %+v", mf.Footprint)
	}
	if mf.Footprint.Preflight == nil || !mf.Footprint.Preflight.Ran || mf.Footprint.Preflight.Info != 3 {
		t.Errorf("footprint.preflight 不符: %+v", mf.Footprint.Preflight)
	}
	if len(mf.Footprint.Degradations) != 1 || !strings.Contains(mf.Footprint.Degradations[0], "statx") {
		t.Errorf("footprint.degradations 应只有 MISS 流: %v", mf.Footprint.Degradations)
	}

	// 3. 日志纳入 artefacts 且 SHA256 真实匹配 (监管链固证)
	var art *Artefact
	for i, a := range mf.Artefacts {
		if a.Name == chainlog.LogName {
			art = &mf.Artefacts[i]
		}
	}
	if art == nil {
		t.Fatal("_COLLECT_ERRORS.log 未纳入 manifest artefacts")
	}
	sum := sha256.Sum256(logData)
	if art.SHA256 != hex.EncodeToString(sum[:]) {
		t.Errorf("日志 SHA256 不匹配: manifest=%s 实算=%s", art.SHA256, hex.EncodeToString(sum[:]))
	}
	if art.Size != int64(len(logData)) {
		t.Errorf("日志 size 不符: %d vs %d", art.Size, len(logData))
	}

	// 4. 幂等: 再 Finalize 一次不产生重复 artefact
	if err := FinalizeChainLog(outDir, fp); err != nil {
		t.Fatal(err)
	}
	mf = readManifest(t, outDir)
	n := 0
	for _, a := range mf.Artefacts {
		if a.Name == chainlog.LogName {
			n++
		}
	}
	if n != 1 {
		t.Errorf("重复 Finalize 后日志 artefact 数=%d, 期望 1", n)
	}
}

// TestManifestBackwardCompat — 老证据包 (无新字段) 解析不炸, 新字段零值;
// 无 footprint 时序列化不出现该键 (additive 纪律)
func TestManifestBackwardCompat(t *testing.T) {
	old := `{"tool":"strata","tool_version":"v0.0.1","phase":"L0","target":"/","host":"h",` +
		`"started_utc":"2026-01-01T00:00:00Z","ended_utc":"2026-01-01T00:00:01Z","elapsed_ms":1000,` +
		`"workers":4,"excludes":[],"xdev":true,"stats":{},"go_version":"go1.22","artefacts":[]}`
	var mf Manifest
	if err := json.Unmarshal([]byte(old), &mf); err != nil {
		t.Fatal(err)
	}
	if mf.Timezone != "" || mf.TzOffset != 0 || mf.Footprint != nil {
		t.Errorf("老 manifest 的新字段应为零值: %+v", mf)
	}
	data, err := json.Marshal(&mf)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "footprint") {
		t.Errorf("footprint=nil 时不应序列化: %s", data)
	}
}

func contains(ss []string, s string) bool {
	for _, x := range ss {
		if x == s {
			return true
		}
	}
	return false
}
