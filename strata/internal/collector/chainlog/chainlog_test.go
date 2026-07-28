package chainlog

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRecordAndNote(t *testing.T) {
	Reset()
	Record("VOLATILE", Fail, "读 /proc/net/tcp: boom")
	Record("VOLATILE", Fail, "另一条")
	// Note 同 key 去重: 三次命中只留一行, Count=3
	Note("index.statx", "INDEX", Miss, "statx 失败, 降级 lstat")
	Note("index.statx", "INDEX", Miss, "statx 失败, 降级 lstat")
	Note("index.statx", "INDEX", Miss, "statx 失败, 降级 lstat")

	evs := Events()
	if len(evs) != 3 {
		t.Fatalf("事件数=%d, 期望 3 (2 Record + 1 Note 去重)", len(evs))
	}
	if evs[2].Count != 3 {
		t.Errorf("Note Count=%d, 期望 3", evs[2].Count)
	}
	if evs[0].Level != Fail || evs[2].Level != Miss {
		t.Errorf("级别不符: %+v", evs)
	}
}

func TestRecordAutoClassification(t *testing.T) {
	Reset()
	RecordAuto("ACCOUNTS", "读 /etc/passwd: open /etc/passwd: permission denied")
	RecordAuto("ORPHAN", "非 root 跑, 仅能扫到自己进程的 orphan binary")
	RecordAuto("BASELINE", "rpm 基线对比暂未实现 (rpm 数据库非文本)")
	RecordAuto("VOLATILE", "inode index: 解析意外中断")

	evs := Events()
	want := []string{Miss, Miss, Miss, Fail}
	if len(evs) != len(want) {
		t.Fatalf("事件数=%d, 期望 %d", len(evs), len(want))
	}
	for i, w := range want {
		if evs[i].Level != w {
			t.Errorf("事件 %d 级别=%s, 期望 %s (msg=%s)", i, evs[i].Level, w, evs[i].Msg)
		}
	}
}

func TestWriteFileFormat(t *testing.T) {
	Reset()
	Record("VOLATILE", Fail, "boom")
	Note("deepscan.noatime", "DEEPSCAN", Miss, "O_NOATIME 被拒, 降级普通 open")
	Note("deepscan.noatime", "DEEPSCAN", Miss, "O_NOATIME 被拒, 降级普通 open")

	dir := t.TempDir()
	name, err := WriteFile(dir)
	if err != nil {
		t.Fatal(err)
	}
	if name != LogName {
		t.Errorf("文件名=%s, 期望 %s", name, LogName)
	}
	data, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	s := string(data)
	// 行格式: [RFC3339] [MODULE] LEVEL 消息
	if !strings.Contains(s, "] [VOLATILE] FAIL boom") {
		t.Errorf("FAIL 行格式不符:\n%s", s)
	}
	if !strings.Contains(s, "] [DEEPSCAN] MISS O_NOATIME 被拒, 降级普通 open (×2)") {
		t.Errorf("Note 聚合计数行不符:\n%s", s)
	}
	// MissSummaries 只含 MISS
	ms := MissSummaries()
	if len(ms) != 1 || !strings.Contains(ms[0], "DEEPSCAN: O_NOATIME") {
		t.Errorf("MissSummaries 不符: %v", ms)
	}
}

func TestWriteFileEmpty(t *testing.T) {
	Reset()
	dir := t.TempDir()
	if _, err := WriteFile(dir); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, LogName))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "无错误/降级事件") {
		t.Errorf("空事件时应注明干净:\n%s", data)
	}
}
