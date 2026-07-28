package loginhist

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

// mkUtmp — 合成一条 384 字节 utmp 记录 (供测试, 不依赖真实 /var/log)
func mkUtmp(typ int16, user, line, host string, sec int32) []byte {
	b := make([]byte, utmpRecordSize)
	binary.LittleEndian.PutUint16(b[0:2], uint16(typ))
	copy(b[8:40], line)
	copy(b[44:76], user)
	copy(b[76:332], host)
	binary.LittleEndian.PutUint32(b[340:344], uint32(sec))
	return b
}

func TestParseWtmp(t *testing.T) {
	var wtmp []byte
	wtmp = append(wtmp, mkUtmp(utBootTime, "reboot", "~", "", 1000)...)
	wtmp = append(wtmp, mkUtmp(utUserProcess, "root", "pts/0", "192.168.1.5", 2000)...)
	wtmp = append(wtmp, mkUtmp(utUserProcess, "alice", "pts/1", "", 3000)...) // 本地
	wtmp = append(wtmp, mkUtmp(utDeadProcess, "", "pts/0", "", 4000)...)      // 登出, 应忽略

	logins, boots := parseWtmp(wtmp)
	if len(logins) != 2 {
		t.Fatalf("登录数=%d, 期望 2 (root+alice)", len(logins))
	}
	if len(boots) != 1 {
		t.Errorf("重启数=%d, 期望 1", len(boots))
	}
	if logins[0].User != "root" || logins[0].Host != "192.168.1.5" || logins[0].Line != "pts/0" {
		t.Errorf("root 登录解析错: %+v", logins[0])
	}
	if logins[0].TimeNs != 2000*1_000_000_000 {
		t.Errorf("时间解析错: %d", logins[0].TimeNs)
	}
}

func TestCollectFrom_WtmpBtmp(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "var/log")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	// wtmp: 1 次 root 远程成功登录
	wtmp := mkUtmp(utUserProcess, "root", "pts/0", "1.2.3.4", 9000)
	if err := os.WriteFile(filepath.Join(dir, "wtmp"), wtmp, 0o644); err != nil {
		t.Fatal(err)
	}
	// btmp: 6 次同源失败 (爆破)
	var btmp []byte
	for i := 0; i < 6; i++ {
		btmp = append(btmp, mkUtmp(utUserProcess, "admin", "ssh:notty", "1.2.3.4", int32(8000+i))...)
	}
	if err := os.WriteFile(filepath.Join(dir, "btmp"), btmp, 0o644); err != nil {
		t.Fatal(err)
	}

	r := CollectFrom(base)
	if !r.WtmpReadable || !r.BtmpReadable {
		t.Fatalf("readable 标志错: wtmp=%v btmp=%v", r.WtmpReadable, r.BtmpReadable)
	}
	if len(r.Logins) != 1 {
		t.Errorf("成功登录=%d, 期望 1", len(r.Logins))
	}
	if len(r.Failed) != 6 {
		t.Errorf("失败登录=%d, 期望 6", len(r.Failed))
	}
}

func TestIsRemoteSource(t *testing.T) {
	remote := []string{"1.2.3.4", "192.168.1.5", "evil.example.com"}
	local := []string{"", "localhost", "127.0.0.1", "::1", ":0"}
	for _, h := range remote {
		if !IsRemoteSource(h) {
			t.Errorf("%q 应为远程", h)
		}
	}
	for _, h := range local {
		if IsRemoteSource(h) {
			t.Errorf("%q 应为本地", h)
		}
	}
}
