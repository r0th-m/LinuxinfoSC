package index

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// sIFREG — st_mode 常规文件类型位 (= unix.S_IFREG; x/sys 在 Windows 无此常量,
// 这里写字面量让本测试跨平台可编译)
const sIFREG = 0o100000

func TestToEverythingPath(t *testing.T) {
	cases := []struct{ in, vol, want string }{
		{"/", "host", `host:\`},
		{"/etc/passwd", "host", `host:\etc\passwd`},
		{"/usr/bin/bash", "hw-01", `hw-01:\usr\bin\bash`},
		{"/a/b/c", "linux", `linux:\a\b\c`},
	}
	for _, c := range cases {
		if got := toEverythingPath(c.in, c.vol); got != c.want {
			t.Errorf("toEverythingPath(%q,%q)=%q, 期望 %q", c.in, c.vol, got, c.want)
		}
	}
}

func TestSanitizeVolume(t *testing.T) {
	cases := []struct{ in, want string }{
		{"hw-20260601", "hw-20260601"},
		{"", "linux"},
		{`a:b\c/d`, "a_b_c_d"},
		{"host\r\nname", "host__name"},
	}
	for _, c := range cases {
		if got := sanitizeVolume(c.in); got != c.want {
			t.Errorf("sanitizeVolume(%q)=%q, 期望 %q", c.in, got, c.want)
		}
	}
}

// TestEFUFormat — 端到端: 写 efu 后读回, 验证 Everything 兼容的关键格式
func TestEFUFormat(t *testing.T) {
	p := filepath.Join(t.TempDir(), "index.efu")
	w, err := NewEFUWriter(p, "myhost")
	if err != nil {
		t.Fatal(err)
	}
	// 普通文件
	if err := w.Write(&FileEntry{Path: "/etc/passwd", Size: 1234, Mode: sIFREG | 0o644}); err != nil {
		t.Fatal(err)
	}
	// 含逗号的 Linux 文件名 (合法), 必须被 CSV 引号包裹
	if err := w.Write(&FileEntry{Path: "/tmp/a,b.txt", Size: 7, Mode: sIFREG | 0o644}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	s := string(data)

	// 1. CRLF 行尾 (Everything 惯例)
	if !strings.Contains(s, "\r\n") {
		t.Error("EFU 应为 CRLF 行尾")
	}
	// 2. 表头正确
	if !strings.HasPrefix(s, "Filename,Size,Date Modified,Date Created,Attributes\r\n") {
		t.Errorf("表头不符: %q", firstLine(s))
	}
	// 3. 路径转成合成盘符 + 反斜杠
	if !strings.Contains(s, `myhost:\etc\passwd`) {
		t.Errorf("路径未转 Everything 风格, 实际:\n%s", s)
	}
	// 4. 含逗号路径必须带引号 (EFU/CSV 规范)
	if !strings.Contains(s, `"myhost:\tmp\a,b.txt"`) {
		t.Errorf("含逗号路径未加引号, 实际:\n%s", s)
	}
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}
