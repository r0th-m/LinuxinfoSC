//go:build linux

package index

import (
	"os"
	"path/filepath"
	"testing"
)

// TestLstatEntryComplete — 锁住 statx 降级路径的类型断言回归。
// os.Lstat().Sys() 在 Linux 是 *syscall.Stat_t; 若误断言 *unix.Stat_t 会
// 退化到兜底: 丢 inode/dev/time 且 mode 变 Go FileMode 致 IsDir 失效,
// 进而 walker 不递归、只采顶层目录。本测试直接验 lstatEntry, 不依赖 statx。
func TestLstatEntryComplete(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, "subdir")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(dir, "file.txt")
	if err := os.WriteFile(f, []byte("hi"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 目录: 必须 IsDir=true (否则 walker 不递归) + inode/dev/mtime 非 0
	de, err := lstatEntry(sub)
	if err != nil {
		t.Fatal(err)
	}
	if !IsDir(de.Mode) {
		t.Errorf("目录 IsDir=false (降级路径回归!) mode=%#x", de.Mode)
	}
	if de.Inode == 0 || de.Dev == 0 {
		t.Errorf("目录 inode/dev 为 0 (类型断言回归): inode=%d dev=%d", de.Inode, de.Dev)
	}
	if de.MtimeNs == 0 {
		t.Error("目录 mtime 为 0 (元数据丢失)")
	}

	// 文件: IsDir=false, inode/dev/size 完整
	fe, err := lstatEntry(f)
	if err != nil {
		t.Fatal(err)
	}
	if IsDir(fe.Mode) {
		t.Errorf("普通文件被判成目录 mode=%#x", fe.Mode)
	}
	if fe.Inode == 0 || fe.Dev == 0 {
		t.Errorf("文件 inode/dev 为 0: inode=%d dev=%d", fe.Inode, fe.Dev)
	}
	if fe.Size != 2 {
		t.Errorf("文件 size=%d, 期望 2", fe.Size)
	}
}

// TestStatxLstatAgree — statx 与 lstat 两条路径对同一文件应给出一致的关键元数据,
// 保证 statx 不可用时降级不"变样"。
func TestStatxLstatAgree(t *testing.T) {
	f := filepath.Join(t.TempDir(), "x")
	if err := os.WriteFile(f, []byte("abcd"), 0o600); err != nil {
		t.Fatal(err)
	}
	sx, err := statxEntry(f)
	if err != nil {
		t.Skipf("statx 不可用, 跳过对比: %v", err)
	}
	ls, err := lstatEntry(f)
	if err != nil {
		t.Fatal(err)
	}
	if sx.Inode != ls.Inode || sx.Dev != ls.Dev {
		t.Errorf("statx 与 lstat 不一致: statx(inode=%d dev=%d) lstat(inode=%d dev=%d)",
			sx.Inode, sx.Dev, ls.Inode, ls.Dev)
	}
	if IsDir(sx.Mode) != IsDir(ls.Mode) || sx.Size != ls.Size {
		t.Errorf("statx 与 lstat mode/size 不一致")
	}
}

// TestGoModeToStMode — 极端兜底: Go FileMode 类型位翻成 st_mode 后类型判断正确
func TestGoModeToStMode(t *testing.T) {
	if !IsDir(goModeToStMode(os.ModeDir | 0o755)) {
		t.Error("ModeDir 翻译后应 IsDir")
	}
	if !IsSymlink(goModeToStMode(os.ModeSymlink | 0o777)) {
		t.Error("ModeSymlink 翻译后应 IsSymlink")
	}
	if IsDir(goModeToStMode(0o644)) {
		t.Error("普通文件不应 IsDir")
	}
}
