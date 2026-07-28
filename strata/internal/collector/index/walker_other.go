//go:build !linux

package index

import (
	"os"
	"path/filepath"
	"strings"
)

// 非 Linux (darwin/其他) 平台: 用 os.Lstat 降级实现
// statx 是 Linux 专属; macOS 上 atime 控制走挂载选项, 不在文件级 API
// 此为 M0+M1 占位; macOS 完整支持留 M2+

func statxEntry(path string) (*FileEntry, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	e := &FileEntry{
		Path: path,
		Size: fi.Size(),
		Mode: uint32(fi.Mode()),
	}
	mt := fi.ModTime()
	e.MtimeNs = mt.UnixNano()
	if fi.Mode()&os.ModeSymlink != 0 {
		if link, err := os.Readlink(path); err == nil {
			e.LinkTo = link
		}
	}
	return e, nil
}

func readDirNames(dir string) ([]string, error) {
	f, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return f.Readdirnames(-1)
}

func IsDir(mode uint32) bool     { return os.FileMode(mode).IsDir() }
func IsSymlink(mode uint32) bool { return os.FileMode(mode)&os.ModeSymlink != 0 }

func ShouldSkip(path string, excludes []string) bool {
	for _, ex := range excludes {
		if ex == "" {
			continue
		}
		if path == ex || strings.HasPrefix(path, strings.TrimRight(ex, "/")+"/") {
			return true
		}
	}
	return false
}

func JoinPath(dir, name string) string {
	if dir == "/" {
		return "/" + name
	}
	return filepath.Join(dir, name)
}
