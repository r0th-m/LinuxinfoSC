//go:build linux

package index

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"strata/internal/collector/chainlog"
)

// statxEntry — Linux 上用 statx 拿 btime + 不污染 atime
// AT_SYMLINK_NOFOLLOW: 软链本身, 不跟进
// AT_NO_AUTOMOUNT: 不触发 automount (避免对未挂载的远程 FS 造成挂载副作用)
// AT_STATX_DONT_SYNC: 不强制网络/缓存同步, 拿当前已知元数据 (更快, 取证更"原样")
const statxFlags = unix.AT_SYMLINK_NOFOLLOW | unix.AT_NO_AUTOMOUNT | unix.AT_STATX_DONT_SYNC

const statxMask = unix.STATX_BASIC_STATS | unix.STATX_BTIME

func statxEntry(path string) (*FileEntry, error) {
	var sx unix.Statx_t
	if err := unix.Statx(unix.AT_FDCWD, path, statxFlags, statxMask, &sx); err != nil {
		// statx 可能在老内核 (<4.11) 或 seccomp 容器里不可用; 降级 Lstat
		// Note 去重: 全盘逐文件回退也只留一行 (带计数)
		chainlog.Note("index.statx", "INDEX", chainlog.Miss,
			"statx 失败 ("+err.Error()+"), 降级 lstat — btime 将缺失")
		return lstatEntry(path)
	}
	e := &FileEntry{
		Path:    path,
		Size:    int64(sx.Size),
		Mode:    uint32(sx.Mode),
		UID:     sx.Uid,
		GID:     sx.Gid,
		Inode:   sx.Ino,
		Dev:     unix.Mkdev(uint32(sx.Dev_major), uint32(sx.Dev_minor)),
		Nlink:   sx.Nlink,
		MtimeNs: sx.Mtime.Sec*1e9 + int64(sx.Mtime.Nsec),
		AtimeNs: sx.Atime.Sec*1e9 + int64(sx.Atime.Nsec),
		CtimeNs: sx.Ctime.Sec*1e9 + int64(sx.Ctime.Nsec),
	}
	if sx.Mask&unix.STATX_BTIME != 0 {
		e.BtimeNs = sx.Btime.Sec*1e9 + int64(sx.Btime.Nsec)
	}
	// 软链目标 (不读内容, 只读元数据级的链接)
	if (e.Mode & unix.S_IFMT) == unix.S_IFLNK {
		if link, err := os.Readlink(path); err == nil {
			e.LinkTo = link
		}
	}
	return e, nil
}

func lstatEntry(path string) (*FileEntry, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	// 注意: os.Lstat().Sys() 在 Linux 返回 *syscall.Stat_t (标准库), 不是
	// *golang.org/x/sys/unix.Stat_t。两者布局同但类型不同, 断言后者会永远失败,
	// 退化到下面的兜底 → inode/dev/time 丢失 + mode 变成 Go FileMode 致 IsDir 失效
	// → 目录不被识别不递归 (只采顶层)。这是 statx 不可用 (如容器 seccomp) 时的隐藏雷。
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		// 极端兜底: 连 syscall.Stat_t 都拿不到 (非常规 FS)。inode/dev/time 无从得知,
		// 但必须把 Go FileMode 的类型位翻成 st_mode 风格, 否则 IsDir/分类全错、不递归。
		return &FileEntry{Path: path, Size: fi.Size(), Mode: goModeToStMode(fi.Mode())}, nil
	}
	e := &FileEntry{
		Path:    path,
		Size:    st.Size,
		Mode:    st.Mode,
		UID:     st.Uid,
		GID:     st.Gid,
		Inode:   st.Ino,
		Dev:     uint64(st.Dev),
		Nlink:   uint32(st.Nlink),
		MtimeNs: st.Mtim.Nano(),
		AtimeNs: st.Atim.Nano(),
		CtimeNs: st.Ctim.Nano(),
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		if link, err := os.Readlink(path); err == nil {
			e.LinkTo = link
		}
	}
	return e, nil
}

// readDirNames — 直接 getdents, 不调用 os.ReadDir 拿全 FileInfo (省一次 stat)
// 仅返回名字, stat 由上层并发做
func readDirNames(dir string) ([]string, error) {
	f, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return f.Readdirnames(-1)
}

// IsDir — 已知 mode 时不需 stat
func IsDir(mode uint32) bool { return mode&unix.S_IFMT == unix.S_IFDIR }

// IsSymlink
func IsSymlink(mode uint32) bool { return mode&unix.S_IFMT == unix.S_IFLNK }

// ShouldSkip — 根据 exclude 前缀 + xdev 判定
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

// JoinPath — filepath.Join 的快版本 (避免每次都过 Clean)
func JoinPath(dir, name string) string {
	if dir == "/" {
		return "/" + name
	}
	return filepath.Join(dir, name)
}

// goModeToStMode — 把 os.FileMode 的类型位翻成 syscall st_mode 风格 (含 S_IF* 高位),
// 让 IsDir/IsSymlink/tally 这些用 S_IFMT 判断的逻辑在极端兜底路径下仍正确。
// 仅在 lstat 的 Sys() 断言失败时用 (罕见); 权限位取 Perm(), 类型位按 FileMode 映射。
func goModeToStMode(m os.FileMode) uint32 {
	st := uint32(m.Perm())
	switch {
	case m&os.ModeDir != 0:
		st |= unix.S_IFDIR
	case m&os.ModeSymlink != 0:
		st |= unix.S_IFLNK
	case m&os.ModeCharDevice != 0:
		st |= unix.S_IFCHR
	case m&os.ModeDevice != 0:
		st |= unix.S_IFBLK
	case m&os.ModeNamedPipe != 0:
		st |= unix.S_IFIFO
	case m&os.ModeSocket != 0:
		st |= unix.S_IFSOCK
	default:
		st |= unix.S_IFREG
	}
	return st
}
