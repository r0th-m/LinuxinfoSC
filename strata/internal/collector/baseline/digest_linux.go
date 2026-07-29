//go:build linux

package baseline

import (
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"hash"
	"io"
	"os"

	"golang.org/x/sys/unix"

	"strata/internal/collector/chainlog"
)

// digestFile — 算文件摘要 (algo: "md5" / "sha256", 未知降级 md5)。
// Linux: O_NOATIME 不污染 atime (需 owner/CAP_FOWNER,
// 非 owner 时降级普通读)。O_NOFOLLOW: 不跟随末段符号链接 (基线对的是真文件)。
func digestFile(path, algo string) (string, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOATIME|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err == unix.EPERM { // 非 owner 不能 O_NOATIME, 降级 (代价: atime 会变)
		chainlog.Note("baseline.noatime", "BASELINE", chainlog.Miss,
			"O_NOATIME 被拒 (EPERM, 非 owner), 降级普通 open — atime 可能被触碰")
		fd, err = unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	}
	if err != nil {
		return "", err // 原始 errno; os.IsNotExist 能识别 ENOENT
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	var h hash.Hash
	if algo == "sha256" {
		h = sha256.New()
	} else {
		h = md5.New()
	}
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
