//go:build linux

package deepscan

import (
	"os"

	"golang.org/x/sys/unix"

	"strata/internal/collector/chainlog"
)

// openReadNoAtime — Strata 核心承诺: L1 深采也不能动 atime
// Linux: O_NOATIME 需 owner 或 CAP_FOWNER; 失败时回退普通 open(代价是 atime 会变)
func openReadNoAtime(path string) (*os.File, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOATIME|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err == nil {
		return os.NewFile(uintptr(fd), path), nil
	}
	// EPERM: 非 owner 不能用 O_NOATIME; 降级
	// ELOOP: 软链, O_NOFOLLOW 拒打开 → 调用方应该已用 triage 过滤过, 这里直接报错
	if err == unix.EPERM {
		chainlog.Note("deepscan.noatime", "DEEPSCAN", chainlog.Miss,
			"O_NOATIME 被拒 (EPERM, 非 owner), 降级普通 open — atime 可能被触碰")
		fd2, err2 := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err2 != nil {
			return nil, err2
		}
		return os.NewFile(uintptr(fd2), path), nil
	}
	return nil, err
}
