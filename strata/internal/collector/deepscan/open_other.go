//go:build !linux

package deepscan

import "os"

// 非 Linux 平台: 无 O_NOATIME, 直接普通打开
// macOS 上 atime 控制走挂载选项(noatime/strictatime), 不在文件级 API
func openReadNoAtime(path string) (*os.File, error) {
	return os.Open(path)
}
