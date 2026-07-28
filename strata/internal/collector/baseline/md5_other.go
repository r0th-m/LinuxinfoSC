//go:build !linux

package baseline

import (
	"crypto/md5"
	"encoding/hex"
	"io"
	"os"
)

// md5File — 非 Linux: 无 O_NOATIME, 普通读 (atime 会变)
func md5File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := md5.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
