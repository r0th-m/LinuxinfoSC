// Package deepscan — L1 选择性深采
// 入口: 吃 triage 的可疑命中清单, 对每条做哈希 + YARA + 熵分析
// 性能: 并发处理; 文件大小封顶; O_NOATIME (Linux) 保证不污染访问时间线
package deepscan

import (
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"io"
)

// FileHashes — 单文件多算法哈希(SHA1 用于兼容外部 IOC 库, SHA256 是 Strata 主选)
type FileHashes struct {
	SHA256 string `json:"sha256,omitempty"`
	SHA1   string `json:"sha1,omitempty"`
	Bytes  int64  `json:"bytes,omitempty"` // 实际哈希的字节数(可能因 maxBytes 截断)
}

// hashReader — 流式同时算多算法, 单次 I/O
// maxBytes <= 0 表示不截断
func hashReader(r io.Reader, maxBytes int64) (FileHashes, error) {
	h256 := sha256.New()
	h1 := sha1.New()
	mw := io.MultiWriter(h256, h1)

	var n int64
	var err error
	if maxBytes > 0 {
		n, err = io.CopyN(mw, r, maxBytes)
		if err == io.EOF {
			err = nil
		}
	} else {
		n, err = io.Copy(mw, r)
	}
	if err != nil {
		return FileHashes{}, err
	}
	return FileHashes{
		SHA256: hex.EncodeToString(h256.Sum(nil)),
		SHA1:   hex.EncodeToString(h1.Sum(nil)),
		Bytes:  n,
	}, nil
}
