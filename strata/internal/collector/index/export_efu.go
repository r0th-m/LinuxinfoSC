package index

import (
	"bufio"
	"encoding/csv"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

// EFU 兼容 voidtools Everything File List 格式
// 头: Filename,Size,Date Modified,Date Created,Attributes
// 时间为 Windows FILETIME (100ns ticks since 1601-01-01 UTC)
//   - https://www.voidtools.com/support/everything/file_lists/
// Attributes 为 Windows FILE_ATTRIBUTE_* 位掩码, 我们映射出 DIRECTORY / READONLY / HIDDEN
// Strata 选择 .efu 作为离线检索一等公民 (拖进 Windows Everything 毫秒搜)

const (
	winAttrReadonly  = 0x01
	winAttrHidden    = 0x02
	winAttrDirectory = 0x10
	winAttrNormal    = 0x80

	// 1970-01-01 UTC 相对 1601-01-01 UTC 的秒数 * 1e7 = FILETIME 偏移
	unixToFiletimeOffset = 116444736000000000
)

// unixNsToFiletime 转 100ns ticks since 1601
func unixNsToFiletime(unixNs int64) int64 {
	if unixNs <= 0 {
		return 0
	}
	return unixNs/100 + unixToFiletimeOffset
}

// modeToWinAttr 把 Unix mode 大致映射为 Windows attr
func modeToWinAttr(mode uint32, name string) uint32 {
	var a uint32
	if IsDir(mode) {
		a |= winAttrDirectory
	}
	if mode&0200 == 0 { // 无写位
		a |= winAttrReadonly
	}
	if strings.HasPrefix(name, ".") {
		a |= winAttrHidden
	}
	if a == 0 {
		a = winAttrNormal
	}
	return a
}

// EFUWriter — 流式写 .efu
type EFUWriter struct {
	w      *csv.Writer
	bw     *bufio.Writer
	f      *os.File
	volume string // 合成盘符 (= 采集主机名), 让 Linux 路径在 Everything 里可检索
}

// NewEFUWriter — volume 为合成盘符 (通常传采集主机名)。
// 路径会被改写成 <volume>:\dir\file 形式; 空 volume 降级为 "linux"。
func NewEFUWriter(path, volume string) (*EFUWriter, error) {
	f, err := os.Create(path)
	if err != nil {
		return nil, err
	}
	bw := bufio.NewWriterSize(f, 256<<10)
	cw := csv.NewWriter(bw)
	cw.UseCRLF = true // Everything 是 Windows 工具, EFU 惯例用 CRLF 行尾
	if err := cw.Write([]string{"Filename", "Size", "Date Modified", "Date Created", "Attributes"}); err != nil {
		f.Close()
		return nil, err
	}
	return &EFUWriter{w: cw, bw: bw, f: f, volume: sanitizeVolume(volume)}, nil
}

func (e *EFUWriter) Write(entry *FileEntry) error {
	if entry == nil || entry.Path == "" {
		return nil
	}
	name := lastComponent(entry.Path)
	row := []string{
		toEverythingPath(entry.Path, e.volume),
		formatI64(entry.Size),
		formatI64(unixNsToFiletime(entry.MtimeNs)),
		formatI64(unixNsToFiletime(maxI64(entry.BtimeNs, entry.CtimeNs))),
		formatI64(int64(modeToWinAttr(entry.Mode, name))),
	}
	return e.w.Write(row)
}

// toEverythingPath — Linux 绝对路径 → Everything 友好的 <volume>:\a\b\c
// EFU 是"专供 Everything 检索"的派生视图 (真相源是 index.jsonl 与可读视图),
// 路径改写不损取证: 加合成盘符让 Everything 识别卷+目录层级, 正斜杠转反斜杠让
// 它能按目录检索。多台主机用各自主机名作盘符, 证据合并时路径不串。
// 注: Linux 文件名理论可含反斜杠, 改写后会与分隔符歧义 (极罕见), 取证以 jsonl 为准。
func toEverythingPath(p, volume string) string {
	trimmed := strings.TrimPrefix(p, "/")
	back := strings.ReplaceAll(trimmed, "/", `\`)
	return volume + `:\` + back
}

// sanitizeVolume — 清掉主机名里不能做盘符的字符; 空则降级 linux
func sanitizeVolume(v string) string {
	v = strings.Map(func(r rune) rune {
		switch r {
		case ':', '\\', '/', '"', '\r', '\n':
			return '_'
		}
		return r
	}, v)
	if v == "" {
		return "linux"
	}
	return v
}

func (e *EFUWriter) Close() error {
	e.w.Flush()
	if err := e.bw.Flush(); err != nil {
		return err
	}
	return e.f.Close()
}

func lastComponent(p string) string {
	i := strings.LastIndexByte(p, '/')
	if i < 0 {
		return p
	}
	return p[i+1:]
}

func formatI64(v int64) string { return fmt.Sprintf("%d", v) }
func maxI64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

// 强制接口断言: 编译时验证签名
var _ io.Closer = (*EFUWriter)(nil)
var _ = time.UTC
