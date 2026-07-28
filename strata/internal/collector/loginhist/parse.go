package loginhist

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"strata/internal/collector/chainlog"
)

// IsRemoteSource — ut_host 是否表示一个远程来源 (排除本地登录: 空/控制台/回环/X display)。
// 本地交互登录的 ut_host 通常为空; 远程 (ssh) 则记源 IP/主机名。
func IsRemoteSource(host string) bool {
	switch host {
	case "", "localhost", "localhost.localdomain", "127.0.0.1", "::1":
		return false
	}
	if strings.HasPrefix(host, ":") { // X display, 如 :0
		return false
	}
	return true
}

// utmp 记录布局 (Linux glibc, x86-64; struct utmpx = 384 字节)。
// 字段偏移 (host byte order = little endian; ut_tv 仍是 32 位 timeval):
//
//	ut_type   int16  @0      ut_pid    int32  @4
//	ut_line   [32]   @8      ut_user   [32]   @44     ut_host   [256] @76
//	ut_tv_sec int32  @340    ut_tv_usec int32 @344    ut_addr_v6[4] @348
const utmpRecordSize = 384

// ut_type 取值 (bits/utmp.h)
const (
	utBootTime    = 2
	utUserProcess = 7 // 一次登录会话
	utDeadProcess = 8 // 登出
)

// CollectFrom — 从 baseDir 为根采集登录历史 (baseDir="/" 为真实系统)
func CollectFrom(baseDir string) *Report {
	r := &Report{}

	// wtmp — 成功登录 + 重启
	if data, err := os.ReadFile(filepath.Join(baseDir, "var/log/wtmp")); err == nil {
		r.WtmpReadable = true
		logins, boots := parseWtmp(data)
		r.Logins = logins
		r.Boots = boots
	} else if os.IsPermission(err) {
		// 权限不足是预期降级 (通常非 root), 不记 error — 但显式留痕
		chainlog.Note("loginhist.wtmp", "LOGINHIST", chainlog.Miss,
			"/var/log/wtmp 权限不足不可读 (通常非 root), 成功登录/重启历史缺失")
	} else if !os.IsNotExist(err) {
		r.Errors = append(r.Errors, "读 /var/log/wtmp: "+err.Error())
	}

	// btmp — 失败登录 (爆破证据, 通常需 root; 读不了显式降级留痕; 不存在属常态不记)
	if data, err := os.ReadFile(filepath.Join(baseDir, "var/log/btmp")); err == nil {
		r.BtmpReadable = true
		r.Failed = parseBtmp(data)
	} else if os.IsPermission(err) {
		chainlog.Note("loginhist.btmp", "LOGINHIST", chainlog.Miss,
			"/var/log/btmp 权限不足不可读 (通常非 root), 失败登录(爆破)面缺失")
	}

	return r
}

// parseWtmp — 提取成功登录 (USER_PROCESS) 与重启 (BOOT_TIME)
func parseWtmp(data []byte) (logins []LoginEvent, boots []int64) {
	forEachUtmp(data, func(rec utmpRecord) {
		switch rec.Type {
		case utUserProcess:
			if rec.User == "" || rec.TimeNs == 0 {
				return
			}
			logins = append(logins, rec.toEvent())
		case utBootTime:
			if rec.TimeNs != 0 {
				boots = append(boots, rec.TimeNs)
			}
		}
	})
	return logins, boots
}

// parseBtmp — 每条有效记录都是一次失败登录尝试
func parseBtmp(data []byte) []LoginEvent {
	var out []LoginEvent
	forEachUtmp(data, func(rec utmpRecord) {
		if rec.TimeNs == 0 {
			return
		}
		out = append(out, rec.toEvent())
	})
	return out
}

func forEachUtmp(data []byte, fn func(utmpRecord)) {
	for off := 0; off+utmpRecordSize <= len(data); off += utmpRecordSize {
		if rec, ok := parseUtmpRecord(data[off : off+utmpRecordSize]); ok {
			fn(rec)
		}
	}
}

type utmpRecord struct {
	Type   int16
	PID    int32
	Line   string
	User   string
	Host   string
	IP     string
	TimeNs int64
}

func (r utmpRecord) toEvent() LoginEvent {
	return LoginEvent{
		User:   r.User,
		Line:   r.Line,
		Host:   r.Host,
		IP:     r.IP,
		PID:    int(r.PID),
		TimeNs: r.TimeNs,
	}
}

func parseUtmpRecord(b []byte) (utmpRecord, bool) {
	if len(b) < utmpRecordSize {
		return utmpRecord{}, false
	}
	r := utmpRecord{
		Type: int16(binary.LittleEndian.Uint16(b[0:2])),
		PID:  int32(binary.LittleEndian.Uint32(b[4:8])),
		Line: cstr(b[8:40]),
		User: cstr(b[44:76]),
		Host: cstr(b[76:332]),
	}
	sec := int32(binary.LittleEndian.Uint32(b[340:344]))
	usec := int32(binary.LittleEndian.Uint32(b[344:348]))
	r.TimeNs = int64(sec)*1_000_000_000 + int64(usec)*1_000
	// ut_addr_v6[0] = IPv4 (网络字节序的 4 字节); 仅 IPv4 时后 3 个 word 为 0
	ip := b[348:352]
	if ip[0]|ip[1]|ip[2]|ip[3] != 0 {
		r.IP = fmt.Sprintf("%d.%d.%d.%d", ip[0], ip[1], ip[2], ip[3])
	}
	return r, true
}

// cstr — 取 NUL 结尾的 ASCII 字符串
func cstr(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}
