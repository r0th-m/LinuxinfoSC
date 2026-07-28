// Package ebpf — eBPF 持久化追踪事件结构 (与 bpf/common.h 严格对齐)
//
// 规则:
//   - 字段顺序 / 大小 / pad 必须与 BPF C struct 一致 (cpu little-endian + packed)
//   - Go 端不做位级访问, 用 encoding/binary 显式解 LE 字节
//   - 任何 BPF 端字段调整必须同步改这里; 单元测试有 size 校验
package ebpf

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"strings"
	"time"
)

// ─── 与 bpf/common.h 同步的常量 ───

const (
	EvtExec uint8 = 1
	EvtNet  uint8 = 2
)

const (
	NetConnect uint8 = 1
	NetAccept  uint8 = 2
)

const (
	familyINET  = 2
	familyINET6 = 10
)

// 字节长度 (与 BPF C 端常量一致)
const (
	taskCommLen = 16
	maxFilename = 256
	ipv6Len     = 16
)

// Sizes (来自 bpf/common.h, packed)
//   exec_event: 1 + 7 + 8 + 4*5 + 4 + 16 + 256 = 312
//   net_event:  1 + 1 + 1 + 1 + 2 + 2 + 8 + 4*4 + 16 + 16 = 64
const (
	SizeExecEvent = 312
	SizeNetEvent  = 64
)

// ─── 通用事件 (供 jsonl 行 union 输出) ───

// Event — 联合事件类型(只有一个子字段非 nil)
type Event struct {
	Type     string    `json:"type"`     // "exec" | "net"
	TS       time.Time `json:"ts"`       // 转换为壁钟时间(基于 boot_offset 校准)
	TSNs     uint64    `json:"ts_ns"`    // 原始 ktime_get_ns
	PID      uint32    `json:"pid"`
	TGID     uint32    `json:"tgid"`
	UID      uint32    `json:"uid"`
	GID      uint32    `json:"gid"`
	Comm     string    `json:"comm"`
	Filename string    `json:"filename,omitempty"` // exec 才有

	// net 才有
	Op     string `json:"net_op,omitempty"`     // "connect" | "accept"
	Family string `json:"net_family,omitempty"` // "inet" | "inet6" | "" (accept entry 无)
	DAddr  string `json:"daddr,omitempty"`      // text form (e.g. "10.1.2.3" / "fe80::1")
	DPort  uint16 `json:"dport,omitempty"`
}

// ─── 二进制反序列化 ───

// ParseExecEvent — 从 ringbuf 一条记录的 payload bytes 解出 ExecEvent
// 字节布局 (与 bpf/common.h packed 对齐):
//   off  field
//   0    evt_type   u8
//   1    _pad0[7]
//   8    ts_ns      u64
//   16   pid        u32
//   20   tgid       u32
//   24   ppid       u32
//   28   uid        u32
//   32   gid        u32
//   36   _pad1      u32
//   40   comm[16]
//   56   filename[256]
//   total = 312
func ParseExecEvent(raw []byte, bootEpoch int64) (*Event, error) {
	if len(raw) < SizeExecEvent {
		return nil, fmt.Errorf("exec_event: 短帧 %d (须 %d)", len(raw), SizeExecEvent)
	}
	if raw[0] != EvtExec {
		return nil, fmt.Errorf("exec_event: 类型 tag 错 %d", raw[0])
	}
	le := binary.LittleEndian
	ev := &Event{
		Type:     "exec",
		TSNs:     le.Uint64(raw[8:16]),
		PID:      le.Uint32(raw[16:20]),
		TGID:     le.Uint32(raw[20:24]),
		UID:      le.Uint32(raw[28:32]),
		GID:      le.Uint32(raw[32:36]),
		Comm:     cstr(raw[40:56]),
		Filename: cstr(raw[56:312]),
	}
	ev.TS = ktimeToWall(ev.TSNs, bootEpoch)
	return ev, nil
}

// ParseNetEvent
//   off  field
//   0    evt_type   u8
//   1    op         u8
//   2    family     u8
//   3    _pad0      u8
//   4    dport      u16  (host order)
//   6    _pad1[2]
//   8    ts_ns      u64
//   16   pid u32 / tgid u32 / uid u32 / gid u32   (16 字节)
//   32   comm[16]
//   48   daddr union[16]
//   total = 64
func ParseNetEvent(raw []byte, bootEpoch int64) (*Event, error) {
	if len(raw) < SizeNetEvent {
		return nil, fmt.Errorf("net_event: 短帧 %d (须 %d)", len(raw), SizeNetEvent)
	}
	if raw[0] != EvtNet {
		return nil, fmt.Errorf("net_event: 类型 tag 错 %d", raw[0])
	}
	le := binary.LittleEndian
	op := raw[1]
	fam := raw[2]
	dport := le.Uint16(raw[4:6])
	ev := &Event{
		Type: "net",
		TSNs: le.Uint64(raw[8:16]),
		PID:  le.Uint32(raw[16:20]),
		TGID: le.Uint32(raw[20:24]),
		UID:  le.Uint32(raw[24:28]),
		GID:  le.Uint32(raw[28:32]),
		Comm: cstr(raw[32:48]),
	}
	ev.TS = ktimeToWall(ev.TSNs, bootEpoch)

	switch op {
	case NetConnect:
		ev.Op = "connect"
	case NetAccept:
		ev.Op = "accept"
	default:
		ev.Op = fmt.Sprintf("op_%d", op)
	}

	switch fam {
	case familyINET:
		ev.Family = "inet"
		ev.DPort = dport
		// daddr.v4 是 4 字节 (BE 即 network order, 直接喂 net.IPv4)
		ev.DAddr = net.IPv4(raw[48], raw[49], raw[50], raw[51]).String()
	case familyINET6:
		ev.Family = "inet6"
		ev.DPort = dport
		ev.DAddr = net.IP(raw[48 : 48+ipv6Len]).String()
	default:
		// accept entry 时 family=0, 不填 addr
		if fam == 0 && op == NetAccept {
			// no-op
		} else {
			ev.Family = fmt.Sprintf("af_%d", fam)
			ev.DAddr = hex.EncodeToString(raw[48 : 48+ipv6Len])
		}
	}
	return ev, nil
}

// cstr — 从定长 NUL 终止 buffer 取 string (NUL 后内容丢弃)
func cstr(b []byte) string {
	if i := indexByte(b, 0); i >= 0 {
		return string(b[:i])
	}
	return string(b)
}

func indexByte(b []byte, c byte) int {
	for i, x := range b {
		if x == c {
			return i
		}
	}
	return -1
}

// ktimeToWall — bpf_ktime_get_ns 返回 boot-relative ns; 加 boot epoch (来自 /proc/stat btime)
// bootEpoch 是 boot 时刻的 wall-clock 秒
func ktimeToWall(tsNs uint64, bootEpoch int64) time.Time {
	if bootEpoch == 0 {
		// 校准未做, 返回 monotonic 单位转 time.Time (仅作占位, 不可比较)
		return time.Unix(0, int64(tsNs))
	}
	return time.Unix(bootEpoch, 0).Add(time.Duration(tsNs))
}

// Pretty — 短行调试用 (主要测试输出)
func (e *Event) Pretty() string {
	switch e.Type {
	case "exec":
		return fmt.Sprintf("[exec] pid=%d uid=%d comm=%s file=%s",
			e.TGID, e.UID, e.Comm, e.Filename)
	case "net":
		var addr string
		if e.DAddr != "" {
			addr = fmt.Sprintf("%s:%d", e.DAddr, e.DPort)
		} else {
			addr = "?"
		}
		return fmt.Sprintf("[net/%s] pid=%d uid=%d comm=%s %s",
			e.Op, e.TGID, e.UID, e.Comm, addr)
	default:
		var b strings.Builder
		fmt.Fprintf(&b, "[?%s] pid=%d", e.Type, e.TGID)
		return b.String()
	}
}
