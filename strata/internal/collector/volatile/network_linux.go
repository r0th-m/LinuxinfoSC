//go:build linux

package volatile

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// CollectConnections — 不调 ss/netstat, 直读 /proc/net/*
// 性能注意: inode→PID 反查只对有 inode 的 socket 做一次全 /proc/[pid]/fd 扫
func CollectConnections() ([]Connection, []string) {
	var all []Connection
	var errs []string

	specs := []struct {
		path  string
		proto string
		v6    bool
	}{
		{"/proc/net/tcp", "tcp", false},
		{"/proc/net/tcp6", "tcp", true},
		{"/proc/net/udp", "udp", false},
		{"/proc/net/udp6", "udp", true},
		{"/proc/net/raw", "raw", false},
		{"/proc/net/raw6", "raw", true},
	}
	for _, s := range specs {
		conns, err := parseProcNet(s.path, s.proto, s.v6)
		if err != nil {
			if !os.IsNotExist(err) {
				errs = append(errs, s.path+": "+err.Error())
			}
			continue
		}
		all = append(all, conns...)
	}

	// unix
	if unix, err := parseProcNetUnix("/proc/net/unix"); err != nil {
		if !os.IsNotExist(err) {
			errs = append(errs, "/proc/net/unix: "+err.Error())
		}
	} else {
		all = append(all, unix...)
	}

	// inode → PID 反查
	idx, ierr := buildInodeIndex()
	if ierr != nil {
		errs = append(errs, "inode index: "+ierr.Error())
	}
	for i := range all {
		if pidInfo, ok := idx[all[i].Inode]; ok && all[i].Inode != 0 {
			all[i].PID = pidInfo.pid
			all[i].Comm = pidInfo.comm
			all[i].Exe = pidInfo.exe
		}
	}
	return all, errs
}

// /proc/net/tcp 行格式 (头一行是字段名):
// sl local_addr:port rem_addr:port st tx:rx tr:tm_when retr uid timeout inode ...
func parseProcNet(path, proto string, v6 bool) ([]Connection, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var out []Connection
	sc := bufio.NewScanner(f)
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		fs := strings.Fields(sc.Text())
		if len(fs) < 10 {
			continue
		}
		la, lp, err := parseHexAddr(fs[1], v6)
		if err != nil {
			continue
		}
		ra, rp, _ := parseHexAddr(fs[2], v6)
		uid64, _ := strconv.ParseUint(fs[7], 10, 32)
		ino64, _ := strconv.ParseUint(fs[9], 10, 64)
		state := tcpStateString(fs[3], proto)
		// M7.2.3: fs[4] = tx_queue:rx_queue (hex:hex); fs[6] = retrnsmt (hex)
		var txQ, rxQ, retr uint32
		if i := strings.IndexByte(fs[4], ':'); i > 0 {
			if v, err := strconv.ParseUint(fs[4][:i], 16, 32); err == nil {
				txQ = uint32(v)
			}
			if v, err := strconv.ParseUint(fs[4][i+1:], 16, 32); err == nil {
				rxQ = uint32(v)
			}
		}
		if v, err := strconv.ParseUint(fs[6], 16, 32); err == nil {
			retr = uint32(v)
		}
		p := proto
		if v6 {
			p = proto + "6"
		}
		out = append(out, Connection{
			Proto:      p,
			LocalAddr:  la,
			LocalPort:  lp,
			RemoteAddr: ra,
			RemotePort: rp,
			State:      state,
			UID:        uint32(uid64),
			Inode:      ino64,
			TxQueue:    txQ,
			RxQueue:    rxQ,
			Retrans:    retr,
		})
	}
	return out, sc.Err()
}

// /proc/net/unix: Num RefCount Protocol Flags Type St Inode Path
func parseProcNetUnix(path string) ([]Connection, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []Connection
	sc := bufio.NewScanner(f)
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		fs := strings.Fields(sc.Text())
		if len(fs) < 7 {
			continue
		}
		ino64, _ := strconv.ParseUint(fs[6], 10, 64)
		p := ""
		if len(fs) >= 8 {
			p = fs[7]
		}
		out = append(out, Connection{
			Proto:    "unix",
			State:    unixStateString(fs[5]),
			Inode:    ino64,
			UnixPath: p,
		})
	}
	return out, sc.Err()
}

// hex addr: 大端口字段 hex; 地址字段是 little-endian uint32 (v4) 或 4 个 uint32 (v6)
func parseHexAddr(s string, v6 bool) (string, int, error) {
	i := strings.IndexByte(s, ':')
	if i < 0 {
		return "", 0, fmt.Errorf("bad addr: %s", s)
	}
	addrHex := s[:i]
	portHex := s[i+1:]
	port, err := strconv.ParseUint(portHex, 16, 16)
	if err != nil {
		return "", 0, err
	}
	raw, err := hex.DecodeString(addrHex)
	if err != nil {
		return "", 0, err
	}
	if !v6 {
		if len(raw) != 4 {
			return "", 0, fmt.Errorf("bad v4 addr len: %d", len(raw))
		}
		// little-endian 转 big-endian
		ip := net.IPv4(raw[3], raw[2], raw[1], raw[0])
		return ip.String(), int(port), nil
	}
	if len(raw) != 16 {
		return "", 0, fmt.Errorf("bad v6 addr len: %d", len(raw))
	}
	// 每 4 字节内 little-endian
	ip := make(net.IP, 16)
	for k := 0; k < 4; k++ {
		ip[k*4+0] = raw[k*4+3]
		ip[k*4+1] = raw[k*4+2]
		ip[k*4+2] = raw[k*4+1]
		ip[k*4+3] = raw[k*4+0]
	}
	return ip.String(), int(port), nil
}

func tcpStateString(hexState, proto string) string {
	if proto != "tcp" {
		return ""
	}
	v, err := strconv.ParseUint(hexState, 16, 8)
	if err != nil {
		return hexState
	}
	switch v {
	case 0x01:
		return "ESTABLISHED"
	case 0x02:
		return "SYN_SENT"
	case 0x03:
		return "SYN_RECV"
	case 0x04:
		return "FIN_WAIT1"
	case 0x05:
		return "FIN_WAIT2"
	case 0x06:
		return "TIME_WAIT"
	case 0x07:
		return "CLOSE"
	case 0x08:
		return "CLOSE_WAIT"
	case 0x09:
		return "LAST_ACK"
	case 0x0A:
		return "LISTEN"
	case 0x0B:
		return "CLOSING"
	}
	return hexState
}

func unixStateString(s string) string {
	switch s {
	case "01":
		return "UNCONNECTED"
	case "02":
		return "CONNECTING"
	case "03":
		return "CONNECTED"
	case "04":
		return "DISCONNECTING"
	}
	return s
}

type inodeOwner struct {
	pid  int
	comm string
	exe  string
}

// 全 /proc 扫一次 /proc/[pid]/fd, 任何 socket:[xxxx] 链接的目标 inode → pid
func buildInodeIndex() (map[uint64]inodeOwner, error) {
	out := map[uint64]inodeOwner{}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		fdDir := "/proc/" + e.Name() + "/fd"
		fdEntries, err := os.ReadDir(fdDir)
		if err != nil {
			continue
		}
		var owner inodeOwner
		owner.pid = pid
		// comm/exe 懒加载: 只在确实命中时读一次
		var resolved bool
		for _, fd := range fdEntries {
			link, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
			if err != nil {
				continue
			}
			// "socket:[12345]"
			if !strings.HasPrefix(link, "socket:[") || !strings.HasSuffix(link, "]") {
				continue
			}
			inoStr := link[len("socket:[") : len(link)-1]
			ino, err := strconv.ParseUint(inoStr, 10, 64)
			if err != nil {
				continue
			}
			if !resolved {
				if data, err := os.ReadFile("/proc/" + e.Name() + "/comm"); err == nil {
					owner.comm = strings.TrimSpace(string(data))
				}
				if t, err := os.Readlink("/proc/" + e.Name() + "/exe"); err == nil {
					owner.exe = strings.TrimSuffix(t, " (deleted)")
				}
				resolved = true
			}
			// 同 inode 可能被多 pid 共享 (fork share); 首个命中保留
			if _, exists := out[ino]; !exists {
				out[ino] = owner
			}
		}
	}
	return out, nil
}
