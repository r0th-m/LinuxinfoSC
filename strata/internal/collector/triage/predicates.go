package triage

import (
	"strings"
)

// Unix mode 位常量(避免拉 syscall 包, 跨平台一致)
const (
	modeIFMT  = 0o170000
	modeIFREG = 0o100000
	modeIFDIR = 0o040000
	modeIFLNK = 0o120000
	modeISUID = 0o4000
	modeISGID = 0o2000
	modeIXUSR = 0o0100
	modeIXGRP = 0o0010
	modeIXOTH = 0o0001
)

func isRegular(m uint32) bool { return m&modeIFMT == modeIFREG }
func isExec(m uint32) bool    { return m&(modeIXUSR|modeIXGRP|modeIXOTH) != 0 }
func hasSUID(m uint32) bool   { return m&modeISUID != 0 }
func hasSGID(m uint32) bool   { return m&modeISGID != 0 }

func lastName(p string) string {
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		return p[i+1:]
	}
	return p
}

var tempPrefixes = []string{
	"/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/", "/run/lock/",
}

func inTempDir(p string) bool {
	for _, pref := range tempPrefixes {
		if strings.HasPrefix(p, pref) {
			return true
		}
	}
	return false
}

var stdBinPrefixes = []string{
	"/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/", "/usr/local/bin/", "/usr/local/sbin/",
	"/lib/", "/lib64/", "/usr/lib/", "/usr/lib64/", "/usr/libexec/",
	"/usr/share/", "/usr/include/",
}

func inStdSystemPath(p string) bool {
	for _, pref := range stdBinPrefixes {
		if strings.HasPrefix(p, pref) {
			return true
		}
	}
	return false
}

var systemBinPrefixes = []string{
	"/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/",
}

func inSystemBinDir(p string) bool {
	for _, pref := range systemBinPrefixes {
		if strings.HasPrefix(p, pref) {
			return true
		}
	}
	return false
}

// webshell 候选: 不仅按扩展名, 也覆盖 CatScale 漏的 .phtml/.pht/.phar 等
var webshellExts = []string{
	".php", ".phtml", ".pht", ".phar", ".php3", ".php4", ".php5", ".php7",
	".jsp", ".jspx", ".jsw", ".jsv", ".jspf",
	".asp", ".aspx", ".ashx", ".asmx",
	".cgi", ".pl",
}

func isWebshellCandidate(name string) bool {
	low := strings.ToLower(name)
	for _, ext := range webshellExts {
		if strings.HasSuffix(low, ext) {
			return true
		}
	}
	return false
}

// 不可见 Unicode 控制字符 — 直接用数值常量, 避免源码里嵌入字面字节
// U+200B ZERO WIDTH SPACE / U+200C ZWNJ / U+200D ZWJ / U+FEFF BOM
const (
	zwsp rune = 0x200B
	zwnj rune = 0x200C
	zwj  rune = 0x200D
	bom  rune = 0xFEFF
)

func isObfuscatedName(name string) bool {
	if name == "" {
		return false
	}
	// 全数字
	allDigit := true
	for _, c := range name {
		if c < '0' || c > '9' {
			allDigit = false
			break
		}
	}
	if allDigit && len(name) >= 4 {
		return true
	}
	// 含连续空格 / tab
	if strings.Contains(name, "  ") || strings.Contains(name, "\t") {
		return true
	}
	// 含 "..." 三连点
	if strings.Contains(name, "...") {
		return true
	}
	// 含零宽空格等
	for _, c := range name {
		switch c {
		case zwsp, zwnj, zwj, bom:
			return true
		}
	}
	return false
}
