//go:build darwin

// macOS 持久化采集 — 全部走文件系统直读, 不调 launchctl
//
// 覆盖项:
//   - LaunchDaemons   /Library/LaunchDaemons         (系统级,管理员设)
//   - LaunchDaemons   /System/Library/LaunchDaemons  (系统自带)
//   - LaunchAgents    /Library/LaunchAgents          (系统级用户级)
//   - LaunchAgents    /System/Library/LaunchAgents   (系统自带)
//   - LaunchAgents    ~/Library/LaunchAgents          (每用户)
//   - cron            /etc/crontab + /etc/cron.d + /var/at/tabs/*
//   - shell profile   /etc/profile, /etc/zshenv, ~/.bashrc, ~/.zshrc 等
//   - SSH             authorized_keys + sshd_config
//
// 不覆盖(留 M6.2):
//   - Login Items (osascript / OSAKit, 需 cgo 或外部命令)
//   - kext / system extension (kextstat / systemextensionsctl)
//
// plist 解析: M6.1 简化 — 用极简纯 Go XML plist 解析(只取 RunAtLoad/KeepAlive/StartInterval/ProgramArguments/Label)
//   完整 plist 库(howett.net/plist)是外部依赖, 暂不引
package volatile

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// CollectPersistence — macOS 实现
func CollectPersistence() (PersistenceData, []string) {
	var errs []string
	d := PersistenceData{}

	// LaunchDaemons / LaunchAgents → 转化为 SystemdUnit 结构复用(标签 Name 带 .plist)
	if units, err := collectLaunchPlists(); err != nil {
		errs = append(errs, "launchd plists: "+err.Error())
	} else {
		d.SystemdUnits = units
	}

	if cron, err := collectMacCrontabs(); err != nil {
		errs = append(errs, "cron: "+err.Error())
	} else {
		d.Crontabs = cron
	}

	if profiles, err := collectMacShellProfiles(); err != nil {
		errs = append(errs, "shell profiles: "+err.Error())
	} else {
		d.ShellProfiles = profiles
	}

	if keys, err := collectMacSSHKeys(); err != nil {
		errs = append(errs, "ssh keys: "+err.Error())
	} else {
		d.SSHKeys = keys
	}

	d.SSHDConfig = parseMacSSHDConfig("/etc/ssh/sshd_config")
	return d, errs
}

// LaunchDaemons / LaunchAgents 各级目录
var launchDirs = []string{
	"/Library/LaunchDaemons",
	"/System/Library/LaunchDaemons",
	"/Library/LaunchAgents",
	"/System/Library/LaunchAgents",
}

func collectLaunchPlists() ([]SystemdUnit, error) {
	var out []SystemdUnit
	dirs := append([]string{}, launchDirs...)
	// 加上各用户家目录的 LaunchAgents
	for _, u := range readMacPasswd() {
		if u.home != "" {
			dirs = append(dirs, filepath.Join(u.home, "Library/LaunchAgents"))
		}
	}
	seen := map[string]struct{}{}
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".plist") {
				continue
			}
			name := e.Name()
			key := dir + "/" + name
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			path := filepath.Join(dir, name)
			u := parsePlistAsUnit(path)
			if u != nil {
				out = append(out, *u)
			}
		}
	}
	return out, nil
}

// plist 极简解析 — 只关心 ProgramArguments / Program / Label / RunAtLoad / KeepAlive / StartInterval
// XML plist 格式:
//
//	<plist><dict>
//	  <key>Label</key><string>com.foo.bar</string>
//	  <key>ProgramArguments</key><array><string>/path</string>...</array>
//	  <key>RunAtLoad</key><true/>
//	  <key>KeepAlive</key><true/> 或 <dict>...</dict>
//	  <key>StartInterval</key><integer>300</integer>
//	</dict></plist>
//
// 二进制 plist (bplist00) 暂不支持, 大多数 .plist 文件还是 XML.
func parsePlistAsUnit(path string) *SystemdUnit {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	fi, _ := f.Stat()
	u := &SystemdUnit{Path: path, Name: filepath.Base(path)}
	if fi != nil {
		if st, ok := fi.Sys().(*syscall.Stat_t); ok {
			u.MtimeNs = st.Mtimespec.Sec*1e9 + int64(st.Mtimespec.Nsec)
		}
	}

	// 头部判定 binary plist
	head := make([]byte, 8)
	n, _ := io.ReadFull(f, head)
	if n >= 6 && string(head[:6]) == "bplist" {
		// 二进制 plist 不解, 只记录路径
		u.ExecStart = "(binary plist — 未解析, see M6.x)"
		return u
	}
	f.Seek(0, 0)

	dec := xml.NewDecoder(f)
	var lastKey string
	var inArray bool
	var arrayValues []string
	collectArg := false

	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "key":
				var k string
				dec.DecodeElement(&k, &t)
				lastKey = k
			case "string":
				var s string
				dec.DecodeElement(&s, &t)
				if inArray && collectArg {
					arrayValues = append(arrayValues, s)
				} else if lastKey == "Program" {
					u.ExecStart = s
				} else if lastKey == "Label" {
					// Label 可作 Name override, 这里不动
				} else if lastKey == "UserName" {
					u.User = s
				}
			case "true":
				if lastKey == "RunAtLoad" || lastKey == "KeepAlive" {
					if u.Restart == "" {
						u.Restart = lastKey
					}
				}
			case "integer":
				var v string
				dec.DecodeElement(&v, &t)
				// StartInterval 用 Restart 字段表达"周期性"
				if lastKey == "StartInterval" {
					u.Restart = "StartInterval=" + v
				}
			case "array":
				inArray = true
				if lastKey == "ProgramArguments" {
					collectArg = true
					arrayValues = nil
				}
			}
		case xml.EndElement:
			switch t.Name.Local {
			case "array":
				if collectArg && len(arrayValues) > 0 {
					u.ExecStart = strings.Join(arrayValues, " ")
				}
				inArray = false
				collectArg = false
			}
		}
	}
	return u
}

// macOS cron: /etc/crontab + /etc/cron.d/* + /var/at/tabs/<user>
func collectMacCrontabs() ([]CronEntry, error) {
	var out []CronEntry
	if lines, err := readNonCommentLines("/etc/crontab"); err == nil {
		for _, l := range lines {
			out = append(out, CronEntry{Source: "/etc/crontab", Line: l})
		}
	}
	if entries, err := os.ReadDir("/etc/cron.d"); err == nil {
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			p := filepath.Join("/etc/cron.d", e.Name())
			if lines, err := readNonCommentLines(p); err == nil {
				for _, l := range lines {
					out = append(out, CronEntry{Source: p, Line: l})
				}
			}
		}
	}
	if entries, err := os.ReadDir("/var/at/tabs"); err == nil {
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			user := e.Name()
			if lines, err := readNonCommentLines(filepath.Join("/var/at/tabs", user)); err == nil {
				for _, l := range lines {
					out = append(out, CronEntry{Source: "user:" + user, Line: l})
				}
			}
		}
	}
	return out, nil
}

// shell profile
func collectMacShellProfiles() ([]ProfileFile, error) {
	var out []ProfileFile
	for _, p := range []string{
		"/etc/profile", "/etc/bashrc", "/etc/zshenv", "/etc/zshrc", "/etc/zprofile",
	} {
		if pf := snapMacProfile(p, ""); pf != nil {
			out = append(out, *pf)
		}
	}
	for _, u := range readMacPasswd() {
		if u.home == "" {
			continue
		}
		for _, f := range []string{
			".bash_profile", ".bashrc", ".bash_logout", ".profile",
			".zshrc", ".zshenv", ".zprofile",
		} {
			p := filepath.Join(u.home, f)
			if pf := snapMacProfile(p, u.name); pf != nil {
				out = append(out, *pf)
			}
		}
	}
	return out, nil
}

func snapMacProfile(path, owner string) *ProfileFile {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil
	}
	pf := &ProfileFile{Path: path, Owner: owner}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		pf.MtimeNs = st.Mtimespec.Sec*1e9 + int64(st.Mtimespec.Nsec)
	}
	f, err := os.Open(path)
	if err != nil {
		return pf
	}
	defer f.Close()
	h := sha256.New()
	buf := make([]byte, 512)
	n, _ := io.ReadFull(f, buf)
	if n > 0 {
		pf.Snippet = string(buf[:n])
	}
	f.Seek(0, 0)
	io.Copy(h, f)
	pf.SHA256 = hex.EncodeToString(h.Sum(nil))
	return pf
}

func collectMacSSHKeys() ([]SSHKey, error) {
	var out []SSHKey
	for _, u := range readMacPasswd() {
		if u.home == "" {
			continue
		}
		ak := filepath.Join(u.home, ".ssh", "authorized_keys")
		fi, err := os.Lstat(ak)
		if err != nil {
			continue
		}
		var mt int64
		if st, ok := fi.Sys().(*syscall.Stat_t); ok {
			mt = st.Mtimespec.Sec*1e9 + int64(st.Mtimespec.Nsec)
		}
		f, err := os.Open(ak)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			out = append(out, SSHKey{User: u.name, Path: ak, Line: line, MtimeNs: mt})
		}
		f.Close()
	}
	return out, nil
}

func parseMacSSHDConfig(path string) *SSHDConfig {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	c := &SSHDConfig{Path: path}
	if fi, err := f.Stat(); err == nil {
		if st, ok := fi.Sys().(*syscall.Stat_t); ok {
			c.MtimeNs = st.Mtimespec.Sec*1e9 + int64(st.Mtimespec.Nsec)
		}
	}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fs := strings.Fields(line)
		if len(fs) < 2 {
			continue
		}
		k, v := fs[0], strings.Join(fs[1:], " ")
		switch strings.ToLower(k) {
		case "permitrootlogin":
			c.PermitRootLogin = v
		case "passwordauthentication":
			c.PasswordAuth = v
		case "pubkeyauthentication":
			c.PubkeyAuth = v
		case "authorizedkeysfile":
			c.AuthorizedKeysFile = v
		case "forcecommand":
			c.ForceCommand = v
		default:
			c.OtherNonDefault = append(c.OtherNonDefault, line)
		}
	}
	return c
}

// 共享: 读 /etc/passwd (macOS 也有这文件, 含本地账户)
type macPasswdEntry struct {
	name string
	home string
}

func readMacPasswd() []macPasswdEntry {
	var out []macPasswdEntry
	f, err := os.Open("/etc/passwd")
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		fs := strings.Split(line, ":")
		if len(fs) < 7 {
			continue
		}
		out = append(out, macPasswdEntry{name: fs[0], home: fs[5]})
	}
	return out
}

// 与 persistence_linux.go 同名工具, 但在 darwin build 下只有 darwin 一份
func readNonCommentLines(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
	}
	return out, sc.Err()
}
