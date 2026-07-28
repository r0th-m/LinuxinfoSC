//go:build linux

package volatile

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// CollectPersistence — 全部直读文件, 不调 systemctl
func CollectPersistence() (PersistenceData, []string) {
	var errs []string
	d := PersistenceData{}

	if units, err := collectSystemdUnits(); err != nil {
		errs = append(errs, "systemd units: "+err.Error())
	} else {
		d.SystemdUnits = units
	}
	if timers, err := collectSystemdTimers(); err != nil {
		errs = append(errs, "systemd timers: "+err.Error())
	} else {
		d.SystemdTimers = timers
	}
	if cron, err := collectCrontabs(); err != nil {
		errs = append(errs, "cron: "+err.Error())
	} else {
		d.Crontabs = cron
	}
	if profiles, err := collectShellProfiles(); err != nil {
		errs = append(errs, "shell profiles: "+err.Error())
	} else {
		d.ShellProfiles = profiles
	}
	if keys, err := collectSSHKeys(); err != nil {
		errs = append(errs, "ssh keys: "+err.Error())
	} else {
		d.SSHKeys = keys
	}
	d.SSHDConfig = parseSSHDConfig("/etc/ssh/sshd_config")

	if data, err := os.ReadFile("/etc/ld.so.preload"); err == nil {
		d.LdSoPreload = strings.TrimSpace(string(data))
	}
	if data, err := os.ReadFile("/etc/rc.local"); err == nil {
		d.RcLocal = strings.TrimSpace(string(data))
	}

	if rules, err := collectUdevRules(); err != nil {
		errs = append(errs, "udev: "+err.Error())
	} else {
		d.UdevRules = rules
	}
	return d, errs
}

// ─── systemd units ───
var systemdUnitDirs = []string{
	"/etc/systemd/system",
	"/run/systemd/system",
	"/usr/lib/systemd/system",
	"/lib/systemd/system",
}

func collectSystemdUnits() ([]SystemdUnit, error) {
	var out []SystemdUnit
	seen := map[string]struct{}{}
	for _, dir := range systemdUnitDirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			name := e.Name()
			if !strings.HasSuffix(name, ".service") {
				continue
			}
			if _, ok := seen[name]; ok {
				continue
			}
			seen[name] = struct{}{}
			path := filepath.Join(dir, name)
			u := parseSystemdUnit(path)
			if u != nil {
				out = append(out, *u)
			}
		}
	}
	// enabled 判定: /etc/systemd/system/*.wants/*.service 软链
	enabled := scanEnabledSystemd()
	for i := range out {
		if w, ok := enabled[out[i].Name]; ok {
			out[i].State = "enabled"
			out[i].WantedBy = w
		}
	}
	return out, nil
}

func parseSystemdUnit(path string) *SystemdUnit {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	u := SystemdUnit{Path: path, Name: filepath.Base(path)}
	if fi, err := f.Stat(); err == nil {
		if st, ok := fi.Sys().(*syscall.Stat_t); ok {
			u.MtimeNs = st.Mtim.Nano()
		}
	}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		switch {
		case strings.HasPrefix(line, "ExecStart="):
			u.ExecStart = strings.TrimPrefix(line, "ExecStart=")
		case strings.HasPrefix(line, "User="):
			u.User = strings.TrimPrefix(line, "User=")
		case strings.HasPrefix(line, "Restart="):
			u.Restart = strings.TrimPrefix(line, "Restart=")
		}
	}
	return &u
}

func scanEnabledSystemd() map[string]string {
	out := map[string]string{}
	wantsRoot := "/etc/systemd/system"
	entries, err := os.ReadDir(wantsRoot)
	if err != nil {
		return out
	}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".wants") {
			continue
		}
		wantedBy := strings.TrimSuffix(e.Name(), ".wants")
		dir := filepath.Join(wantsRoot, e.Name())
		links, _ := os.ReadDir(dir)
		for _, l := range links {
			if strings.HasSuffix(l.Name(), ".service") {
				out[l.Name()] = wantedBy
			}
		}
	}
	return out
}

// ─── systemd timers ───
func collectSystemdTimers() ([]SystemdTimer, error) {
	var out []SystemdTimer
	seen := map[string]struct{}{}
	for _, dir := range systemdUnitDirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			name := e.Name()
			if !strings.HasSuffix(name, ".timer") {
				continue
			}
			if _, ok := seen[name]; ok {
				continue
			}
			seen[name] = struct{}{}
			t := parseSystemdTimer(filepath.Join(dir, name))
			if t != nil {
				out = append(out, *t)
			}
		}
	}
	return out, nil
}

func parseSystemdTimer(path string) *SystemdTimer {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	t := SystemdTimer{Path: path}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch {
		case strings.HasPrefix(line, "OnCalendar="):
			t.OnCal = strings.TrimPrefix(line, "OnCalendar=")
		case strings.HasPrefix(line, "OnBootSec="):
			t.OnBoot = strings.TrimPrefix(line, "OnBootSec=")
		case strings.HasPrefix(line, "OnActiveSec="):
			t.OnActive = strings.TrimPrefix(line, "OnActiveSec=")
		case strings.HasPrefix(line, "Unit="):
			t.Unit = strings.TrimPrefix(line, "Unit=")
		}
	}
	return &t
}

// ─── cron ───
func collectCrontabs() ([]CronEntry, error) {
	var out []CronEntry
	// /etc/crontab
	if lines, err := readNonCommentLines("/etc/crontab"); err == nil {
		for _, l := range lines {
			out = append(out, CronEntry{Source: "/etc/crontab", Line: l})
		}
	}
	// /etc/cron.d/* (单独文件含调度)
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
	// /etc/cron.{hourly,daily,weekly,monthly}/* (脚本本身, 列文件名)
	for _, sub := range []string{"hourly", "daily", "weekly", "monthly"} {
		dir := "/etc/cron." + sub
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			out = append(out, CronEntry{Source: dir, Line: "[" + sub + "] " + e.Name()})
		}
	}
	// 各用户 crontab: /var/spool/cron/ 与 /var/spool/cron/crontabs/
	for _, root := range []string{"/var/spool/cron", "/var/spool/cron/crontabs"} {
		entries, err := os.ReadDir(root)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			user := e.Name()
			lines, err := readNonCommentLines(filepath.Join(root, user))
			if err != nil {
				continue
			}
			for _, l := range lines {
				out = append(out, CronEntry{Source: "user:" + user, Line: l})
			}
		}
	}
	return out, nil
}

// ─── shell profiles ───
func collectShellProfiles() ([]ProfileFile, error) {
	var out []ProfileFile
	// 系统级
	systemPaths := []string{
		"/etc/profile",
		"/etc/bash.bashrc",
		"/etc/bashrc",
		"/etc/zsh/zshrc",
		"/etc/zsh/zshenv",
	}
	for _, p := range systemPaths {
		if pf := snapProfile(p, ""); pf != nil {
			out = append(out, *pf)
		}
	}
	// /etc/profile.d/*.sh
	if entries, err := os.ReadDir("/etc/profile.d"); err == nil {
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			out = append(out, *snapProfile(filepath.Join("/etc/profile.d", e.Name()), ""))
		}
	}
	// 用户级 (枚举 /etc/passwd 拿 HOME)
	for _, u := range readPasswd() {
		if u.home == "" {
			continue
		}
		for _, f := range []string{".bashrc", ".bash_profile", ".bash_logout", ".profile", ".zshrc", ".zshenv"} {
			p := filepath.Join(u.home, f)
			if pf := snapProfile(p, u.name); pf != nil {
				out = append(out, *pf)
			}
		}
	}
	return out, nil
}

func snapProfile(path, owner string) *ProfileFile {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil
	}
	pf := &ProfileFile{Path: path, Owner: owner}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		pf.MtimeNs = st.Mtim.Nano()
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
	// 重读做 hash; 取证用, 不优化
	f.Seek(0, 0)
	io.Copy(h, f)
	pf.SHA256 = hex.EncodeToString(h.Sum(nil))
	return pf
}

// ─── SSH ───
func collectSSHKeys() ([]SSHKey, error) {
	var out []SSHKey
	for _, u := range readPasswd() {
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
			mt = st.Mtim.Nano()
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

func parseSSHDConfig(path string) *SSHDConfig {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	c := &SSHDConfig{Path: path}
	if fi, err := f.Stat(); err == nil {
		if st, ok := fi.Sys().(*syscall.Stat_t); ok {
			c.MtimeNs = st.Mtim.Nano()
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

// ─── udev ───
var udevDirs = []string{"/etc/udev/rules.d", "/usr/lib/udev/rules.d", "/lib/udev/rules.d"}

func collectUdevRules() ([]UdevRule, error) {
	var out []UdevRule
	for _, dir := range udevDirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".rules") {
				continue
			}
			p := filepath.Join(dir, e.Name())
			fi, err := os.Lstat(p)
			if err != nil {
				continue
			}
			u := UdevRule{Path: p}
			if st, ok := fi.Sys().(*syscall.Stat_t); ok {
				u.MtimeNs = st.Mtim.Nano()
			}
			data, err := os.ReadFile(p)
			if err == nil {
				if len(data) > 512 {
					u.Snippet = string(data[:512])
				} else {
					u.Snippet = string(data)
				}
			}
			out = append(out, u)
		}
	}
	return out, nil
}

// ─── utils ───
type passwdEntry struct {
	name string
	uid  uint32
	home string
	shell string
}

func readPasswd() []passwdEntry {
	var out []passwdEntry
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
		uid, _ := strconv.ParseUint(fs[2], 10, 32)
		out = append(out, passwdEntry{
			name:  fs[0],
			uid:   uint32(uid),
			home:  fs[5],
			shell: fs[6],
		})
	}
	return out
}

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
