package accounts

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"strata/internal/collector/chainlog"
)

// 本文件是纯文本解析层, 与平台无关 → 可在任意平台用 fixture 测试。
// 设计原则 (呼应 CatScale 留证哲学): 采全量、不做任何"可疑性"过滤;
// 异常判定全部留给 verdict 检测层, 采集层不带偏见、不为个案刻答案。

// knownKeyTypes — authorized_keys 行里合法的密钥类型 (用于切分 options/key/comment)
var knownKeyTypes = map[string]bool{
	"ssh-rsa": true, "ssh-dss": true, "ssh-ed25519": true,
	"ecdsa-sha2-nistp256": true, "ecdsa-sha2-nistp384": true, "ecdsa-sha2-nistp521": true,
	"sk-ssh-ed25519@openssh.com":         true,
	"sk-ecdsa-sha2-nistp256@openssh.com": true,
}

// CollectFrom — 从 baseDir 为根采集认证面全量数据 (baseDir="/" 为真实系统)。
// 注入 baseDir 让测试喂 fixture, 不碰真实 /etc。单点失败累积到 Errors 不中断。
func CollectFrom(baseDir string) *Report {
	r := &Report{}

	// passwd — 全量账号
	if data, err := os.ReadFile(filepath.Join(baseDir, "etc/passwd")); err != nil {
		r.Errors = append(r.Errors, "读 /etc/passwd: "+err.Error())
	} else {
		r.Accounts = parsePasswd(string(data))
	}

	// shadow — 密码状态 (需 root; 读不了则降级标注, 不报错)
	if data, err := os.ReadFile(filepath.Join(baseDir, "etc/shadow")); err == nil {
		r.ShadowReadable = true
		mergeShadow(r.Accounts, parseShadow(string(data)))
	} else {
		r.ShadowReadable = false
		// 显式留痕: 此前静默, 分析端无法区分"无空密码"与"根本没采到 shadow"
		chainlog.Note("accounts.shadow", "ACCOUNTS", chainlog.Miss,
			"/etc/shadow 不可读 (通常非 root), 密码状态降级 unknown — 空密码/过期判定失效")
		for i := range r.Accounts {
			r.Accounts[i].PasswdState = PasswdUnknown
		}
	}

	// group — 组成员
	if data, err := os.ReadFile(filepath.Join(baseDir, "etc/group")); err != nil {
		r.Errors = append(r.Errors, "读 /etc/group: "+err.Error())
	} else {
		r.Groups = parseGroup(string(data))
	}

	// sudoers + sudoers.d/*
	r.Sudoers = collectSudoers(baseDir, r)

	// authorized_keys — 各账号 home (含 /root)
	r.AuthKeys = collectAuthKeys(baseDir, r.Accounts, r)

	return r
}

// parsePasswd — name:passwd:uid:gid:gecos:home:shell
func parsePasswd(data string) []Account {
	var out []Account
	for _, line := range strings.Split(data, "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(line, ":")
		if len(f) < 7 {
			continue // 字段不足, 跳过 (容错; 真实 passwd 必为 7 段)
		}
		out = append(out, Account{
			Name:        f[0],
			UID:         atou32(f[2]),
			GID:         atou32(f[3]),
			Gecos:       f[4],
			Home:        f[5],
			Shell:       f[6],
			PasswdState: PasswdUnknown, // 待 shadow 合并; 无 shadow 时保持 unknown
		})
	}
	return out
}

type shadowInfo struct {
	state   string
	lastChg int
	expire  int
}

// parseShadow — name:hash:lastchg:min:max:warn:inactive:expire:...
func parseShadow(data string) map[string]shadowInfo {
	m := map[string]shadowInfo{}
	for _, line := range strings.Split(data, "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(line, ":")
		if len(f) < 2 {
			continue
		}
		info := shadowInfo{state: passwdState(f[1])}
		if len(f) > 2 {
			info.lastChg = atoiSafe(f[2])
		}
		if len(f) > 7 {
			info.expire = atoiSafe(f[7])
		}
		m[f[0]] = info
	}
	return m
}

// passwdState — 解析 shadow 第 2 字段为密码状态
func passwdState(hash string) string {
	switch {
	case hash == "":
		return PasswdEmpty
	case hash == "!!":
		return PasswdNoLogin
	case strings.HasPrefix(hash, "!"), strings.HasPrefix(hash, "*"):
		return PasswdLocked
	default:
		return PasswdSet
	}
}

func mergeShadow(accts []Account, sh map[string]shadowInfo) {
	for i := range accts {
		if info, ok := sh[accts[i].Name]; ok {
			accts[i].PasswdState = info.state
			accts[i].LastChgDays = info.lastChg
			accts[i].ExpireDays = info.expire
		} else {
			accts[i].PasswdState = PasswdUnknown
		}
	}
}

// parseGroup — name:passwd:gid:member1,member2,...
func parseGroup(data string) []Group {
	var out []Group
	for _, line := range strings.Split(data, "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(line, ":")
		if len(f) < 3 {
			continue
		}
		g := Group{Name: f[0], GID: atou32(f[2])}
		if len(f) >= 4 && f[3] != "" {
			for _, m := range strings.Split(f[3], ",") {
				if m = strings.TrimSpace(m); m != "" {
					g.Members = append(g.Members, m)
				}
			}
		}
		out = append(out, g)
	}
	return out
}

// collectSudoers — /etc/sudoers + /etc/sudoers.d/* 全部授权行 (保留原文)
func collectSudoers(baseDir string, r *Report) []SudoRule {
	var out []SudoRule
	main := filepath.Join(baseDir, "etc/sudoers")
	if data, err := os.ReadFile(main); err == nil {
		out = append(out, parseSudoers(string(data), "/etc/sudoers")...)
	} else if os.IsPermission(err) {
		// 权限不足 (非 root) 是预期降级, 不记 error; 与 shadow 处理一致 — 但要显式留痕
		chainlog.Note("accounts.sudoers", "ACCOUNTS", chainlog.Miss,
			"/etc/sudoers 权限不足不可读 (通常非 root), sudo 授权面缺失")
	} else if !os.IsNotExist(err) {
		r.Errors = append(r.Errors, "读 /etc/sudoers: "+err.Error())
	}

	dir := filepath.Join(baseDir, "etc/sudoers.d")
	entries, err := os.ReadDir(dir)
	if err == nil {
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			if !e.IsDir() && !strings.HasPrefix(e.Name(), ".") {
				names = append(names, e.Name())
			}
		}
		sort.Strings(names)
		for _, n := range names {
			if data, err := os.ReadFile(filepath.Join(dir, n)); err == nil {
				out = append(out, parseSudoers(string(data), "/etc/sudoers.d/"+n)...)
			}
		}
	}
	return out
}

// parseSudoers — 抽取授权行 (含 '=' 的非 Defaults 行), 记 subject 与 NOPASSWD
func parseSudoers(data, source string) []SudoRule {
	var out []SudoRule
	for _, raw := range strings.Split(data, "\n") {
		line := strings.TrimSpace(strings.TrimRight(raw, "\r"))
		if line == "" || strings.HasPrefix(line, "#") { // # 注释 / #include* 指令都跳过 (不解析嵌套)
			continue
		}
		if strings.HasPrefix(line, "Defaults") {
			continue
		}
		if !strings.Contains(line, "=") {
			continue // 别名定义 (User_Alias 等) 暂不展开
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		out = append(out, SudoRule{
			Source:   source,
			Raw:      line,
			Subject:  fields[0],
			NoPasswd: strings.Contains(strings.ToUpper(line), "NOPASSWD"),
		})
	}
	return out
}

// collectAuthKeys — 各账号 home 下 ~/.ssh/authorized_keys (+ authorized_keys2)
func collectAuthKeys(baseDir string, accts []Account, r *Report) []AuthKey {
	var out []AuthKey
	seen := map[string]bool{}
	for _, a := range accts {
		if a.Home == "" {
			continue
		}
		for _, fn := range []string{"authorized_keys", "authorized_keys2"} {
			p := filepath.Join(baseDir, a.Home, ".ssh", fn)
			if seen[p] {
				continue
			}
			seen[p] = true
			data, err := os.ReadFile(p)
			if err != nil {
				continue // 不存在/无权读都静默 (普通账号无 key 是常态)
			}
			rel := filepath.Join(a.Home, ".ssh", fn)
			out = append(out, parseAuthorizedKeys(string(data), a.Name, rel)...)
		}
	}
	return out
}

// parseAuthorizedKeys — [options] keytype base64 [comment] 逐行
func parseAuthorizedKeys(data, account, path string) []AuthKey {
	var out []AuthKey
	for _, line := range strings.Split(data, "\n") {
		line = strings.TrimSpace(strings.TrimRight(line, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		toks := strings.Fields(line)
		// 找第一个已知 keytype 的位置; 之前是 options, 之后是 key blob + comment
		ki := -1
		for i, t := range toks {
			if knownKeyTypes[t] {
				ki = i
				break
			}
		}
		if ki < 0 || ki+1 >= len(toks) {
			continue // 不含可识别 keytype, 跳过 (容错)
		}
		k := AuthKey{
			Account: account,
			Path:    path,
			KeyType: toks[ki],
			Options: strings.Join(toks[:ki], " "),
		}
		blob := toks[ki+1]
		if ki+2 < len(toks) {
			k.Comment = strings.Join(toks[ki+2:], " ")
		}
		k.Fingerprint = keyFingerprint(blob)
		out = append(out, k)
	}
	return out
}

// keyFingerprint — SHA256:<hex> of the base64-decoded key blob
func keyFingerprint(b64 string) string {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return "SHA256:" + hex.EncodeToString(sum[:])
}

func atou32(s string) uint32 {
	n, _ := strconv.ParseUint(strings.TrimSpace(s), 10, 32)
	return uint32(n)
}

func atoiSafe(s string) int {
	n, _ := strconv.Atoi(strings.TrimSpace(s))
	return n
}
