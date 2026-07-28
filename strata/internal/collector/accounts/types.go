// Package accounts — L2 账号 / 认证面采集 (P0-A)
//
// 取证意图 (见 docs/07 取证问题③「人·认证面」): 回答 Who ——
// 系统里有哪些账号、谁是 UID=0、谁能免密登录、谁能提权。攻击者站稳脚后最常做的
// 就是给自己留一个可登录的身份 (加 UID=0 账号 / 空密码 / 塞 sudo / 塞 authorized_keys),
// 这是"持久化"在认证面的体现, 也是溯源时锚定"用哪个账号活动"的依据。
//
// 采集源全部只读, 纯文件解析 (无 exec / 无 getent 外部命令), 跨发行版稳定:
//
//	/etc/passwd          全量账号
//	/etc/shadow          密码状态 (需 root, 不可读时降级标注)
//	/etc/group, gshadow  组成员 (sudo/wheel/docker)
//	/etc/sudoers(.d)     提权授权
//	~/.ssh/authorized_keys  免密登录公钥
package accounts

// PasswdState — shadow 第 2 字段解析出的密码状态
const (
	PasswdSet     = "set"          // 有正常哈希 ($id$...)
	PasswdEmpty   = "empty"        // 空串 → 可空密码登录 (高危)
	PasswdLocked  = "locked"       // ! 或 * 开头 / 纯 ! → 已锁定
	PasswdNoLogin = "nologin-hash" // !! → 从未设过密码
	PasswdUnknown = "unknown"      // shadow 不可读 (非 root) 或无对应行
)

// Report — accounts.json 顶层 (证据包 artefact, 进 manifest 计 SHA256)
type Report struct {
	Host           string     `json:"host"`
	StartedUTC     string     `json:"started_utc"`
	EndedUTC       string     `json:"ended_utc"`
	ShadowReadable bool       `json:"shadow_readable"` // false=非 root, 密码面字段为空
	Accounts       []Account  `json:"accounts"`
	Groups         []Group    `json:"groups"`
	Sudoers        []SudoRule `json:"sudoers"`
	AuthKeys       []AuthKey  `json:"auth_keys"`
	Errors         []string   `json:"errors,omitempty"` // 单点采集失败累积, 不中断
}

// Account — 一行 passwd, 关联对应 shadow 状态
type Account struct {
	Name  string `json:"name"`
	UID   uint32 `json:"uid"`
	GID   uint32 `json:"gid"`
	Gecos string `json:"gecos,omitempty"`
	Home  string `json:"home"`
	Shell string `json:"shell"`
	// 以下来自 shadow; ShadowReadable=false 时 PasswdState=PasswdUnknown, 其余为零值
	PasswdState string `json:"passwd_state,omitempty"`
	LastChgDays int    `json:"last_chg_days,omitempty"` // shadow 字段3: 距 1970-01-01 的天数, 0=未知/未采
	ExpireDays  int    `json:"expire_days,omitempty"`   // shadow 字段8: 账号过期天数, 0=未设
}

// Group — 一行 group (+ gshadow 管理员可后续合并)
type Group struct {
	Name    string   `json:"name"`
	GID     uint32   `json:"gid"`
	Members []string `json:"members,omitempty"`
}

// SudoRule — sudoers / sudoers.d 里一条授权 (保留原文以便追溯)
type SudoRule struct {
	Source   string `json:"source"`            // /etc/sudoers 或 /etc/sudoers.d/<name>
	Raw      string `json:"raw"`               // 原始行
	Subject  string `json:"subject,omitempty"` // 用户名 / %组 / 别名
	NoPasswd bool   `json:"nopasswd,omitempty"`
}

// AuthKey — 一条 authorized_keys
type AuthKey struct {
	Account     string `json:"account"`           // 属主用户名
	Path        string `json:"path"`              // ~/.ssh/authorized_keys
	KeyType     string `json:"key_type"`          // ssh-rsa / ssh-ed25519 / ecdsa-...
	Comment     string `json:"comment,omitempty"` // key 尾部注释 (常含 user@host)
	Fingerprint string `json:"fingerprint"`       // SHA256:... (对 key blob 求哈希)
	Options     string `json:"options,omitempty"` // 行首 command= / from= 等 (后门常用)
}
