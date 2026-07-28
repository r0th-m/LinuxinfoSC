// Package loginhist — L2 登录历史采集 (P0-B)
//
// 取证意图 (见 docs/07 取证问题⑥「时间线·登录历史/日志」): 回答 When + Who ——
// 谁、什么时候、从哪个 IP 登录成功 / 爆破失败。这是溯源时间线的"人/服务层"锚点,
// 与文件层 MACB 时间线互补, 也与 P0-A 账号面交叉印证 (新账号何时被谁用过)。
//
// 采集源 (二进制 utmp 格式, 结构稳定跨发行版):
//
//	/var/log/wtmp   成功登录/登出/重启历史
//	/var/log/btmp   失败登录尝试 (爆破证据, 通常需 root)
//
// 纯字节解析, 不调 last/lastb 外部命令。
package loginhist

// Report — loginhist.json 顶层 (证据包 artefact)
type Report struct {
	Host         string       `json:"host"`
	StartedUTC   string       `json:"started_utc"`
	EndedUTC     string       `json:"ended_utc"`
	WtmpReadable bool         `json:"wtmp_readable"`
	BtmpReadable bool         `json:"btmp_readable"`   // 常需 root; false=未采
	Logins       []LoginEvent `json:"logins"`          // wtmp: 成功登录会话
	Failed       []LoginEvent `json:"failed"`          // btmp: 失败登录尝试
	Boots        []int64      `json:"boots,omitempty"` // wtmp: 系统重启时刻 (Unix ns)
	Errors       []string     `json:"errors,omitempty"`
}

// LoginEvent — 一条登录/失败记录 (源自 utmp record)
type LoginEvent struct {
	User   string `json:"user"`
	Line   string `json:"line,omitempty"` // tty/pts
	Host   string `json:"host,omitempty"` // 源主机名/IP (ut_host)
	IP     string `json:"ip,omitempty"`   // ut_addr_v6 解出的 IPv4 (冗余校验)
	PID    int    `json:"pid,omitempty"`
	TimeNs int64  `json:"time_ns"` // Unix ns
}
