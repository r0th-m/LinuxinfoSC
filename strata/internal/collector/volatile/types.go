// Package volatile — 采集器 L2 易失态采集 (RFC3227: 最先跑)
// 核心理念(来自 LinIR): 直读 /proc 与 /sys, 不调外部命令
// 输出: 一份 Snapshot, 以 JSON 落进证据包
package volatile

// Snapshot — L2 全量易失态快照, 一次 collect 一份
type Snapshot struct {
	Host        string          `json:"host"`
	BootIDPath  string          `json:"boot_id_path,omitempty"`
	BootID      string          `json:"boot_id,omitempty"`
	KernelTaint string          `json:"kernel_taint,omitempty"`
	StartedUTC  string          `json:"started_utc"`
	EndedUTC    string          `json:"ended_utc"`
	Processes   []Process       `json:"processes"`
	Connections []Connection    `json:"connections"`
	Persistence PersistenceData `json:"persistence"`
	Triggerable []TriggerItem   `json:"triggerable"`
	Errors      []string        `json:"errors,omitempty"`
}

// Process — 单个进程的全部易失态字段 (LinIR 风格)
type Process struct {
	PID       int               `json:"pid"`
	PPID      int               `json:"ppid"`
	UID       uint32            `json:"uid"`
	GID       uint32            `json:"gid"`
	LoginUID  int64             `json:"login_uid"` // /proc/<pid>/loginuid; -1=未设置(内核哨兵 2^32-1 已归一, 见 normalizeLoginUID)
	Comm      string            `json:"comm"`
	State     string            `json:"state"`
	StartTime uint64            `json:"start_time"` // jiffies since boot
	Cmdline   []string          `json:"cmdline"`
	Exe       string            `json:"exe,omitempty"`
	ExeDel    bool              `json:"exe_deleted,omitempty"` // exe 已删除 (内存中仍在跑)
	Cwd       string            `json:"cwd,omitempty"`
	Root      string            `json:"root,omitempty"`
	NS        map[string]string `json:"ns,omitempty"`     // pid/net/mnt/user/uts/ipc/cgroup
	Env       map[string]string `json:"env,omitempty"`    // 仅采可疑变量, 见 §process_env_keys
	OpenFDs   int               `json:"open_fds,omitempty"`
	MapsLib   []string          `json:"maps_lib,omitempty"` // /tmp/* 或 /dev/shm/* 的可执行映射
	Err       string            `json:"err,omitempty"`
}

// Connection — 单个网络连接 (4/6, tcp/udp/raw/unix)
type Connection struct {
	Proto      string `json:"proto"`         // tcp/tcp6/udp/udp6/raw/raw6/unix
	LocalAddr  string `json:"local_addr"`
	LocalPort  int    `json:"local_port"`
	RemoteAddr string `json:"remote_addr,omitempty"`
	RemotePort int    `json:"remote_port,omitempty"`
	State      string `json:"state"`         // LISTEN/ESTABLISHED/...
	UID        uint32 `json:"uid"`
	Inode      uint64 `json:"inode"`
	PID        int    `json:"pid,omitempty"` // 经 inode 反查
	Comm       string `json:"comm,omitempty"`
	Exe        string `json:"exe,omitempty"`
	UnixPath   string `json:"unix_path,omitempty"`
	// M7.2.3 扩字段 (tcp/udp 才有; unix=0)
	TxQueue uint32 `json:"tx_queue,omitempty"` // 待发字节
	RxQueue uint32 `json:"rx_queue,omitempty"` // 待收字节
	Retrans uint32 `json:"retrans,omitempty"`  // tcp 重传次数
}

// PersistenceData — 持久化项分类聚合
type PersistenceData struct {
	SystemdUnits   []SystemdUnit  `json:"systemd_units,omitempty"`
	Crontabs       []CronEntry    `json:"crontabs,omitempty"`
	ShellProfiles  []ProfileFile  `json:"shell_profiles,omitempty"`
	SSHKeys        []SSHKey       `json:"ssh_keys,omitempty"`
	SSHDConfig     *SSHDConfig    `json:"sshd_config,omitempty"`
	LdSoPreload    string         `json:"ld_so_preload,omitempty"` // /etc/ld.so.preload 内容
	RcLocal        string         `json:"rc_local,omitempty"`       // /etc/rc.local 内容
	UdevRules      []UdevRule     `json:"udev_rules,omitempty"`
	SystemdTimers  []SystemdTimer `json:"systemd_timers,omitempty"`
}

type SystemdUnit struct {
	Path        string `json:"path"`
	Name        string `json:"name"`
	State       string `json:"state,omitempty"` // enabled/static/...
	ExecStart   string `json:"exec_start,omitempty"`
	User        string `json:"user,omitempty"`
	Restart     string `json:"restart,omitempty"`
	WantedBy    string `json:"wanted_by,omitempty"`
	MtimeNs     int64  `json:"mtime_ns,omitempty"`
}

type CronEntry struct {
	Source string `json:"source"` // /etc/crontab / /etc/cron.d/xxx / user:foo
	Line   string `json:"line"`
}

type ProfileFile struct {
	Path    string `json:"path"`
	Owner   string `json:"owner,omitempty"`
	MtimeNs int64  `json:"mtime_ns"`
	SHA256  string `json:"sha256,omitempty"`
	Snippet string `json:"snippet,omitempty"` // 头 512 字节
}

type SSHKey struct {
	User    string `json:"user"`
	Path    string `json:"path"`
	Line    string `json:"line"`           // 完整公钥行 (含 options/type/key/comment)
	MtimeNs int64  `json:"mtime_ns"`
}

type SSHDConfig struct {
	Path                 string   `json:"path"`
	PermitRootLogin      string   `json:"permit_root_login,omitempty"`
	PasswordAuth         string   `json:"password_auth,omitempty"`
	PubkeyAuth           string   `json:"pubkey_auth,omitempty"`
	AuthorizedKeysFile   string   `json:"authorized_keys_file,omitempty"`
	ForceCommand         string   `json:"force_command,omitempty"`
	OtherNonDefault      []string `json:"other_non_default,omitempty"`
	MtimeNs              int64    `json:"mtime_ns"`
}

type UdevRule struct {
	Path    string `json:"path"`
	MtimeNs int64  `json:"mtime_ns"`
	Snippet string `json:"snippet,omitempty"`
}

type SystemdTimer struct {
	Path     string `json:"path"`
	OnCal    string `json:"on_calendar,omitempty"`
	OnBoot   string `json:"on_boot_sec,omitempty"`
	OnActive string `json:"on_active_sec,omitempty"`
	Unit     string `json:"unit,omitempty"`
}

// TriggerItem — 可触发态 (LinIR 独特视角): 现在没运行, 未来会跑
type TriggerItem struct {
	Kind     string `json:"kind"`     // systemd-enabled / systemd-timer / restart-always / ssh-forced-command
	Source   string `json:"source"`
	Detail   string `json:"detail"`
	Why      string `json:"why"`      // 为什么会触发(简短)
}

// 进程 env 白名单: 只采集这些 key, 避免拉满凭据/隐私
var ProcessEnvKeys = []string{
	"LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT",
	"PROMPT_COMMAND", "PS1",
	"HISTFILE", "HISTSIZE", "HISTCONTROL",
	"PATH", "SHELL", "USER",
	"DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH",
	"PYTHONPATH", "PERL5LIB", "RUBYLIB", "NODE_PATH",
}

// LoginUIDUnset — 内核 AUDIT_LOGINUID_UNSET 哨兵: 老内核把 (uid_t)-1 按无符号
// 打印为 4294967295 (2^32-1), 与 "4294967295 这个真实 UID" 无法区分也无妨 ——
// 内核常量层面它就是 "未设置"。归一为 -1, 让下游规则只认一种形态。
const LoginUIDUnset = 4294967295

// normalizeLoginUID — loginuid 哨兵归一 (无 build tag, 供采集端与测试共用)
func normalizeLoginUID(v int64) int64 {
	if v == LoginUIDUnset {
		return -1
	}
	return v
}
