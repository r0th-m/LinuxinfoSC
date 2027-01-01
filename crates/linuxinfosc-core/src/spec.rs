use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Profile {
    Quick,
    Standard,
    Strict,
    Lite,
    Custom,
}

impl Profile {
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "quick" => Some(Self::Quick),
            "standard" => Some(Self::Standard),
            "strict" => Some(Self::Strict),
            "lite" => Some(Self::Lite),
            "custom" => Some(Self::Custom),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Quick => "quick",
            Self::Standard => "standard",
            Self::Strict => "strict",
            Self::Lite => "lite",
            Self::Custom => "custom",
        }
    }

    pub fn default_zip(&self) -> bool {
        matches!(self, Self::Strict)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TimeoutClass {
    TS,
    TM,
    TL,
    TXL,
}

impl TimeoutClass {
    pub fn name(&self) -> &'static str {
        match self {
            Self::TS => "T-S",
            Self::TM => "T-M",
            Self::TL => "T-L",
            Self::TXL => "T-XL",
        }
    }

    pub fn default_ms(&self) -> u64 {
        match self {
            Self::TS => 30_000,
            Self::TM => 120_000,
            Self::TL => 600_000,
            Self::TXL => 1_800_000,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SensitivePolicy {
    MetadataOnly,
    Full,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LogsPolicy {
    Full,
    Budget,
    Inventory,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunOpts {
    pub profile: Profile,
    pub only: Vec<String>,
    pub skip: Vec<String>,
    pub out_dir: PathBuf,
    pub zip: bool,
    pub sensitive: SensitivePolicy,
    pub logs_policy: LogsPolicy,
    pub copy_logs: bool,
    pub no_atime: bool,
    pub hash_inline_limit_mb: u64,
    pub pid_scan_limit: u32,
    pub pid_scan_ms: u64,
    pub max_orphan_bytes: u64,
    pub max_deleted_single_bytes: u64,
    pub max_deleted_total_bytes: u64,
    pub max_cloud_dir_mb: u64,
    pub temp_policy: String,
    pub timeout_ms_override: Option<u64>,
    pub timeout_class_overrides: BTreeMap<String, u64>,
    pub on_timeout: String,
    pub ack_disk_low: bool,
    pub interactive: bool,
    pub isolate_all: bool,
    pub no_isolate: bool,
    pub offline_root: Option<PathBuf>,
    pub xdev: bool,
    pub raw_device: Option<PathBuf>,
    pub tool_version: String,
    #[serde(default = "default_imds_mode")]
    pub imds: String,
}

fn default_imds_mode() -> String {
    "auto".to_string()
}

impl Default for RunOpts {
    fn default() -> Self {
        Self {
            profile: Profile::Standard,
            only: Vec::new(),
            skip: Vec::new(),
            out_dir: PathBuf::from("./linuxinfosc-evidence"),
            zip: false,
            sensitive: SensitivePolicy::MetadataOnly,
            logs_policy: LogsPolicy::Budget,
            copy_logs: false,
            no_atime: true,
            hash_inline_limit_mb: 512,
            pid_scan_limit: 65_536,
            pid_scan_ms: 2_000,
            max_orphan_bytes: 100 * 1024 * 1024,
            max_deleted_single_bytes: 64 * 1024 * 1024,
            max_deleted_total_bytes: 512 * 1024 * 1024,
            max_cloud_dir_mb: 200,
            temp_policy: "top".to_string(),
            timeout_ms_override: None,
            timeout_class_overrides: BTreeMap::new(),
            on_timeout: "skip".to_string(),
            ack_disk_low: false,
            interactive: false,
            isolate_all: false,
            no_isolate: false,
            offline_root: None,
            xdev: true,
            raw_device: None,
            tool_version: "0.3.0".to_string(),
            imds: default_imds_mode(),
        }
    }
}

impl RunOpts {
    pub fn timeout_ms_for(&self, tc: TimeoutClass) -> u64 {
        if let Some(ms) = self.timeout_ms_override {
            return ms;
        }
        self.timeout_class_overrides.get(tc.name()).copied().unwrap_or_else(|| tc.default_ms())
    }
}

#[derive(Debug, Clone, Copy)]
pub struct CollectorSpec {
    pub id: &'static str,
    pub phase: u8,
    pub quick: bool,
    pub standard: bool,
    pub strict: bool,
    pub lite: bool,
    pub timeout_class: TimeoutClass,
    pub isolate: bool,
    pub skip_ok: bool,
}

impl CollectorSpec {
    pub fn enabled_by_profile(&self, p: Profile) -> bool {
        match p {
            Profile::Quick => self.quick,
            Profile::Standard => self.standard,
            Profile::Strict => self.strict,
            Profile::Lite => self.lite,
            Profile::Custom => false,
        }
    }

    pub fn selected(&self, opts: &RunOpts) -> bool {
        let only_hit = if !opts.only.is_empty() {
            opts.only.iter().any(|x| x == self.id)
        } else {
            self.enabled_by_profile(opts.profile)
        };
        if !only_hit {
            return false;
        }
        !opts.skip.iter().any(|s| s == self.id)
    }

    pub fn timeout_ms(&self, opts: &RunOpts) -> u64 {
        opts.timeout_ms_for(self.timeout_class)
    }
}

const fn spec(
    id: &'static str,
    phase: u8,
    q: bool,
    st: bool,
    sr: bool,
    li: bool,
    tc: TimeoutClass,
    isolate: bool,
) -> CollectorSpec {
    CollectorSpec { id, phase, quick: q, standard: st, strict: sr, lite: li, timeout_class: tc, isolate, skip_ok: true }
}

use TimeoutClass::{TL, TM, TS};

pub const SPECS: &[CollectorSpec] = &[
    // P1 (16)
    spec("volatile.system", 1, true, true, true, true, TS, false),
    spec("volatile.time_sync", 1, true, true, true, true, TS, false),
    spec("volatile.dmesg", 1, true, true, true, true, TS, false),
    spec("volatile.processes", 1, true, true, true, true, TM, false),
    spec("volatile.process_tree", 1, false, true, true, false, TM, false),
    spec("volatile.pid_hidden_check", 1, true, true, true, true, TS, false),
    spec("volatile.network_sockets", 1, true, true, true, true, TM, false),
    spec("volatile.network_config", 1, true, true, true, true, TS, false),
    spec("volatile.packet_sockets", 1, true, true, true, true, TS, false),
    spec("volatile.services", 1, true, true, true, true, TS, false),
    spec("volatile.login_sessions", 1, true, true, true, true, TS, false),
    spec("volatile.kernel_modules", 1, true, true, true, true, TM, false),
    spec("volatile.ebpf", 1, true, true, true, true, TS, false),
    spec("volatile.kernel_stacks", 1, false, true, true, false, TS, false),
    spec("volatile.audit", 1, true, true, true, true, TS, false),
    spec("volatile.firewall", 1, true, true, true, true, TS, false),
    // P2 (8)
    spec("config.sysctl", 2, true, true, true, true, TS, false),
    spec("config.security_policy", 2, true, true, true, true, TS, false),
    spec("config.pam", 2, true, true, true, true, TS, false),
    spec("config.ssh", 2, true, true, true, true, TS, false),
    spec("config.sudo", 2, true, true, true, true, TS, false),
    spec("config.accounts", 2, true, true, true, true, TM, false),
    spec("baseline.packages", 2, false, true, true, true, TM, true),
    spec("baseline.capabilities", 2, false, true, true, false, TL, true),
    // P3 (7)
    spec("logs.auditd", 3, false, true, true, true, TM, false),
    spec("logs.journal", 3, false, true, true, true, TM, true),
    spec("logs.syslog", 3, false, true, true, true, TM, false),
    spec("logs.pkg_history", 3, false, true, true, true, TM, false),
    spec("logs.login_raw", 3, false, true, true, true, TS, false),
    spec("logs.cloud_agents", 3, false, true, true, true, TM, false),
    spec("logs.sysstat", 3, false, false, true, false, TM, false),
    // P4 (2)
    spec("runtime.containers", 4, false, true, true, true, TM, false),
    spec("runtime.kubernetes", 4, false, true, true, true, TS, false),
    // P5 (6)
    spec("user.shell_history", 5, false, true, true, true, TM, false),
    spec("user.ssh_artifacts", 5, false, true, true, true, TM, false),
    spec("user.recent_docs", 5, false, true, true, false, TM, false),
    spec("user.browser", 5, false, true, true, false, TM, false),
    spec("user.remote_access", 5, false, false, true, false, TM, false),
    spec("sensitive.credentials", 5, false, false, true, false, TS, false),
    // P6 (9)
    spec("persistence.systemd", 6, true, true, true, true, TM, false),
    spec("persistence.cron_at", 6, true, true, true, true, TM, false),
    spec("persistence.init_openrc", 6, true, true, true, true, TS, false),
    spec("persistence.shell_xdg", 6, false, true, true, true, TM, false),
    spec("persistence.kernel_hooks", 6, true, true, true, true, TS, false),
    spec("persistence.dbus_polkit", 6, false, false, true, false, TM, false),
    spec("persistence.web", 6, false, false, true, false, TM, false),
    spec("fidelity.orphan_exe", 6, true, true, true, true, TM, false),
    spec("fidelity.deleted_open", 6, false, false, true, false, TM, true),
    // P7 (3)
    spec("inventory.volumes", 7, true, true, true, true, TS, false),
    spec("inventory.index", 7, false, true, true, false, TL, true),
    spec("inventory.kernel_meta", 7, true, true, true, true, TM, false),
    // Optional default-off (4)
    spec("config.full_etc", 2, false, false, false, false, TM, true),
    spec("filesystem.user_xattr", 7, false, false, false, false, TL, true),
    spec("filesystem.ext_raw", 7, false, false, false, false, TL, true),
    spec("inventory.recursive", 7, false, false, false, false, TL, true),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_55_specs_unique_and_counted() {
        assert_eq!(SPECS.len(), 55);
        let mut ids = std::collections::BTreeSet::new();
        for s in SPECS {
            assert!(ids.insert(s.id), "duplicate id {}", s.id);
        }
    }
}
