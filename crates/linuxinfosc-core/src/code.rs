pub mod exit {
    pub const OK: i32 = 0;
    pub const PARTIAL: i32 = 1;
    pub const FATAL: i32 = 2;
    pub const ABORTED: i32 = 3;
    pub const CONFIG: i32 = 4;
    pub const ARCHIVE: i32 = 5;
}

pub mod reason {
    pub const PRIVILEGE: &str = "PRIVILEGE";
    pub const LSM_DENIED: &str = "LSM_DENIED";
    pub const CAP_MISSING: &str = "CAP_MISSING";
    pub const FILESYSTEM: &str = "FILESYSTEM";
    pub const CONFIG: &str = "CONFIG";
    pub const PACKAGE: &str = "PACKAGE";
    pub const NETLINK: &str = "NETLINK";
    pub const BPF: &str = "BPF";
    pub const AUDIT: &str = "AUDIT";
    pub const TIMEOUT: &str = "TIMEOUT";
    pub const CANCELLED: &str = "CANCELLED";
    pub const DISK_LOW: &str = "DISK_LOW";
    pub const DISK_FULL: &str = "DISK_FULL";
    pub const OUTPUT: &str = "OUTPUT";
    pub const SCHEMA: &str = "SCHEMA";
    pub const SOURCE_CHANGED: &str = "SOURCE_CHANGED";
    pub const LOG_BUDGET: &str = "LOG_BUDGET";
    pub const SIZE_CAP: &str = "SIZE_CAP";
    pub const EMPTY_OUTPUT: &str = "EMPTY_OUTPUT";
    pub const UNSUPPORTED: &str = "UNSUPPORTED";
    pub const WORKER_CRASH: &str = "WORKER_CRASH";
    pub const ARCHIVE_ERROR: &str = "ARCHIVE_ERROR";
    pub const NOT_APPLICABLE: &str = "NOT_APPLICABLE";
    pub const FILE_ABSENT: &str = "FILE_ABSENT";
    pub const UNKNOWN: &str = "UNKNOWN";
}
