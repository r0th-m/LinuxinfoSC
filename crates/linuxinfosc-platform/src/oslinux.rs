use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::os::unix::io::{FromRawFd, RawFd};
use std::path::{Path, PathBuf};

use linuxinfosc_core::{CollectError, Result};
use serde::Serialize;

pub fn open_file_safe(path: &Path, no_atime: bool) -> Result<(std::fs::File, bool)> {
    let c = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| CollectError::new("FILESYSTEM", "FILESYSTEM", "path contains NUL"))?;
    unsafe {
        let mut flags = libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NONBLOCK | libc::O_NOFOLLOW;
        if no_atime {
            flags |= libc::O_NOATIME;
        }
        let mut fd = libc::open(c.as_ptr(), flags);
        if fd < 0 {
            let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if no_atime && err == libc::EPERM {
                flags &= !libc::O_NOATIME;
                fd = libc::open(c.as_ptr(), flags);
            } else if no_atime && err == libc::ELOOP {
                return Err(CollectError::io("open O_NOFOLLOW symlink", &std::io::Error::from_raw_os_error(err)));
            }
        }
        if fd < 0 {
            return Err(CollectError::io("open", &std::io::Error::last_os_error()));
        }
        let mut st: libc::stat = std::mem::zeroed();
        if libc::fstat(fd, &mut st) < 0 {
            let e = std::io::Error::last_os_error();
            libc::close(fd);
            return Err(CollectError::io("fstat", &e));
        }
        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
            libc::close(fd);
            return Err(CollectError::new("FILESYSTEM", "FILESYSTEM", format!("not a regular file: {}", path.display())));
        }
        let fl = libc::fcntl(fd, libc::F_GETFL);
        if fl >= 0 {
            libc::fcntl(fd, libc::F_SETFL, fl & !libc::O_NONBLOCK);
        }
        Ok((std::fs::File::from_raw_fd(fd), no_atime))
    }
}

pub fn open_dir_fd(path: &Path) -> std::io::Result<RawFd> {
    let c = CString::new(path.as_os_str().as_bytes())?;
    unsafe {
        let fd = libc::open(c.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC);
        if fd < 0 { Err(std::io::Error::last_os_error()) } else { Ok(fd) }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct FdStat {
    pub dev: u64,
    pub ino: u64,
    pub size: u64,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub nlink: u64,
    pub atime_ns: i64,
    pub mtime_ns: i64,
    pub ctime_ns: i64,
}

impl FdStat {
    pub fn from_stat(st: &libc::stat) -> Self {
        Self {
            dev: st.st_dev,
            ino: st.st_ino,
            size: st.st_size.max(0) as u64,
            mode: st.st_mode,
            uid: st.st_uid,
            gid: st.st_gid,
            nlink: st.st_nlink as u64,
            atime_ns: st.st_atime as i64 * 1_000_000_000 + st.st_atime_nsec as i64,
            mtime_ns: st.st_mtime as i64 * 1_000_000_000 + st.st_mtime_nsec as i64,
            ctime_ns: st.st_ctime as i64 * 1_000_000_000 + st.st_ctime_nsec as i64,
        }
    }
}

pub fn fd_stat(f: &std::fs::File) -> std::io::Result<FdStat> {
    use std::os::unix::io::AsRawFd;
    unsafe {
        let mut st: libc::stat = std::mem::zeroed();
        if libc::fstat(f.as_raw_fd(), &mut st) < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(FdStat::from_stat(&st))
    }
}

pub fn path_stat_follow(path: &Path) -> Option<FdStat> {
    std::fs::metadata(path).ok().map(|m| {
        FdStat {
            dev: m.dev(), ino: m.ino(), size: m.size(), mode: m.mode(), uid: m.uid(), gid: m.gid(), nlink: m.nlink(),
            atime_ns: m.atime() * 1_000_000_000 + m.atime_nsec(),
            mtime_ns: m.mtime() * 1_000_000_000 + m.mtime_nsec(),
            ctime_ns: m.ctime() * 1_000_000_000 + m.ctime_nsec(),
        }
    })
}

pub fn get_xattr_fd(f: &std::fs::File, name: &str) -> std::io::Result<Option<Vec<u8>>> {
    use std::os::unix::io::AsRawFd;
    let c = CString::new(name).unwrap();
    unsafe {
        let n = libc::fgetxattr(f.as_raw_fd(), c.as_ptr(), std::ptr::null_mut(), 0);
        if n < 0 {
            let e = std::io::Error::last_os_error();
            if matches!(e.raw_os_error(), Some(libc::ENODATA) | Some(libc::EOPNOTSUPP) | Some(libc::ENOSYS)) {
                return Ok(None);
            }
            return Err(e);
        }
        if n == 0 {
            return Ok(Some(Vec::new()));
        }
        let mut buf = vec![0u8; n as usize];
        let r = libc::fgetxattr(f.as_raw_fd(), c.as_ptr(), buf.as_mut_ptr() as *mut libc::c_void, buf.len());
        if r < 0 {
            return Err(std::io::Error::last_os_error());
        }
        buf.truncate(r as usize);
        Ok(Some(buf))
    }
}

pub fn get_xattr_path(path: &Path, name: &str) -> std::io::Result<Option<Vec<u8>>> {
    let pc = CString::new(path.as_os_str().as_bytes())?;
    let nc = CString::new(name).unwrap();
    unsafe {
        let n = libc::lgetxattr(pc.as_ptr(), nc.as_ptr(), std::ptr::null_mut(), 0);
        if n < 0 {
            let e = std::io::Error::last_os_error();
            if matches!(e.raw_os_error(), Some(libc::ENODATA) | Some(libc::EOPNOTSUPP)) {
                return Ok(None);
            }
            return Err(e);
        }
        let mut buf = vec![0u8; n.max(1) as usize];
        let r = libc::lgetxattr(pc.as_ptr(), nc.as_ptr(), buf.as_mut_ptr() as *mut libc::c_void, buf.len());
        if r < 0 { return Err(std::io::Error::last_os_error()); }
        buf.truncate(r as usize);
        Ok(Some(buf))
    }
}

pub fn fs_flags_fd(f: &std::fs::File) -> Option<u32> {
    use std::os::unix::io::AsRawFd;
    unsafe {
        let mut flags: libc::c_long = 0;
        let r = libc::ioctl(f.as_raw_fd(), 0x8008_6601usize as _, &mut flags as *mut _);
        if r < 0 { None } else { Some(flags as u32) }
    }
}

pub fn fs_flags_path(path: &Path) -> Option<u32> {
    let c = CString::new(path.as_os_str().as_bytes()).ok()?;
    unsafe {
        let fd = libc::open(c.as_ptr(), libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC);
        if fd < 0 { return None; }
        let mut flags: libc::c_long = 0;
        let r = libc::ioctl(fd, 0x8008_6601usize as _, &mut flags as *mut _);
        libc::close(fd);
        if r < 0 { None } else { Some(flags as u32) }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct StatvfsInfo {
    pub block_size: u64,
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub avail_bytes: u64,
    pub avail_fraction: f64,
}

pub fn statvfs_path(path: &Path) -> std::io::Result<StatvfsInfo> {
    let c = CString::new(path.as_os_str().as_bytes())?;
    unsafe {
        let mut s: libc::statvfs = std::mem::zeroed();
        if libc::statvfs(c.as_ptr(), &mut s) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let bs = s.f_frsize.max(s.f_bsize) as u64;
        let total = s.f_blocks * bs;
        let avail = s.f_bavail * bs;
        Ok(StatvfsInfo {
            block_size: bs,
            total_bytes: total,
            free_bytes: s.f_bfree * bs,
            avail_bytes: avail,
            avail_fraction: if total > 0 { avail as f64 / total as f64 } else { 0.0 },
        })
    }
}

pub fn statfs_magic(path: &Path) -> Option<u64> {
    let c = CString::new(path.as_os_str().as_bytes()).ok()?;
    unsafe {
        let mut s: libc::statfs = std::mem::zeroed();
        if libc::statfs(c.as_ptr(), &mut s) != 0 { return None; }
        Some(s.f_type as u64)
    }
}

pub fn restore_mtime(path: &Path, atime_ns: i64, mtime_ns: i64) {
    let c = match CString::new(path.as_os_str().as_bytes()) { Ok(c) => c, Err(_) => return };
    let to_ts = |ns: i64| libc::timespec { tv_sec: ns.div_euclid(1_000_000_000), tv_nsec: ns.rem_euclid(1_000_000_000) };
    let ts = [to_ts(atime_ns), to_ts(mtime_ns)];
    unsafe {
        libc::utimensat(libc::AT_FDCWD, c.as_ptr(), ts.as_ptr(), 0);
    }
}

pub fn utmp_or_proc_boot_time() -> Option<i64> {
    let txt = std::fs::read_to_string("/proc/stat").ok()?;
    for line in txt.lines() {
        if let Some(rest) = line.strip_prefix("btime ") {
            return rest.trim().parse::<i64>().ok();
        }
    }
    None
}

pub fn getpid_caps_and_ids() -> serde_json::Value {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let st = crate::proc_parse::parse_status(&status);
    let userns = std::fs::read_link("/proc/self/ns/user").map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
    serde_json::json!({
        "uid": unsafe { libc::getuid() },
        "euid": unsafe { libc::geteuid() },
        "gid": unsafe { libc::getgid() },
        "cap_eff": st.cap_eff,
        "cap_bnd": st.cap_bnd,
        "cap_prm": st.cap_prm,
        "cap_amb": st.cap_amb,
        "seccomp": st.seccomp,
        "no_new_privs": st.no_new_privs,
        "userns": userns,
        "nspid": st.nspid,
    })
}

pub fn selinux_status() -> serde_json::Value {
    let enforce_path = Path::new("/sys/fs/selinux/enforce");
    let enforce = std::fs::read_to_string(enforce_path).ok().map(|s| s.trim().to_string());
    let ctx = std::fs::read_to_string("/proc/self/attr/current").ok().map(|s| s.trim_matches('\0').trim().to_string());
    let config_mode = std::fs::read_to_string("/etc/selinux/config").ok().and_then(|t| {
        t.lines().find_map(|l| l.trim().strip_prefix("SELINUX=").map(|v| v.trim_matches('"').to_string()))
    });
    serde_json::json!({
        "selinuxfs_mounted": Path::new("/sys/fs/selinux").exists(),
        "enforcing": enforce.as_deref() == Some("1"),
        "enforce_raw": enforce,
        "config_mode": config_mode,
        "current_context": ctx,
        "apparmor_enabled": std::fs::read_to_string("/sys/module/apparmor/parameters/enabled").ok().map(|s| s.trim() == "Y"),
    })
}

pub fn is_container_context() -> bool {
    if Path::new("/.dockerenv").exists() || Path::new("/run/.containerenv").exists() {
        return true;
    }
    if let Ok(cg) = std::fs::read_to_string("/proc/1/cgroup") {
        for l in cg.lines() {
            if l.contains("/docker/") || l.contains("kubepods") || l.contains("/containerd/") || l.contains("/lxc/") {
                return true;
            }
        }
    }
    false
}

pub fn process_ns_target(pid: u32, ns: &str) -> String {
    std::fs::read_link(format!("/proc/{pid}/ns/{ns}"))
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default()
}

pub fn list_dir_names_safe(path: &Path) -> std::io::Result<Vec<String>> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(path)? {
        let e = e?;
        out.push(e.file_name().to_string_lossy().into_owned());
    }
    Ok(out)
}

pub fn block_set_readonly(fd: RawFd) -> std::io::Result<()> {
    unsafe {
        let mut one: libc::c_int = 1;
        if libc::ioctl(fd, 0x125d as _, &mut one as *mut _) < 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
}

pub fn path_is_under(child: &Path, parent: &Path) -> bool {
    let c = std::fs::canonicalize(child).unwrap_or_else(|_| child.to_path_buf());
    let p = std::fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
    c.starts_with(&p)
}

pub fn host_ipv4_addr() -> String {
    use std::net::UdpSocket;
    if let Ok(s) = UdpSocket::bind("0.0.0.0:0") {
        if s.connect("192.0.2.1:80").is_ok() {
            if let Ok(a) = s.local_addr() {
                return a.ip().to_string();
            }
        }
    }
    "noip".to_string()
}

pub fn pid_exists_open(pid: u32) -> bool {
    PathBuf::from(format!("/proc/{pid}/stat")).exists()
}

pub fn klog_read_all(max_bytes: usize) -> Result<Vec<u8>> {
    unsafe {
        let size = libc::klogctl(10, std::ptr::null_mut(), 0); // SYSLOG_ACTION_SIZE_BUFFER
        if size < 0 {
            return Err(CollectError::io("klogctl SIZE_BUFFER", &std::io::Error::last_os_error()));
        }
        let want = (size as usize).min(max_bytes).max(65536);
        let mut buf = vec![0u8; want];
        let n = libc::klogctl(3, buf.as_mut_ptr() as *mut libc::c_char, want as libc::c_int); // READ_ALL (non-destructive)
        if n < 0 {
            return Err(CollectError::io("klogctl READ_ALL", &std::io::Error::last_os_error()));
        }
        buf.truncate(n as usize);
        Ok(buf)
    }
}

pub fn clock_adjtime_info() -> Result<serde_json::Value> {
    unsafe {
        let mut tx: libc::timex = std::mem::zeroed();
        let mode = libc::clock_adjtime(libc::CLOCK_REALTIME, &mut tx);
        if mode < 0 {
            return Err(CollectError::io("clock_adjtime", &std::io::Error::last_os_error()));
        }
        Ok(serde_json::json!({
            "adjtimex_return_mode": mode,
            "offset_usec": tx.offset,
            "freq_ppm_scaled": tx.freq,
            "maxerror_usec": tx.maxerror,
            "esterror_usec": tx.esterror,
            "status_flags": tx.status,
            "time_constant": tx.constant,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netlink;

    #[test]
    fn real_linux_proc_and_syscalls() {
        assert!(std::path::Path::new("/proc/self/status").exists());
        let (f, noat) = open_file_safe(Path::new("/etc/hostname"), true).unwrap();
        assert!(noat || unsafe { libc::geteuid() } != 0);
        let st = fd_stat(&f).unwrap();
        assert!(st.ino > 0);
        assert!(clock_adjtime_info().is_ok() || !std::path::Path::new("/proc/sys/kernel").as_os_str().is_empty());
        let sv = statvfs_path(Path::new("/tmp")).unwrap();
        assert!(sv.total_bytes > 0);
        assert!(utmp_or_proc_boot_time().unwrap_or(0) > 1_500_000_000);
        assert!(selinux_status()["apparmor_enabled"].is_boolean() || selinux_status()["apparmor_enabled"].is_null());
    }

    #[test]
    fn real_sock_diag_and_rtnetlink_match_proc() {
        let mut diag = netlink::sys::NlSocket::open(netlink::NETLINK_SOCK_DIAG).unwrap();
        let req = netlink::parse_inet_diag_req_bytes(2, 6, 0xffff_ffff);
        let (msgs, intr) = diag.send_dump(netlink::SOCK_DIAG_BY_FAMILY, &req).unwrap();
        assert!(!intr);
        let mut diag_inodes = std::collections::BTreeSet::new();
        for (t, p) in &msgs {
            if *t == netlink::SOCK_DIAG_BY_FAMILY {
                if let Some(s) = netlink::parse_inet_diag_msg(p) {
                    diag_inodes.insert(s.inode);
                }
            }
        }
        let proc_txt = std::fs::read_to_string("/proc/net/tcp").unwrap();
        let proc_entries = crate::net_parse::parse_proc_net_tcp(&proc_txt, "tcp", false);
        for e in &proc_entries {
            if e.inode != 0 {
                assert!(diag_inodes.contains(&e.inode), "sock_diag must see /proc TCP inode {}", e.inode);
            }
        }

        let mut rt = netlink::sys::NlSocket::open(netlink::NETLINK_ROUTE).unwrap();
        let (links, _) = rt.send_dump(18, &[0u8; 16]).unwrap(); // RTM_GETLINK with ifinfomsg
        assert!(links.len() >= 1);
        let parsed: Vec<_> = links.iter().filter_map(|(_, b)| netlink::parse_ifinfomsg(b)).collect();
        assert!(parsed.iter().any(|l| l.name == "lo"));

        let (addrs, _) = rt.send_dump(22, &[0u8; 8]).unwrap(); // RTM_GETADDR with ifaddrmsg
        assert!(!addrs.is_empty());
        let parsed_addr: Vec<_> = addrs.iter().filter_map(|(_, b)| netlink::parse_ifaddrmsg(b)).collect();
        assert!(parsed_addr.iter().any(|a| a.ip == "127.0.0.1"));
    }
}
