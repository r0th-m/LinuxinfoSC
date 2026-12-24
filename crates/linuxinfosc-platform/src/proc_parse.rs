use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcStatLine {
    pub state: String,
    pub ppid: i32,
    pub pgrp: i32,
    pub session: i32,
    pub utime_ticks: u64,
    pub stime_ticks: u64,
    pub starttime_ticks: u64,
}

pub fn parse_stat(text: &str) -> Option<ProcStatLine> {
    let close = text.rfind(')')?;
    let rest = text[close + 1..].trim_start();
    let f: Vec<&str> = rest.split_whitespace().collect();
    if f.len() < 20 {
        return None;
    }
    Some(ProcStatLine {
        state: f[0].to_string(),
        ppid: f[1].parse().ok()?,
        pgrp: f[2].parse().unwrap_or(0),
        session: f[3].parse().unwrap_or(0),
        utime_ticks: f[11].parse().unwrap_or(0),
        stime_ticks: f[12].parse().unwrap_or(0),
        starttime_ticks: f[19].parse().unwrap_or(0),
    })
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StatusInfo {
    pub name: String,
    pub ppid: i32,
    pub tgid: i32,
    pub uid_real: u32,
    pub uid_eff: u32,
    pub gid_real: u32,
    pub gid_eff: u32,
    pub cap_inh: String,
    pub cap_prm: String,
    pub cap_eff: String,
    pub cap_bnd: String,
    pub cap_amb: String,
    pub threads: u32,
    pub seccomp: u32,
    pub no_new_privs: u32,
    pub vmrss_kb: u64,
    pub nspid: Vec<String>,
}

pub fn parse_status(text: &str) -> StatusInfo {
    let mut s = StatusInfo::default();
    for line in text.lines() {
        let Some((k, v)) = line.split_once(':') else { continue };
        let v = v.trim();
        match k {
            "Name" => s.name = v.to_string(),
            "PPid" => s.ppid = v.parse().unwrap_or(0),
            "Tgid" => s.tgid = v.parse().unwrap_or(0),
            "Threads" => s.threads = v.parse().unwrap_or(0),
            "Seccomp" => s.seccomp = v.parse().unwrap_or(0),
            "NoNewPrivs" => s.no_new_privs = v.parse().unwrap_or(0),
            "VmRSS" => {
                s.vmrss_kb = v.split_whitespace().next().and_then(|x| x.parse().ok()).unwrap_or(0);
            }
            "Uid" => {
                let u: Vec<u32> = v.split_whitespace().filter_map(|x| x.parse().ok()).collect();
                if !u.is_empty() { s.uid_real = u[0]; }
                if u.len() > 1 { s.uid_eff = u[1]; }
            }
            "Gid" => {
                let g: Vec<u32> = v.split_whitespace().filter_map(|x| x.parse().ok()).collect();
                if !g.is_empty() { s.gid_real = g[0]; }
                if g.len() > 1 { s.gid_eff = g[1]; }
            }
            "CapInh" => s.cap_inh = v.to_string(),
            "CapPrm" => s.cap_prm = v.to_string(),
            "CapEff" => s.cap_eff = v.to_string(),
            "CapBnd" => s.cap_bnd = v.to_string(),
            "CapAmb" => s.cap_amb = v.to_string(),
            "NSpid" => s.nspid = v.split_whitespace().map(|x| x.to_string()).collect(),
            _ => {}
        }
    }
    s
}

pub fn parse_cmdline(data: &[u8]) -> Vec<String> {
    data.split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect()
}

pub fn parse_environ_whitelist(data: &[u8], whitelist: &[&str]) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for entry in data.split(|&b| b == 0) {
        if let Some(pos) = entry.iter().position(|&b| b == b'=') {
            let k = String::from_utf8_lossy(&entry[..pos]).into_owned();
            if whitelist.contains(&k.as_str()) {
                let v = String::from_utf8_lossy(&entry[pos + 1..]).into_owned();
                out.insert(k, v);
            }
        }
    }
    out
}

pub const ENV_WHITELIST: [&str; 21] = [
    "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "PROMPT_COMMAND", "HISTFILE", "HISTSIZE",
    "HISTCONTROL", "HISTTIMEFORMAT", "PATH", "SHELL", "USER", "LOGNAME", "SSH_CONNECTION",
    "SSH_TTY", "SSH_CLIENT", "SUDO_USER", "SUDO_UID", "PYTHONPATH", "PERL5LIB", "NODE_PATH",
    "http_proxy",
];

pub fn is_suspicious_exec_map(path: &str, perms: &str) -> bool {
    if !perms.contains('x') {
        return false;
    }
    if path.is_empty() {
        return perms.starts_with("rwx");
    }
    matches!(path, "[heap]" | "[stack]" | "[vdso]" | "[vsyscall]" | "[vvar]" | "[anon:ld.so]") == false
        && (path.contains(" (deleted)")
            || path.starts_with("/tmp/")
            || path.starts_with("/dev/shm/")
            || path.starts_with("/var/tmp/")
            || path.starts_with("/run/user/")
            || path.starts_with("/memfd:"))
}

pub fn parse_maps_suspicious(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 2 {
            continue;
        }
        let perms = f[1];
        let path = if f.len() >= 6 { f[5..].join(" ") } else { String::new() };
        if is_suspicious_exec_map(&path, perms) {
            let label = if path.is_empty() { format!("(anon {})", perms) } else { path };
            if seen.insert(label.clone()) {
                out.push(label);
            }
        }
    }
    out
}

pub fn normalize_loginuid(raw: &str) -> i64 {
    raw.trim().parse::<i64>().ok().map(|v| if v == 4294967295 { -1 } else { v }).unwrap_or(-1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stat_with_paren_comm() {
        let s = "1234 (foo bar) S 1 1234 1234 0 -1 4194304 100 0 50 0 10 20 0 0 20 0 1 0 99999 1000";
        let p = parse_stat(s).unwrap();
        assert_eq!(p.ppid, 1);
        assert_eq!(p.utime_ticks, 10);
        assert_eq!(p.stime_ticks, 20);
        assert_eq!(p.starttime_ticks, 99999);
        assert_eq!(normalize_loginuid("4294967295"), -1);
    }

    #[test]
    fn status_and_env() {
        let st = "Name:\tbash\nPPid:\t10\nUid:\t1000\t0\t1000\t1000\nCapEff:\t000001ffffffffff\nSeccomp:\t2\n";
        let p = parse_status(st);
        assert_eq!(p.uid_eff, 0);
        assert_eq!(p.seccomp, 2);
        assert_eq!(p.cap_eff, "000001ffffffffff");
        let cmd = b"/bin/bash\0-c\0id\0";
        assert_eq!(parse_cmdline(cmd), vec!["/bin/bash", "-c", "id"]);
        let env = b"LD_PRELOAD=/tmp/x.so\0SECRET=hide\0SSH_CONNECTION=1.2.3.4 5 6 7 22\0";
        let m = parse_environ_whitelist(env, &ENV_WHITELIST);
        assert_eq!(m.get("LD_PRELOAD").map(|s| s.as_str()), Some("/tmp/x.so"));
        assert!(!m.contains_key("SECRET"));
    }

    #[test]
    fn maps_filter() {
        let m = "aaa-bbb rwxp 0 00:00 0 /dev/shm/evil\nccc-ddd r-xp 0 08:01 123 /usr/bin/ls\n111-222 rwxp 0 00:00 0\n";
        let s = parse_maps_suspicious(m);
        assert_eq!(s.len(), 2);
    }
}
