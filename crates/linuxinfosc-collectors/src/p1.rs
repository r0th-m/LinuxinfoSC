use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use linuxinfosc_core::hash::{hex_lower, sha256_file};
use linuxinfosc_core::time::{local_offset_secs_now, local_timezone_name};
use linuxinfosc_platform::cfg_parse::parse_os_release;
use linuxinfosc_platform::net_parse::{parse_proc_net_tcp, NetEntry};
use linuxinfosc_platform::netlink;
use linuxinfosc_platform::oslinux;
use linuxinfosc_platform::proc_parse;
use linuxinfosc_platform::utmp;
use linuxinfosc_report::ArtifactStatus;
use serde_json::{json, Value};

use crate::ctx::{hash_file_hex, read_small_text, CollectorContext};

pub struct ProcFull {
    pub pid: u32,
    pub ppid: i32,
    pub state: String,
    pub comm: String,
    pub cmdline: Vec<String>,
    pub exe: String,
    pub exe_deleted: bool,
    pub cwd: String,
    pub root_dir: String,
    pub ns: BTreeMap<String, String>,
    pub env: BTreeMap<String, String>,
    pub uid_real: u32,
    pub uid_eff: u32,
    pub gid_real: u32,
    pub gid_eff: u32,
    pub login_uid: i64,
    pub cap_eff: String,
    pub cap_bnd: String,
    pub seccomp: u32,
    pub no_new_privs: u32,
    pub threads: u32,
    pub utime_ticks: u64,
    pub stime_ticks: u64,
    pub starttime_ticks: u64,
    pub session: i32,
    pub open_fds: u32,
    pub fd_targets_sample: Vec<String>,
    pub suspicious_maps: Vec<String>,
    pub exe_ino: Option<u64>,
    pub exe_dev: Option<u64>,
    pub path_ino: Option<u64>,
    pub path_dev: Option<u64>,
    pub inode_matches_path: Option<bool>,
}

pub fn read_proc_full(pid: u32) -> std::io::Result<ProcFull> {
    let base = PathBuf::from(format!("/proc/{pid}"));
    let status_txt = std::fs::read_to_string(base.join("status"))?;
    let st = proc_parse::parse_status(&status_txt);
    let stat_line = std::fs::read_to_string(base.join("stat")).ok().and_then(|s| proc_parse::parse_stat(&s)).unwrap_or_default();
    let cmdline = std::fs::read(base.join("cmdline")).map(|b| proc_parse::parse_cmdline(&b)).unwrap_or_default();
    let comm = std::fs::read_to_string(base.join("comm")).map(|s| s.trim().to_string()).unwrap_or(st.name);
    let exe_link = std::fs::read_link(base.join("exe")).ok().map(|p| p.to_string_lossy().into_owned());
    let (exe, exe_deleted) = match &exe_link {
        Some(l) if l.ends_with(" (deleted)") => (l.trim_end_matches(" (deleted)").to_string(), true),
        Some(l) => (l.clone(), false),
        None => (String::new(), false),
    };
    let mut ns = BTreeMap::new();
    if let Ok(rd) = std::fs::read_dir(base.join("ns")) {
        for e in rd.flatten() {
            if let Ok(t) = std::fs::read_link(e.path()) {
                ns.insert(e.file_name().to_string_lossy().into_owned(), t.to_string_lossy().into_owned());
            }
        }
    }
    let env = std::fs::read(base.join("environ")).map(|b| proc_parse::parse_environ_whitelist(&b, &proc_parse::ENV_WHITELIST)).unwrap_or_default();
    let login_uid = std::fs::read_to_string(base.join("loginuid")).map(|s| proc_parse::normalize_loginuid(&s)).unwrap_or(-1);
    let mut fd_targets = Vec::new();
    let mut fd_count = 0u32;
    if let Ok(rd) = std::fs::read_dir(base.join("fd")) {
        for e in rd.flatten() {
            fd_count += 1;
            if fd_targets.len() < 4096 {
                if let Ok(t) = std::fs::read_link(e.path()) {
                    fd_targets.push(format!("{}: {}", e.file_name().to_string_lossy(), t.to_string_lossy()));
                }
            }
        }
    }
    let suspicious_maps = std::fs::read_to_string(base.join("maps")).map(|m| proc_parse::parse_maps_suspicious(&m)).unwrap_or_default();

    let mut exe_ino = None;
    let mut exe_dev = None;
    let mut path_ino = None;
    let mut path_dev = None;
    if let Ok(ef) = File::open(base.join("exe")) {
        if let Ok(m) = ef.metadata() {
            use std::os::unix::fs::MetadataExt;
            exe_ino = Some(m.ino());
            exe_dev = Some(m.dev());
        }
    }
    if !exe.is_empty() {
        if let Ok(m) = std::fs::metadata(&exe) {
            use std::os::unix::fs::MetadataExt;
            path_ino = Some(m.ino());
            path_dev = Some(m.dev());
        }
    }
    let inode_matches_path = match (exe_ino, path_ino, exe_dev, path_dev) {
        (Some(a), Some(b), Some(d1), Some(d2)) => Some(a == b && d1 == d2),
        _ => None,
    };

    Ok(ProcFull {
        pid,
        ppid: st.ppid,
        state: stat_line.state,
        comm,
        cmdline,
        exe,
        exe_deleted,
        cwd: std::fs::read_link(base.join("cwd")).map(|p| p.to_string_lossy().into_owned()).unwrap_or_default(),
        root_dir: std::fs::read_link(base.join("root")).map(|p| p.to_string_lossy().into_owned()).unwrap_or_default(),
        ns,
        env,
        uid_real: st.uid_real,
        uid_eff: st.uid_eff,
        gid_real: st.gid_real,
        gid_eff: st.gid_eff,
        login_uid,
        cap_eff: st.cap_eff,
        cap_bnd: st.cap_bnd,
        seccomp: st.seccomp,
        no_new_privs: st.no_new_privs,
        threads: st.threads,
        utime_ticks: stat_line.utime_ticks,
        stime_ticks: stat_line.stime_ticks,
        starttime_ticks: stat_line.starttime_ticks,
        session: stat_line.session,
        open_fds: fd_count,
        fd_targets_sample: fd_targets,
        suspicious_maps,
        exe_ino,
        exe_dev,
        path_ino,
        path_dev,
        inode_matches_path,
    })
}

pub fn system(ctx: &mut CollectorContext) {
    let host = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default().trim().to_string();
    let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default().trim().to_string();
    let boot_id = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").ok().map(|s| s.trim().to_string());
    let osr_txt = read_small_text(Path::new("/etc/os-release"), 1 << 20).unwrap_or_default();
    let osr = parse_os_release(&osr_txt);
    let uptime_s: f64 = std::fs::read_to_string("/proc/uptime").ok().and_then(|s| s.split_whitespace().next()?.parse().ok()).unwrap_or(0.0);
    let boot_time_epoch = oslinux::utmp_or_proc_boot_time();

    let ld_env = std::env::var("LD_PRELOAD").unwrap_or_default();
    let ld_file = std::fs::read_to_string("/etc/ld.so.preload").unwrap_or_default();
    if !ld_env.trim().is_empty() || !ld_file.trim().is_empty() {
        ctx.degrade(format!("LD_PRELOAD environment or /etc/ld.so.preload is non-empty (userland rootkit IOC; static musl collector itself is unaffected); env_set={} file_set={}", !ld_env.trim().is_empty(), !ld_file.trim().is_empty()), "CONFIG", Some("/etc/ld.so.preload"));
    }

    let preflight = json!({
        "ld_preload_env": ld_env,
        "etc_ld_so_preload_content": ld_file,
        "etc_ld_so_preload_exists": Path::new("/etc/ld.so.preload").exists(),
        "kptr_restrict": read_small_text(Path::new("/proc/sys/kernel/kptr_restrict"), 64).map(|s| s.trim().to_string()),
        "dmesg_restrict": read_small_text(Path::new("/proc/sys/kernel/dmesg_restrict"), 64).map(|s| s.trim().to_string()),
        "unprivileged_bpf_disabled": read_small_text(Path::new("/proc/sys/kernel/unprivileged_bpf_disabled"), 64).map(|s| s.trim().to_string()),
        "modules_disabled": read_small_text(Path::new("/proc/sys/kernel/modules_disabled"), 64).map(|s| s.trim().to_string()),
        "lockdown": read_small_text(Path::new("/sys/kernel/security/lockdown"), 256).map(|s| s.trim().to_string()),
    });
    let _ = ctx.write_json("machine/preflight_environment.json", &preflight, Some("/etc/ld.so.preload"), false);

    let body = json!({
        "hostname": host,
        "kernel_release": kernel,
        "kernel_version_banner": read_small_text(Path::new("/proc/version"), 4096).map(|s| s.trim().to_string()),
        "machine_arch": std::env::consts::ARCH,
        "os_release": osr,
        "pid": std::process::id(),
        "boot_id": boot_id,
        "boot_time_epoch": boot_time_epoch,
        "uptime_seconds": uptime_s,
        "is_container_context": oslinux::is_container_context(),
        "offline_root_mode": ctx.opts.offline_root.is_some(),
        "collector_static_check": "pure syscalls and /proc//sys reads; zero external commands executed",
    });
    let _ = ctx.write_json("machine/system.json", &body, Some("/etc/os-release"), false);
    ctx.copy_logical("/etc/os-release", 1 << 20, false, false).ok();
    ctx.copy_logical("/proc/version", 1 << 20, false, false).ok();

    if ctx.opts.imds == "off" || ctx.opts.offline_root.is_some() {
        let _ = ctx.write_json("machine/imds.json", &json!({
            "skipped": true,
            "reason": if ctx.opts.imds == "off" { "IMDS_DISABLED_BY_OPTION" } else { "OFFLINE_ROOT_MODE_NO_NETWORK" },
            "imds_mode": ctx.opts.imds,
        }), None, false);
    } else {
        let dmi_vendor = std::fs::read_to_string("/sys/class/dmi/id/sys_vendor").unwrap_or_default().trim().to_string();
        let dmi_product = std::fs::read_to_string("/sys/class/dmi/id/product_name").unwrap_or_default().trim().to_string();
        let outcome = linuxinfosc_platform::imds::probe_imds(ctx.sensitive_full(), 1500);
        let mut report = outcome.report;
        if let Some(obj) = report.as_object_mut() {
            obj.insert("imds_mode".to_string(), json!(ctx.opts.imds));
            obj.insert("sensitive_policy".to_string(), json!(if ctx.sensitive_full() { "full" } else { "metadata-only" }));
            obj.insert("dmi_sys_vendor".to_string(), json!(dmi_vendor));
            obj.insert("dmi_product_name".to_string(), json!(dmi_product));
        }
        let _ = ctx.write_json("machine/imds.json", &report, Some("/sys/class/dmi/id/sys_vendor"), false);
        for (fname, val) in outcome.full_secrets {
            let _ = ctx.write_json(&format!("machine/{fname}"), &val, None, true);
        }
    }
}

pub fn time_sync(ctx: &mut CollectorContext) {
    let adj = oslinux::clock_adjtime_info();
    let tz = local_timezone_name();
    let off = local_offset_secs_now();
    let body = json!({
        "timezone": tz,
        "tz_offset_seconds": off,
        "adjtimex": adj.as_ref().ok(),
        "adjtimex_error": adj.as_ref().err().map(|e| e.message.clone()),
        "timesyncd_synchronized_marker": Path::new("/run/systemd/timesync/synchronized").exists(),
    });
    let _ = ctx.write_json("machine/time_sync.json", &body, Some("/etc/timezone"), false);
    ctx.copy_logical("/etc/timezone", 1 << 20, false, false).ok();
    ctx.copy_logical("/etc/chrony/chrony.conf", 4 << 20, false, false).ok();
    ctx.copy_logical("/etc/chrony.conf", 4 << 20, false, false).ok();
    ctx.mirror_into("/etc/systemd/timesyncd.conf.d", "raw", 16 << 20, 16 << 20, false, None);
    ctx.copy_logical("/etc/systemd/timesyncd.conf", 4 << 20, false, false).ok();
}

pub fn dmesg(ctx: &mut CollectorContext) {
    match oslinux::klog_read_all(32 << 20) {
        Ok(buf) => {
            let _ = ctx.write_bytes("kernel/dmesg.txt", &buf, Some("klogctl(SYSLOG_ACTION_READ_ALL)"), false, false);
        }
        Err(e) => {
            let en = e.errno.unwrap_or(0);
            ctx.degrade(format!("kernel ring buffer read denied (dmesg_restrict / CAP_SYSLOG): {e}"), "PRIVILEGE", Some("klogctl"));
            let _ = en;
        }
    }
    ctx.copy_logical("/proc/sys/kernel/tainted", 4096, false, false).ok();
    if !ctx.has_evidence_files() {
        ctx.emit_job_status(ArtifactStatus::NotApplicable, Some("CAP_MISSING"), Some("kernel ring buffer unreadable in current privilege/LSM context"));
    }
}

fn procs_brief_json(p: &ProcFull) -> Value {
    json!({
        "pid": p.pid, "ppid": p.ppid, "state": p.state, "comm": p.comm, "cmdline": p.cmdline,
        "exe": p.exe, "exe_deleted": p.exe_deleted, "cwd": p.cwd, "root": p.root_dir,
        "uid_real": p.uid_real, "uid_eff": p.uid_eff, "gid_real": p.gid_real, "gid_eff": p.gid_eff, "login_uid": p.login_uid,
        "cap_eff": p.cap_eff, "cap_bnd": p.cap_bnd, "seccomp": p.seccomp, "no_new_privs": p.no_new_privs,
        "threads": p.threads, "utime_ticks": p.utime_ticks, "stime_ticks": p.stime_ticks,
        "starttime_ticks": p.starttime_ticks, "session": p.session, "ns": p.ns,
        "env": p.env, "open_fds": p.open_fds, "fd_targets_sample": p.fd_targets_sample,
        "suspicious_exec_maps": p.suspicious_maps,
        "exe_ino": p.exe_ino, "exe_dev": p.exe_dev, "path_ino": p.path_ino, "path_dev": p.path_dev, "inode_matches_path": p.inode_matches_path,
    })
}

pub fn collect_proc_snapshot(ctx: &mut CollectorContext) -> Vec<ProcFull> {
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir("/proc") {
        for e in rd.flatten() {
            if ctx.cancel.is_cancelled() { break; }
            let name = e.file_name().to_string_lossy().into_owned();
            let Ok(pid) = name.parse::<u32>() else { continue };
            if pid == 0 { continue; }
            match read_proc_full(pid) {
                Ok(p) => out.push(p),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {}
                Err(err) => ctx.degrade(format!("process /proc/{pid} snapshot partial: {err}"), "FILESYSTEM", Some(&format!("/proc/{pid}"))),
            }
        }
    }
    out
}

pub fn processes(ctx: &mut CollectorContext) {
    let procs = collect_proc_snapshot(ctx);
    let vals: Vec<Value> = procs.iter().map(procs_brief_json).collect();
    let _ = ctx.write_jsonl("volatile/processes.jsonl", &vals, Some("/proc"),);
    let mut txt = String::from("PID\tPPID\tUID_EFF\tLOGINUID\tCOMM\tEXE\tCMDLINE\n");
    let mut sorted: Vec<&ProcFull> = procs.iter().collect();
    sorted.sort_by_key(|p| p.pid);
    for p in &sorted {
        let clean_cmd = p.cmdline.join(" ").replace('\t', " ").replace('\n', " ");
        txt.push_str(&format!("{}\t{}\t{}\t{}\t{}\t{}\t{}\n", p.pid, p.ppid, p.uid_eff, p.login_uid, p.comm, p.exe, clean_cmd));
    }
    ctx.readable.push(("01-processes.txt".to_string(), txt));
}

pub fn process_tree(ctx: &mut CollectorContext) {
    let procs = collect_proc_snapshot(ctx);
    let mut by_pid: HashMap<u32, &ProcFull> = HashMap::new();
    for p in &procs { by_pid.insert(p.pid, p); }

    let mut children: HashMap<i32, Vec<u32>> = HashMap::new();
    for p in &procs { children.entry(p.ppid).or_default().push(p.pid); }
    for v in children.values_mut() { v.sort(); }

    fn walk(root_pid: i32, depth: usize, children: &HashMap<i32, Vec<u32>>, map: &HashMap<u32, &ProcFull>, out: &mut String, budget: &mut usize) {
        if depth > 64 { return; }
        if let Some(c) = children.get(&root_pid) {
            for pid in c {
                if *budget == 0 { return; }
                *budget -= 1;
                if let Some(p) = map.get(pid) {
                    out.push_str(&format!("{}pid={} comm={} uid={} exe={} cmd={}\n",
                        "  ".repeat(depth), p.pid, p.comm, p.uid_eff, p.exe, p.cmdline.join(" ").replace('\n', " ")));
                }
                walk(*pid as i32, depth + 1, children, map, out, budget);
            }
        }
    }
    let mut tree_txt = String::new();
    let mut budget = 200_000usize;
    walk(0, 0, &children, &by_pid, &mut tree_txt, &mut budget);
    let _ = ctx.write_bytes("volatile/process_tree.txt", tree_txt.as_bytes(), None, false, false);

    let mut exe_set = BTreeSet::new();
    for p in &procs {
        if !p.exe.is_empty() && !p.exe_deleted {
            exe_set.insert(p.exe.clone());
        }
    }
    let mut hashes = BTreeMap::new();
    for ex in &exe_set {
        if ctx.cancel.is_cancelled() { break; }
        let p = Path::new(ex);
        let Ok(m) = std::fs::metadata(p) else { continue };
        if m.is_file() && m.len() <= 128 * 1024 * 1024 {
            if let Some(h) = hash_file_hex(p) {
                hashes.insert(ex.clone(), (h, m.len()));
            }
        }
    }

    let mut csv = String::from("pid,ppid,uid,cmdline,image_sha256,image_size\n");
    for p in &procs {
        let (h, sz) = hashes.get(&p.exe).cloned().unwrap_or_default();
        let csv_esc = |s: &str| {
            let g = if s.starts_with('=') || s.starts_with('+') || s.starts_with('-') || s.starts_with('@') || s.starts_with('\t') || s.starts_with('\r') { format!("'{s}") } else { s.to_string() };
            format!("\"{}\"", g.replace('"', "\"\""))
        };
        csv.push_str(&format!("{},{},{},{},{},{}\n", p.pid, p.ppid, p.uid_eff, csv_esc(&p.cmdline.join(" ")), h, sz));
    }
    let _ = ctx.write_bytes("volatile/process_modules.csv", csv.as_bytes(), None, false, false);
    let _ = ctx.write_json("volatile/process_tree.json", &procs.iter().map(procs_brief_json).collect::<Vec<_>>(), Some("/proc"), false);
}

pub fn pid_hidden_check(ctx: &mut CollectorContext) {
    let mut readdir_set = BTreeSet::new();
    if let Ok(rd) = std::fs::read_dir("/proc") {
        for e in rd.flatten() {
            if let Ok(pid) = e.file_name().to_string_lossy().parse::<u32>() {
                if pid > 0 { readdir_set.insert(pid); }
            }
        }
    }
    let pid_max = std::fs::read_to_string("/proc/sys/kernel/pid_max").ok().and_then(|s| s.trim().parse::<u32>().ok()).unwrap_or(32768);
    let upper = ctx.opts.pid_scan_limit.min(pid_max).max(1024);
    let deadline = Instant::now() + Duration::from_millis(ctx.opts.pid_scan_ms.max(100));
    let mut numeric_set = BTreeSet::new();
    let mut timed_out_budget = false;
    for pid in 1..=upper {
        if pid % 1024 == 0 && Instant::now() >= deadline {
            timed_out_budget = true;
            break;
        }
        if ctx.cancel.is_cancelled() { timed_out_budget = true; break; }
        if Path::new(&format!("/proc/{pid}/stat")).exists() {
            numeric_set.insert(pid);
        }
    }
    let mut only_numeric: Vec<u32> = numeric_set.difference(&readdir_set).copied().collect();
    // Second confirmation pass to exclude transient process births between the two passes
    only_numeric.retain(|p| Path::new(&format!("/proc/{p}/stat")).exists());
    let only_readdir: Vec<u32> = readdir_set.difference(&numeric_set).copied().collect();

    let mut details = Vec::new();
    for p in &only_numeric {
        if let Ok(pf) = read_proc_full(*p) {
            details.push(procs_brief_json(&pf));
        }
    }
    let body = json!({
        "readdir_pid_count": readdir_set.len(),
        "numeric_probe_pid_count": numeric_set.len(),
        "probed_range": [1, upper],
        "pid_max_sysctl": pid_max,
        "scan_stopped_by_time_budget": timed_out_budget,
        "only_in_numeric_probe_confirmed_pids": only_numeric,
        "only_in_readdir_pids": only_readdir,
        "only_in_numeric_process_details": details,
        "note": "Objective multi-view facts only; analyst interprets discrepancies.",
    });
    let _ = ctx.write_json("volatile/pid_hidden_check.json", &body, Some("/proc"), false);
}

pub fn build_socket_inode_owner() -> HashMap<u64, (u32, String, String, bool)> {
    let mut out = HashMap::new();
    if let Ok(rd) = std::fs::read_dir("/proc") {
        for e in rd.flatten() {
            let Ok(pid) = e.file_name().to_string_lossy().parse::<u32>() else { continue };
            let fd_dir = format!("/proc/{pid}/fd");
            let Ok(fds) = std::fs::read_dir(&fd_dir) else { continue };
            let mut owner_comm: Option<String> = None;
            let mut owner_exe: Option<String> = None;
            for fd in fds.flatten() {
                let Ok(l) = std::fs::read_link(fd.path()) else { continue };
                let ls = l.to_string_lossy();
                let Some(rest) = ls.strip_prefix("socket:[") else { continue };
                let Some(ino_str) = rest.strip_suffix(']') else { continue };
                let Ok(ino) = ino_str.parse::<u64>() else { continue };
                if ino == 0 { continue; }
                if owner_comm.is_none() {
                    owner_comm = std::fs::read_to_string(format!("/proc/{pid}/comm")).ok().map(|s| s.trim().to_string());
                    owner_exe = std::fs::read_link(format!("/proc/{pid}/exe")).ok().map(|p| {
                        let s = p.to_string_lossy().into_owned();
                        s.strip_suffix(" (deleted)").unwrap_or(&s).to_string()
                    });
                }
                out.entry(ino).or_insert_with(|| {
                    let raw_exe = std::fs::read_link(format!("/proc/{pid}/exe")).map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
                    let del = raw_exe.ends_with(" (deleted)");
                    (pid, owner_comm.clone().unwrap_or_default(), owner_exe.clone().unwrap_or_default(), del)
                });
            }
        }
    }
    out
}

pub fn network_sockets(ctx: &mut CollectorContext) {
    let mut raw_proc = String::new();
    let mut proc_entries: Vec<NetEntry> = Vec::new();
    for (file, label, v6) in [
        ("/proc/net/tcp", "tcp", false), ("/proc/net/tcp6", "tcp6", true),
        ("/proc/net/udp", "udp", false), ("/proc/net/udp6", "udp6", true),
        ("/proc/net/raw", "raw", false), ("/proc/net/raw6", "raw6", true),
    ] {
        match std::fs::read_to_string(file) {
            Ok(t) => {
                raw_proc.push_str(&format!("== {file} ==\n{t}\n"));
                proc_entries.extend(parse_proc_net_tcp(&t, label, v6));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => ctx.fail_io("read proc net", Path::new(file), e),
        }
    }
    let unix_parsed = std::fs::read_to_string("/proc/net/unix").ok();
    if let Some(u) = &unix_parsed {
        raw_proc.push_str(&format!("== /proc/net/unix ==\n{u}\n"));
    }
    let _ = ctx.write_bytes("network/proc_net_raw.txt", raw_proc.as_bytes(), Some("/proc/net"), false, false);

    let owner_map = build_socket_inode_owner();

    #[derive(Clone, serde::Serialize)]
    struct MergedSock {
        proto: String,
        local_addr: String,
        local_port: u16,
        remote_addr: String,
        remote_port: u16,
        state: String,
        uid: u32,
        inode: u64,
        tx_queue: u32,
        rx_queue: u32,
        pid: Option<u32>,
        comm: Option<String>,
        exe: Option<String>,
        exe_deleted: Option<bool>,
        sources: BTreeSet<String>,
    }

    let mut merged: BTreeMap<(String, String, u16, String, u16, u64), MergedSock> = BTreeMap::new();
    for e in &proc_entries {
        let key = (e.proto.clone(), e.local_addr.clone(), e.local_port, e.remote_addr.clone(), e.remote_port, e.inode);
        let (pid, comm, exe, del) = owner_map.get(&e.inode).cloned().map(|(a, b, c, d)| (Some(a), Some(b), Some(c), Some(d))).unwrap_or((None, None, None, None));
        merged.insert(key, MergedSock {
            proto: e.proto.clone(), local_addr: e.local_addr.clone(), local_port: e.local_port,
            remote_addr: e.remote_addr.clone(), remote_port: e.remote_port, state: e.state.clone(),
            uid: e.uid, inode: e.inode, tx_queue: e.tx_queue, rx_queue: e.rx_queue,
            pid, comm, exe, exe_deleted: del,
            sources: BTreeSet::from(["proc_net".to_string()]),
        });
    }

    let mut sock_diag_count = 0usize;
    let mut sock_diag_error: Option<String> = None;
    if let Ok(mut nl) = netlink::sys::NlSocket::open(netlink::NETLINK_SOCK_DIAG) {
        for (fam, num, base) in [(2u8, 6u8, "tcp"), (10u8, 6u8, "tcp"), (2u8, 17u8, "udp"), (10u8, 17u8, "udp")] {
            let req = netlink::parse_inet_diag_req_bytes(fam, num, 0xffff_ffff);
            match nl.dump(netlink::SOCK_DIAG_BY_FAMILY, &req, Duration::from_secs(5)) {
                Ok((msgs, intr)) => {
                    if intr { ctx.degrade("sock_diag dump reported interruption/ENOBUFS (partial dump)", "NETLINK", None); }
                    for (t, body) in msgs {
                        if t != netlink::SOCK_DIAG_BY_FAMILY { continue; }
                        if let Some(s) = netlink::parse_inet_diag_msg(&body) {
                            sock_diag_count += 1;
                            let e = s.to_net_entry(base);
                            let key = (e.proto.clone(), e.local_addr.clone(), e.local_port, e.remote_addr.clone(), e.remote_port, e.inode);
                            if let Some(ex) = merged.get_mut(&key) {
                                ex.sources.insert("sock_diag".to_string());
                                ex.tx_queue = ex.tx_queue.max(e.tx_queue);
                            } else {
                                let (pid, comm, exe, del) = owner_map.get(&e.inode).cloned().map(|(a, b, c, d)| (Some(a), Some(b), Some(c), Some(d))).unwrap_or((None, None, None, None));
                                merged.insert(key, MergedSock {
                                    proto: e.proto, local_addr: e.local_addr, local_port: e.local_port,
                                    remote_addr: e.remote_addr, remote_port: e.remote_port, state: e.state,
                                    uid: e.uid, inode: e.inode, tx_queue: e.tx_queue, rx_queue: e.rx_queue,
                                    pid, comm, exe, exe_deleted: del,
                                    sources: BTreeSet::from(["sock_diag".to_string()]),
                                });
                            }
                        }
                    }
                }
                Err(e) => sock_diag_error = Some(e.to_string()),
            }
        }
        // unix_diag
        match nl.dump(netlink::SOCK_DIAG_BY_FAMILY, &netlink::build_unix_diag_req(), Duration::from_secs(5)) {
            Ok((msgs, _)) => {
                let mut uout = Vec::new();
                for (t, body) in msgs {
                    if t == netlink::SOCK_DIAG_BY_FAMILY {
                        if let Some(u) = netlink::parse_unix_diag_msg(&body) {
                            uout.push(serde_json::json!({"inode": u.inode, "name": u.name, "state": u.state, "rqueue": u.rqueue, "wqueue": u.wqueue}));
                        }
                    }
                }
                if !uout.is_empty() {
                    let _ = ctx.write_json("network/unix_sockets_sock_diag.json", &uout, Some("sock_diag"), false);
                }
            }
            Err(e) => ctx.degrade(format!("unix_diag unavailable: {e}"), "NETLINK", None),
        }
    } else if let Err(e) = netlink::sys::NlSocket::open(netlink::NETLINK_SOCK_DIAG) {
        sock_diag_error = Some(e.to_string());
    }

    let out: Vec<&MergedSock> = merged.values().collect();
    let _ = ctx.write_json("network/sockets_merged.json", &json!({
        "merged_count": out.len(),
        "proc_net_entry_count": proc_entries.len(),
        "sock_diag_entry_count": sock_diag_count,
        "sock_diag_error": sock_diag_error,
        "entries": out,
    }), Some("/proc/net"), false);

    let only_proc = merged.values().filter(|m| m.sources.len() == 1 && m.sources.contains("proc_net")).count();
    let only_diag = merged.values().filter(|m| m.sources.len() == 1 && m.sources.contains("sock_diag")).count();
    ctx.readable.push(("02-connections.txt".into(), format!("合并连接: {} (仅 proc_net 来源: {}, 仅 sock_diag 来源: {})\n详情见 network/sockets_merged.json\n", merged.len(), only_proc, only_diag)));

    if Path::new("/proc/net/nf_conntrack").exists() {
        ctx.copy_logical("/proc/net/nf_conntrack", 32 << 20, true, false).ok();
    }
    if ctx.opts.offline_root.is_none() {
        // Cross-netns proc_net/tcp,udp snapshots for distinct network namespaces (bounded to 32 namespaces)
        let mut netns_pids: BTreeMap<String, u32> = BTreeMap::new();
        for e in std::fs::read_dir("/proc").ok().into_iter().flatten().flatten() {
            if let Ok(pid) = e.file_name().to_string_lossy().parse::<u32>() {
                let tgt = oslinux::process_ns_target(pid, "net");
                if !tgt.is_empty() { netns_pids.entry(tgt).or_insert(pid); }
            }
        }
        if netns_pids.len() > 1 {
            let mut per_ns = Vec::new();
            for (ns_id, pid) in netns_pids.into_iter().take(32) {
                let mut rows = Vec::new();
                for f in ["tcp", "udp"] {
                    if let Ok(t) = std::fs::read_to_string(format!("/proc/{pid}/net/{f}")) {
                        let es = parse_proc_net_tcp(&t, f, false);
                        rows.push(json!({"file": format!("netns={ns_id}/{f}"), "count": es.len()}));
                    }
                }
                per_ns.push(json!({"netns": ns_id, "sample_pid": pid, "tables": rows}));
            }
            let _ = ctx.write_json("network/netns_table_summary.json", &json!(per_ns), Some("/proc"), false);
        }
    }
}

pub fn network_config(ctx: &mut CollectorContext) {
    let mut out = serde_json::Map::new();
    if let Ok(mut nl) = netlink::sys::NlSocket::open(netlink::NETLINK_ROUTE) {
        if let Ok((m, _)) = nl.dump(18, &[0u8; 16], Duration::from_secs(4)) {
            let v: Vec<_> = m.iter().filter_map(|(_, b)| netlink::parse_ifinfomsg(b)).collect();
            out.insert("links".into(), serde_json::to_value(v).unwrap_or_default());
        }
        if let Ok((m, _)) = nl.dump(22, &[0u8; 8], Duration::from_secs(4)) {
            let v: Vec<_> = m.iter().filter_map(|(_, b)| netlink::parse_ifaddrmsg(b)).collect();
            out.insert("addresses".into(), serde_json::to_value(v).unwrap_or_default());
        }
        if let Ok((m, _)) = nl.dump(30, &[0u8; 12], Duration::from_secs(4)) {
            let v: Vec<_> = m.iter().filter_map(|(_, b)| netlink::parse_ndmsg(b)).collect();
            out.insert("neighbours".into(), serde_json::to_value(v).unwrap_or_default());
        }
        let mut routes = Vec::new();
        for fam in [2u8, 10u8] {
            let mut pl = vec![0u8; 12];
            pl[0] = fam;
            if let Ok((m, _)) = nl.dump(26, &pl, Duration::from_secs(4)) {
                for (_, b) in m {
                    if let Some(r) = netlink::parse_rtmsg(&b) { routes.push(r); }
                }
            }
        }
        out.insert("routes".into(), serde_json::to_value(routes).unwrap_or_default());
    } else {
        ctx.degrade("cannot open NETLINK_ROUTE socket", "NETLINK", None);
    }
    let _ = ctx.write_json("network/netlink_config.json", &Value::Object(out), Some("rtnetlink"), false);

    for p in ["/etc/resolv.conf", "/run/systemd/resolve/resolv.conf", "/run/systemd/resolve/stub-resolv.conf",
              "/etc/hosts", "/etc/hostname", "/etc/nsswitch.conf", "/etc/hosts.allow", "/etc/hosts.deny"] {
        ctx.copy_logical(p, 4 << 20, false, false).ok();
    }
}

pub fn packet_sockets(ctx: &mut CollectorContext) {
    let raw = std::fs::read_to_string("/proc/net/packet").ok();
    let mut rows = Vec::new();
    if let Some(t) = &raw {
        let _ = ctx.write_bytes("network/proc_net_packet.txt", t.as_bytes(), Some("/proc/net/packet"), false, false);
        for (i, l) in t.lines().enumerate() {
            if i == 0 { continue; }
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() < 8 { continue; }
            if let Some(ino_str) = f.last() {
                if let Ok(ino) = ino_str.parse::<u64>() {
                    rows.push(json!({"raw": l, "inode": ino}));
                }
            }
        }
    }
    let _ = ctx.write_json("network/packet_sockets.json", &json!({
        "proc_net_packet_present": raw.is_some(),
        "packet_sockets": rows,
    }), Some("/proc/net/packet"), false);
}

pub fn services(ctx: &mut CollectorContext) {
    let systemd_run = Path::new("/run/systemd/units");
    let mut found = false;
    let mut unit_runtime = serde_json::Map::new();
    if systemd_run.is_dir() {
        found = true;
        if let Ok(rd) = std::fs::read_dir(systemd_run) {
            for e in rd.flatten().take(2000) {
                if let Ok(t) = ctx.read_regular_text(&e.path(), 1 << 20) {
                    unit_runtime.insert(e.file_name().to_string_lossy().to_string(), Value::String(t.trim().to_string()));
                } else if e.path().is_symlink() {
                    if let Ok(t) = std::fs::read_link(e.path()) {
                        unit_runtime.insert(e.file_name().to_string_lossy().to_string(), json!({"symlink": t}));
                    }
                }
            }
        }
    }
    let openrc_dir = Path::new("/run/openrc");
    let openrc = openrc_dir.is_dir();
    if openrc {
        found = true;
        ctx.mirror_into("/run/openrc", "raw", 4 << 20, 1 << 20, false, None);
    }
    if !found {
        ctx.emit_job_status(ArtifactStatus::NotApplicable, Some("NOT_APPLICABLE"), Some("neither /run/systemd/units nor /run/openrc exists"));
        return;
    }
    let _ = ctx.write_json("volatile/services_runtime.json", &json!({
        "systemd_runtime_units": unit_runtime,
        "openrc_run_dir_present": openrc,
    }), Some("/run"), false);
}

pub fn login_sessions(ctx: &mut CollectorContext) {
    let utmp_path = ["/var/run/utmp", "/run/utmp"].iter().find(|p| Path::new(p).exists()).copied();
    let mut parsed = None;
    if let Some(p) = utmp_path {
        if let Ok(bytes) = std::fs::read(p) {
            parsed = Some(utmp::parse_utmp_384(&bytes, false));
        }
        ctx.copy_logical(p, 16 << 20, false, false).ok();
    }
    let mut logind_sessions = BTreeMap::new();
    if let Ok(rd) = std::fs::read_dir("/run/systemd/sessions") {
        for e in rd.flatten() {
            if let Ok(t) = ctx.read_regular_text(&e.path(), 1 << 20) {
                logind_sessions.insert(e.file_name().to_string_lossy().to_string(), t);
            }
        }
    }
    let _ = ctx.write_json("volatile/login_sessions.json", &json!({
        "utmp_path": utmp_path,
        "utmp_active_users": parsed.as_ref().map(|p| p.events.iter().filter(|e| e.kind == "USER_PROCESS").collect::<Vec<_>>()),
        "logind_session_files": logind_sessions,
    }), Some(utmp_path.unwrap_or("/run/systemd/sessions")), false);
}

pub fn kernel_modules(ctx: &mut CollectorContext) {
    #[derive(Clone, serde::Serialize)]
    struct ModRow {
        name: String,
        size: u64,
        ref_count: i64,
        state: String,
        present_in: BTreeSet<String>,
        initstate: Option<String>,
        taint: Option<String>,
        on_disk_path: Option<String>,
        on_disk_sha256: Option<String>,
        on_disk_found: bool,
    }

    let mut map: BTreeMap<String, ModRow> = BTreeMap::new();
    if let Ok(mtxt) = std::fs::read_to_string("/proc/modules") {
        let _ = ctx.write_bytes("kernel/proc_modules_raw.txt", mtxt.as_bytes(), Some("/proc/modules"), false, false);
        for line in mtxt.lines() {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() < 5 { continue; }
            let name = f[0].to_string();
            let row = map.entry(name.clone()).or_insert_with(|| ModRow {
                name: name.clone(), size: 0, ref_count: 0, state: String::new(),
                present_in: BTreeSet::new(), initstate: None, taint: None,
                on_disk_path: None, on_disk_sha256: None, on_disk_found: false,
            });
            row.present_in.insert("proc".into());
            row.size = f[1].parse().unwrap_or(0);
            row.ref_count = f[2].parse().unwrap_or(0);
            row.state = f[4].to_string();
        }
    }

    let mut builtin_count = 0usize;
    let mut sys_loadable = BTreeSet::new();
    if let Ok(rd) = std::fs::read_dir("/sys/module") {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            let p = e.path();
            let loadable = p.join("sections").is_dir();
            if !loadable {
                builtin_count += 1;
            }
            let initstate = std::fs::read_to_string(p.join("initstate")).ok().map(|s| s.trim().to_string());
            let taint = std::fs::read_to_string(p.join("taint")).ok().map(|s| s.trim().to_string());
            if !loadable {
                continue;
            }
            sys_loadable.insert(name.clone());
            let row = map.entry(name.clone()).or_insert_with(|| ModRow {
                name: name.clone(), size: 0, ref_count: 0, state: String::new(),
                present_in: BTreeSet::new(), initstate: None, taint: None,
                on_disk_path: None, on_disk_sha256: None, on_disk_found: false,
            });
            row.present_in.insert("sys".into());
            if row.initstate.is_none() { row.initstate = initstate; }
            if row.taint.is_none() { row.taint = taint; }
        }
    }

    // kallsyms module tags (stream read lines)
    let mut ksym_mods = BTreeSet::new();
    if let Ok(f) = File::open("/proc/kallsyms") {
        let reader = BufReader::with_capacity(256 * 1024, f);
        for line in reader.lines() {
            if ctx.cancel.is_cancelled() { break; }
            let Ok(l) = line else { break };
            if let Some(i) = l.rfind("\t[") {
                if l.ends_with(']') && l.len() > i + 3 {
                    ksym_mods.insert(l[i + 2..l.len() - 1].to_string());
                }
            }
        }
    }
    for m in &ksym_mods {
        if map.contains_key(m) {
            if let Some(r) = map.get_mut(m) { r.present_in.insert("kallsyms".into()); }
        }
    }

    // Build .ko filename -> path index once
    let kernel_rel = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default().trim().to_string();
    let mut ko_index: HashMap<String, PathBuf> = HashMap::new();
    let mut mod_dir_missing = true;
    for base in [format!("/lib/modules/{kernel_rel}"), format!("/usr/lib/modules/{kernel_rel}")] {
        let root = PathBuf::from(&base);
        if !root.is_dir() { continue; }
        mod_dir_missing = false;
        let mut stack = vec![root];
        let mut files_walked = 0u32;
        while let Some(d) = stack.pop() {
            if files_walked > 500_000 || ctx.cancel.is_cancelled() { break; }
            if let Ok(rd) = std::fs::read_dir(&d) {
                for e in rd.flatten() {
                    let p = e.path();
                    if p.is_dir() { stack.push(p); continue; }
                    files_walked += 1;
                    let fname = p.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
                    for suffix in [".ko.zst", ".ko.xz", ".ko.gz", ".ko"] {
                        if let Some(stem) = fname.strip_suffix(suffix) {
                            ko_index.entry(stem.to_string()).or_insert_with(|| p.clone());
                            break;
                        }
                    }
                }
            }
        }
    }

    for row in map.values_mut() {
        if mod_dir_missing { continue; }
        let hit = ko_index.get(&row.name).cloned().or_else(|| ko_index.get(&row.name.replace('-', "_")).cloned()).or_else(|| ko_index.get(&row.name.replace('_', "-")).cloned());
        if let Some(p) = hit {
            row.on_disk_path = Some(p.to_string_lossy().into_owned());
            row.on_disk_found = true;
            row.on_disk_sha256 = sha256_file(&p).ok();
        }
    }

    let rows: Vec<&ModRow> = map.values().collect();
    let only_proc: Vec<&str> = rows.iter().filter(|r| r.present_in.contains("proc") && !sys_loadable.contains(&r.name)).map(|r| r.name.as_str()).collect();
    let only_sys: Vec<String> = sys_loadable.iter().filter(|n| !map.get(*n).map(|r| r.present_in.contains("proc")).unwrap_or(false)).cloned().collect();

    let _ = ctx.write_json("kernel/kmodules.json", &json!({
        "kernel_release": kernel_rel,
        "module_rows": rows.len(),
        "sys_builtin_entries_ignored_in_loadable_diff": builtin_count,
        "kallsyms_module_tag_count": ksym_mods.len(),
        "kallsyms_present_without_proc_or_sys": ksym_mods.iter().filter(|k| !map.contains_key(*k)).collect::<Vec<_>>(),
        "kernel_modules_dir_missing": mod_dir_missing,
        "only_in_proc": only_proc,
        "only_in_sys_loadable": only_sys,
        "modules": rows,
    }), Some("/proc/modules"), false);
}

// ---- bpf() syscall raw wrappers ----

fn bpf_syscall(cmd: libc::c_long, attr: &mut [u8]) -> libc::c_long {
    unsafe {
        libc::syscall(libc::SYS_bpf, cmd, attr.as_mut_ptr() as *mut libc::c_void, attr.len())
    }
}

#[repr(C)]
struct BpfProgInfo {
    r#type: u32, id: u32, tag: [u8; 8], jited_prog_len: u32, xlated_prog_len: u32,
    jited_prog_insns: u64, xlated_prog_insns: u64, load_time: u64, created_by_uid: u32, nr_map_ids: u32,
    map_ids: u64, name: [libc::c_char; 16], ifindex: u32, gpl_flags: u32,
}

#[repr(C)]
struct BpfMapInfo {
    r#type: u32, id: u32, key_size: u32, value_size: u32, max_entries: u32, map_flags: u32,
    name: [libc::c_char; 16], ifindex: u32,
}

fn cstr_arr(a: &[libc::c_char]) -> String {
    let bytes: Vec<u8> = a.iter().take_while(|&&c| c != 0).map(|&c| c as u8).collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

pub fn ebpf(ctx: &mut CollectorContext) {
    let mut progs = Vec::new();
    let mut maps = Vec::new();
    let mut links = Vec::new();
    let mut first_err: Option<String> = None;

    // Progs: BPF_PROG_GET_NEXT_ID=11, GET_FD_BY_ID=13, OBJ_GET_INFO_BY_FD=15
    let mut start_id: u32 = 0;
    for _ in 0..65536 {
        if ctx.cancel.is_cancelled() { break; }
        let mut attr = [0u8; 16];
        attr[0..4].copy_from_slice(&start_id.to_ne_bytes());
        let r = bpf_syscall(11, &mut attr);
        if r < 0 {
            let e = std::io::Error::last_os_error();
            if e.raw_os_error() != Some(libc::ENOENT) { first_err.get_or_insert(e.to_string()); }
            break;
        }
        let next_id = u32::from_ne_bytes(attr[4..8].try_into().unwrap());
        let mut fattr = [0u8; 16];
        fattr[0..4].copy_from_slice(&next_id.to_ne_bytes());
        let fd = bpf_syscall(13, &mut fattr);
        if fd < 0 {
            start_id = next_id;
            continue;
        }
        let mut info = [0u8; 256];
        let mut iattr = [0u8; 16];
        iattr[0..4].copy_from_slice(&(fd as u32).to_ne_bytes());
        iattr[4..8].copy_from_slice(&(info.len() as u32).to_ne_bytes());
        iattr[8..16].copy_from_slice(&(info.as_mut_ptr() as usize as u64).to_ne_bytes());
        let ir = bpf_syscall(15, &mut iattr);
        unsafe { libc::close(fd as libc::c_int); }
        if ir == 0 {
            let pi = BpfProgInfo {
                r#type: u32::from_ne_bytes(info[0..4].try_into().unwrap()),
                id: u32::from_ne_bytes(info[4..8].try_into().unwrap()),
                tag: info[8..16].try_into().unwrap(),
                jited_prog_len: u32::from_ne_bytes(info[16..20].try_into().unwrap()),
                xlated_prog_len: u32::from_ne_bytes(info[20..24].try_into().unwrap()),
                jited_prog_insns: 0, xlated_prog_insns: 0,
                load_time: u64::from_ne_bytes(info[40..48].try_into().unwrap()),
                created_by_uid: u32::from_ne_bytes(info[48..52].try_into().unwrap()),
                nr_map_ids: u32::from_ne_bytes(info[52..56].try_into().unwrap()),
                map_ids: 0,
                name: std::array::from_fn(|i| info[64 + i] as libc::c_char),
                ifindex: u32::from_ne_bytes(info[80..84].try_into().unwrap()),
                gpl_flags: u32::from_ne_bytes(info[84..88].try_into().unwrap()),
            };
            progs.push(json!({
                "id": pi.id, "type": pi.r#type, "tag_hex": hex_lower(&pi.tag),
                "xlated_prog_len": pi.xlated_prog_len, "jited_prog_len": pi.jited_prog_len,
                "load_time_ns_monotonic": pi.load_time, "created_by_uid": pi.created_by_uid,
                "nr_map_ids": pi.nr_map_ids, "name": cstr_arr(&pi.name), "ifindex": pi.ifindex,
            }));
        }
        start_id = next_id;
    }

    // Maps: GET_NEXT_ID=12, GET_FD_BY_ID=14
    let mut mstart: u32 = 0;
    for _ in 0..65536 {
        if ctx.cancel.is_cancelled() { break; }
        let mut attr = [0u8; 16];
        attr[0..4].copy_from_slice(&mstart.to_ne_bytes());
        if bpf_syscall(12, &mut attr) < 0 { break; }
        let next_id = u32::from_ne_bytes(attr[4..8].try_into().unwrap());
        let mut fattr = [0u8; 16];
        fattr[0..4].copy_from_slice(&next_id.to_ne_bytes());
        let fd = bpf_syscall(14, &mut fattr);
        if fd >= 0 {
            let mut info = [0u8; 128];
            let mut iattr = [0u8; 16];
            iattr[0..4].copy_from_slice(&(fd as u32).to_ne_bytes());
            iattr[4..8].copy_from_slice(&(info.len() as u32).to_ne_bytes());
            iattr[8..16].copy_from_slice(&(info.as_mut_ptr() as usize as u64).to_ne_bytes());
            if bpf_syscall(15, &mut iattr) == 0 {
                let mi = BpfMapInfo {
                    r#type: u32::from_ne_bytes(info[0..4].try_into().unwrap()),
                    id: u32::from_ne_bytes(info[4..8].try_into().unwrap()),
                    key_size: u32::from_ne_bytes(info[8..12].try_into().unwrap()),
                    value_size: u32::from_ne_bytes(info[12..16].try_into().unwrap()),
                    max_entries: u32::from_ne_bytes(info[16..20].try_into().unwrap()),
                    map_flags: u32::from_ne_bytes(info[20..24].try_into().unwrap()),
                    name: std::array::from_fn(|i| info[24 + i] as libc::c_char),
                    ifindex: u32::from_ne_bytes(info[40..44].try_into().unwrap()),
                };
                maps.push(json!({
                    "id": mi.id, "type": mi.r#type, "key_size": mi.key_size, "value_size": mi.value_size,
                    "max_entries": mi.max_entries, "map_flags": mi.map_flags, "name": cstr_arr(&mi.name), "ifindex": mi.ifindex,
                }));
            }
            unsafe { libc::close(fd as libc::c_int); }
        }
        mstart = next_id;
    }

    // Links: BPF_LINK_GET_NEXT_ID=31, BPF_LINK_GET_FD_BY_ID=30 (kernel 5.7+; EINVAL/ENOSYS tolerated)
    let mut lstart: u32 = 0;
    for _ in 0..65536 {
        let mut attr = [0u8; 16];
        attr[0..4].copy_from_slice(&lstart.to_ne_bytes());
        if bpf_syscall(31, &mut attr) < 0 { break; }
        let next_id = u32::from_ne_bytes(attr[4..8].try_into().unwrap());
        let mut fattr = [0u8; 16];
        fattr[0..4].copy_from_slice(&next_id.to_ne_bytes());
        let fd = bpf_syscall(30, &mut fattr);
        if fd >= 0 {
            let mut info = [0u8; 64];
            let mut iattr = [0u8; 16];
            iattr[0..4].copy_from_slice(&(fd as u32).to_ne_bytes());
            iattr[4..8].copy_from_slice(&(info.len() as u32).to_ne_bytes());
            iattr[8..16].copy_from_slice(&(info.as_mut_ptr() as usize as u64).to_ne_bytes());
            if bpf_syscall(15, &mut iattr) == 0 {
                links.push(json!({
                    "id": u32::from_ne_bytes(info[4..8].try_into().unwrap()),
                    "type": u32::from_ne_bytes(info[0..4].try_into().unwrap()),
                    "prog_id": u32::from_ne_bytes(info[8..12].try_into().unwrap()),
                }));
            }
            unsafe { libc::close(fd as libc::c_int); }
        }
        lstart = next_id;
    }

    let mut pinned = Vec::new();
    for bpffs in ["/sys/fs/bpf", "/run/bpffs"] {
        if let Ok(rd) = std::fs::read_dir(bpffs) {
            for e in rd.flatten() {
                pinned.push(json!({"dir": bpffs, "name": e.file_name().to_string_lossy(), "is_dir": e.path().is_dir()}));
            }
        }
    }

    let _ = ctx.write_json("kernel/ebpf_objects.json", &json!({
        "bpf_syscall_progs_enumerated": progs.len(),
        "bpf_syscall_maps_enumerated": maps.len(),
        "bpf_links_enumerated": links.len(),
        "enumeration_note": first_err,
        "programs": progs,
        "maps": maps,
        "links": links,
        "pinned_entries": pinned,
        "tc_xdp_note": "XDP link flags are also captured in volatile.network_config via rtnetlink IFLA_XDP",
    }), Some("bpf() syscall"), false);
}

pub fn kernel_stacks(ctx: &mut CollectorContext) {
    let mut total = 0u64;
    let mut count = 0u64;
    if let Ok(rd) = std::fs::read_dir("/proc") {
        for e in rd.flatten() {
            if ctx.cancel.is_cancelled() || total >= 16 * 1024 * 1024 { break; }
            let name = e.file_name().to_string_lossy().into_owned();
            if name.parse::<u32>().is_err() { continue; }
            let p = e.path().join("stack");
            if let Ok(t) = std::fs::read_to_string(&p) {
                if t.trim().is_empty() { continue; }
                if total + t.len() as u64 > 16 * 1024 * 1024 { continue; }
                total += t.len() as u64;
                count += 1;
                let dest = format!("kernel/stacks/{name}_stack.txt");
                let _ = ctx.write_bytes(&dest, t.as_bytes(), Some(&format!("/proc/{name}/stack")), false, false);
            }
        }
    }
    if count == 0 {
        ctx.emit_job_status(ArtifactStatus::NotApplicable, Some("CAP_MISSING"), Some("no /proc/<pid>/stack files readable (requires root and kernel stack visibility)"));
    }
}

pub fn audit(ctx: &mut CollectorContext) {
    let mut status_val = None;
    let mut rules_written = 0u64;
    let mut err_note: Option<String> = None;

    match netlink::sys::NlSocket::open(netlink::NETLINK_AUDIT) {
        Ok(mut nl) => {
            match nl.query(netlink::AUDIT_GET, &[0u8; 40], Duration::from_secs(3)) {
                Ok((msgs, _)) => {
                    for (t, b) in msgs {
                        if t == netlink::AUDIT_GET {
                            if let Some(st) = netlink::parse_audit_status(&b) {
                                status_val = Some(serde_json::to_value(st).unwrap_or_default());
                            }
                        }
                    }
                }
                Err(e) => {
                    err_note = Some(format!("AUDIT_GET error: {e}"));
                    ctx.degrade(format!("audit netlink AUDIT_GET failed: {e}"), "AUDIT", Some("NETLINK_AUDIT"));
                }
            }
            match nl.audit_rules_dump() {
                Ok((msgs, _)) => {
                    let mut lines = String::new();
                    for (t, b) in &msgs {
                        if *t == netlink::NLMSG_DONE || *t == netlink::NLMSG_ERROR { continue; }
                        lines.push_str(&format!("{{\"msg_type\":{},\"raw_hex\":\"{}\"}}\n", t, hex_lower(b)));
                        rules_written += 1;
                    }
                    if !lines.is_empty() {
                        let _ = ctx.write_bytes("audit/audit_rules_raw.jsonl", lines.as_bytes(), Some("AUDIT_LIST_RULES"), false, false);
                    }
                }
                Err(e) => ctx.degrade(format!("AUDIT_LIST_RULES failed: {e}"), "AUDIT", Some("NETLINK_AUDIT")),
            }
        }
        Err(e) => {
            err_note = Some(e.to_string());
            ctx.degrade(format!("cannot open NETLINK_AUDIT socket: {e}"), "AUDIT", None);
        }
    }

    let _ = ctx.write_json("audit/audit_status.json", &json!({
        "audit_status": status_val,
        "audit_rules_dump_count": rules_written,
        "note": if status_val.is_none() { err_note } else { None },
    }), Some("NETLINK_AUDIT"), false);

    if status_val.is_none() && rules_written == 0 {
        ctx.emit_job_status(ArtifactStatus::NotApplicable, Some("CAP_MISSING"), Some("audit netlink status/rules not readable (kernel CONFIG_AUDIT or CAP_AUDIT_CONTROL absent)"));
    }
}

pub fn firewall(ctx: &mut CollectorContext) {
    let mut proc_txt = String::new();
    for p in ["/proc/net/ip_tables_names", "/proc/net/ip_tables_matches", "/proc/net/ip_tables_targets"] {
        if let Ok(t) = std::fs::read_to_string(p) {
            proc_txt.push_str(&format!("== {p} ==\n{t}\n"));
        }
    }
    if !proc_txt.trim().is_empty() {
        let _ = ctx.write_bytes("network/firewall_proc_tables.txt", proc_txt.as_bytes(), Some("/proc/net"), false, false);
    }

    // nftables netlink raw GETTABLE and GETCHAIN (NETLINK_NETFILTER = 12, subsys nftables 10)
    let mut nft_tables = 0u64;
    let mut nft_chains = 0u64;
    if let Ok(mut nl) = netlink::sys::NlSocket::open(12) {
        let nfgen = [0u8, 0, 0, 0]; // nfgen_family=AF_UNSPEC, version=0, res_id=0 BE
        for (msg_no, bucket, label) in [(0u16, "nft_tables_raw.jsonl", "tables"), (3u16, "nft_chains_raw.jsonl", "chains")] {
            let msg_type = ((10u16) << 8) | msg_no;
            match nl.dump(msg_type, &nfgen, Duration::from_secs(4)) {
                Ok((msgs, intr)) => {
                    if intr { ctx.degrade(format!("nftables {label} netlink dump interrupted"), "NETLINK", None); }
                    let mut lines = String::new();
                    for (t, b) in msgs {
                        if t == netlink::NLMSG_DONE || t == netlink::NLMSG_ERROR { continue; }
                        lines.push_str(&format!("{{\"nl_type\":{},\"raw_hex\":\"{}\"}}\n", t, hex_lower(&b)));
                        if msg_no == 0 { nft_tables += 1; } else { nft_chains += 1; }
                    }
                    if !lines.is_empty() {
                        let _ = ctx.write_bytes(&format!("network/{bucket}"), lines.as_bytes(), Some("nf_tables netlink"), false, false);
                    }
                }
                Err(e) => ctx.degrade(format!("nf_tables netlink {label} dump failed: {e}"), "NETLINK", None),
            }
        }
    } else {
        ctx.degrade("cannot open NETLINK_NETFILTER socket", "NETLINK", None);
    }

    let ufw = ctx.mirror_into("/etc/ufw", "raw", 32 << 20, 4 << 20, false, None);
    let fw = ctx.mirror_into("/etc/firewalld", "raw", 32 << 20, 4 << 20, false, None);
    ctx.copy_logical("/proc/net/ip_tables_names", 1 << 20, false, false).ok();
    let _ = ctx.write_json("network/firewall_summary.json", &json!({
        "nft_table_records": nft_tables,
        "nft_chain_records": nft_chains,
        "ufw_files_copied": ufw.copied,
        "firewalld_files_copied": fw.copied,
        "nft_note": "Raw nf_tables netlink table/chain headers preserved (raw_hex); rule expressions decode offline",
    }), Some("/etc/ufw"), false);
}
