use std::collections::{BTreeMap, HashMap};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use linuxinfosc_core::hash::{HashKind};
use linuxinfosc_core::spec::Profile;
use linuxinfosc_platform::bdb::extract_bdb_values;
use linuxinfosc_platform::cfg_parse::{self, parse_pam_line, parse_vfs_cap_data};
use linuxinfosc_platform::pkg_parse;
use linuxinfosc_platform::sqlite_ro::{SqliteReader, SqlValue};
use linuxinfosc_platform::oslinux;
use linuxinfosc_report::ArtifactStatus;
use serde_json::{json, Value};

use crate::ctx::{read_small_text, CollectorContext};

pub fn sysctl(ctx: &mut CollectorContext) {
    let mut runtime = serde_json::Map::new();
    let keys = [
        "kernel/core_pattern", "kernel/yama/ptrace_scope", "kernel/kptr_restrict", "kernel/dmesg_restrict",
        "kernel/unprivileged_bpf_disabled", "kernel/modules_disabled", "kernel/sysrq", "kernel/perf_event_paranoid",
        "kernel/randomize_va_space", "net/ipv4/ip_forward", "net/ipv4/conf/all/rp_filter", "fs/suid_dumpable",
        "fs/protected_symlinks", "fs/protected_hardlinks", "user/max_user_namespaces",
    ];
    for k in keys {
        let lp = format!("/proc/sys/{k}");
        if let Some(v) = read_small_text(&ctx.resolve_src(&lp), 4096) {
            runtime.insert(k.to_string(), Value::String(v.trim().to_string()));
        }
    }
    let _ = ctx.write_json("config/sysctl_runtime.json", &Value::Object(runtime), Some("/proc/sys"), false);
    ctx.copy_logical("/etc/sysctl.conf", 8 << 20, false, false).ok();
    for d in ["/etc/sysctl.d", "/run/sysctl.d", "/usr/lib/sysctl.d", "/lib/sysctl.d"] {
        ctx.mirror_into(d, "raw", 16 << 20, u64::MAX, false, None);
    }
}

pub fn security_policy(ctx: &mut CollectorContext) {
    let se = oslinux::selinux_status();
    ctx.copy_logical("/etc/selinux/config", 1 << 20, false, false).ok();
    for f in ["/etc/security/limits.conf", "/etc/security/access.conf", "/etc/security/pam_env.conf",
              "/etc/security/faillock.conf", "/etc/security/pwhistory.conf", "/etc/fapolicyd/fapolicyd.conf",
              "/etc/fapolicyd/fapolicyd-rules.txt"] {
        ctx.copy_logical(f, 8 << 20, false, false).ok();
    }
    ctx.mirror_into("/etc/security/limits.d", "raw", 16 << 20, u64::MAX, false, None);
    ctx.mirror_into("/etc/fapolicyd/rules.d", "raw", 16 << 20, u64::MAX, false, None);
    ctx.mirror_into("/etc/fapolicyd/trust", "raw", 16 << 20, u64::MAX, false, None);
    ctx.mirror_into("/etc/kysec", "raw", 16 << 20, u64::MAX, false, None);
    let aa = std::fs::read_to_string("/sys/module/apparmor/parameters/enabled").ok().map(|s| s.trim().to_string());
    let _ = ctx.write_json("config/security_policy.json", &json!({
        "lsm_status": se,
        "apparmor_param": aa,
        "apparmor_profiles_listing": read_small_text(Path::new("/sys/kernel/security/apparmor/profiles"), 1 << 20),
        "fapolicyd_present": Path::new("/etc/fapolicyd").exists(),
        "kysec_present": Path::new("/etc/kysec").exists(),
    }), Some("/etc/security"), false);
}

pub fn pam(ctx: &mut CollectorContext) {
    let resolved_pam = ctx.resolve_src("/etc/pam.d");
    if !resolved_pam.is_dir() {
        ctx.emit_job_status(ArtifactStatus::NotApplicable, Some("NOT_APPLICABLE"), Some("/etc/pam.d not present"));
        return;
    }
    ctx.mirror_into("/etc/pam.d", "raw", 32 << 20, u64::MAX, false, None);

    let mut jsonl_items = Vec::new();
    if let Ok(rd) = std::fs::read_dir(&resolved_pam) {
        for e in rd.flatten() {
            if !e.path().is_file() { continue; }
            if let Ok(t) = ctx.read_regular_text(&e.path(), 16 << 20) {
                for line in t.lines() {
                    if let Some(r) = parse_pam_line(line) {
                        jsonl_items.push(json!({
                            "service": e.file_name().to_string_lossy(),
                            "kind": r.kind, "control": r.control, "module": r.module, "args": r.args,
                        }));
                    }
                }
            }
        }
    }
    let _ = ctx.write_jsonl("config/pam_rules.jsonl", &jsonl_items, Some("/etc/pam.d"));

    // PAM module binary hashes for offline package/integrity cross-check
    let mut module_hashes = BTreeMap::new();
    let dirs = ["/lib/security", "/lib64/security", "/usr/lib/security", "/usr/lib64/security",
                "/lib/x86_64-linux-gnu/security", "/usr/lib/x86_64-linux-gnu/security", "/lib/aarch64-linux-gnu/security"];
    for d in dirs {
        let rd_path = ctx.resolve_src(d);
        if let Ok(rd) = std::fs::read_dir(&rd_path) {
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().into_owned();
                if !name.starts_with("pam_") || !name.ends_with(".so") { continue; }
                if let Ok(mut f) = std::fs::File::open(e.path()) {
                    let mut h = HashKind::sha256();
                    let mut buf = [0u8; 65536];
                    while let Ok(n) = f.read(&mut buf) {
                        if n == 0 { break; }
                        h.update(&buf[..n]);
                    }
                    let logical = format!("{d}/{name}");
                    let mut entry = serde_json::Map::new();
                    entry.insert("sha256".into(), Value::String(h.finalize_hex()));
                    if let Ok(m) = e.metadata() {
                        entry.insert("size".into(), json!(m.len()));
                    }
                    module_hashes.insert(logical, Value::Object(entry));
                }
            }
        }
    }
    let _ = ctx.write_json("config/pam_modules_sha256.json", &json!(module_hashes), Some("/lib/security"), false);
}

pub fn ssh(ctx: &mut CollectorContext) {
    for f in ["/etc/ssh/sshd_config", "/etc/ssh/ssh_config", "/etc/ssh/sshrc", "/etc/ssh/moduli"] {
        ctx.copy_logical(f, 16 << 20, false, false).ok();
    }
    ctx.mirror_into("/etc/ssh/sshd_config.d", "raw", 16 << 20, u64::MAX, false, None);
    ctx.mirror_into("/etc/ssh/ssh_config.d", "raw", 16 << 20, u64::MAX, false, None);

    // Host keys: always public .pub and moduli; private host keys follow sensitive policy
    if let Ok(rd) = std::fs::read_dir(ctx.resolve_src("/etc/ssh")) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if name.starts_with("ssh_host_") && name.ends_with("_key.pub") {
                let logical = format!("/etc/ssh/{name}");
                ctx.copy_logical(&logical, 1 << 20, false, false).ok();
            } else if name.starts_with("ssh_host_") && name.ends_with("_key") {
                let logical = format!("/etc/ssh/{name}");
                if ctx.sensitive_full() {
                    ctx.copy_logical(&logical, 1 << 20, false, true).ok();
                } else if let Ok(m) = std::fs::metadata(e.path()) {
                    let entry = json!({"path": logical, "size": m.len(), "mode": format!("{:o}", { use std::os::unix::fs::MetadataExt; m.mode() & 0o7777 }), "contains_private_key": true, "collected": false});
                    let _ = ctx.write_json(&format!("config/private_key_meta_{name}.json"), &entry, Some(&logical), true);
                }
            }
        }
    }

    let off_root_for_inc = ctx.opts.offline_root.clone();
    let loader = move |pat: &str| -> Vec<(String, String)> {
        let pat_clean = pat.trim_matches('"');
        let pat_abs = if pat_clean.starts_with('/') { pat_clean.to_string() } else { format!("/etc/ssh/{pat_clean}") };
        let resolved_pat = match &off_root_for_inc {
            Some(r) => r.join(pat_abs.trim_start_matches('/')).to_string_lossy().into_owned(),
            None => pat_abs.clone(),
        };
        cfg_parse::glob_dir(&resolved_pat).into_iter().filter_map(|p| {
            std::fs::read_to_string(&p).ok().map(|t| (p.to_string_lossy().into_owned(), t))
        }).collect()
    };
    if let Some(main_txt) = read_small_text(&ctx.resolve_src("/etc/ssh/sshd_config"), 4 << 20) {
        let parsed = cfg_parse::parse_sshd_config_with_includes(&main_txt, &loader);
        let _ = ctx.write_json("config/sshd_effective_offline.json", &parsed, Some("/etc/ssh/sshd_config"), false);
    }
    if let Some(main_txt) = read_small_text(&ctx.resolve_src("/etc/ssh/ssh_config"), 4 << 20) {
        let parsed = cfg_parse::parse_sshd_config_with_includes(&main_txt, &loader);
        let _ = ctx.write_json("config/ssh_client_config_offline.json", &parsed, Some("/etc/ssh/ssh_config"), false);
    }
}

pub fn sudo(ctx: &mut CollectorContext) {
    let s1 = ctx.mirror_into("/etc/sudoers.d", "raw", 16 << 20, u64::MAX, false, None);
    ctx.copy_logical("/etc/sudoers", 16 << 20, false, false).ok();
    ctx.copy_logical("/etc/doas.conf", 4 << 20, false, false).ok();

    let mut out = Vec::new();
    let mut directives = Vec::new();
    let read_files: Vec<PathBuf> = {
        let mut v = Vec::new();
        if ctx.resolve_src("/etc/sudoers").is_file() { v.push(ctx.resolve_src("/etc/sudoers")); }
        if let Ok(rd) = std::fs::read_dir(ctx.resolve_src("/etc/sudoers.d")) {
            let mut paths: Vec<PathBuf> = rd.flatten().map(|e| e.path()).filter(|p| p.is_file()).collect();
            paths.sort();
            v.extend(paths);
        }
        v
    };
    let can_read_any = !read_files.is_empty();
    for f in read_files {
        let logical = ctx.logical_of(&f);
        match std::fs::read_to_string(&f) {
            Ok(txt) => {
                let parsed = cfg_parse::parse_sudoers_text(&txt, &logical);
                directives.extend(parsed.directives);
                for r in parsed.rules {
                    out.push(serde_json::to_value(r).unwrap_or_default());
                }
            }
            Err(e) => ctx.fail_io("read sudoers", &f, e),
        }
    }
    let _ = ctx.write_jsonl("config/sudo_rules.jsonl", &out, Some("/etc/sudoers"));
    let _ = ctx.write_json("config/sudo_directives.json", &json!({ "includes_directives": directives, "sudoers_d_files_copied": s1.copied }), Some("/etc/sudoers"), false);

    if !can_read_any && out.is_empty() {
        ctx.emit_job_status(ArtifactStatus::NotApplicable, Some("CAP_MISSING"), Some("/etc/sudoers and /etc/sudoers.d not readable"));
    }
}

pub fn accounts(ctx: &mut CollectorContext) {
    ctx.copy_logical("/etc/passwd", 16 << 20, false, false).ok();
    ctx.copy_logical("/etc/group", 16 << 20, false, false).ok();

    #[derive(serde::Serialize)]
    struct Acct {
        name: String, uid: u32, gid: u32, gecos: String, home: String, shell: String,
        passwd_state: String, last_chg_days: Option<i64>, expire_days: Option<i64>,
    }

    let passwd_txt = read_small_text(&ctx.resolve_src("/etc/passwd"), 16 << 20).unwrap_or_default();
    let mut accounts_vec: Vec<Acct> = passwd_txt.lines().filter_map(|l| {
        let f: Vec<&str> = l.split(':').collect();
        if f.len() < 7 || f[0].starts_with('#') { return None; }
        Some(Acct {
            name: f[0].into(), uid: f[2].parse().unwrap_or(0), gid: f[3].parse().unwrap_or(0),
            gecos: f[4].into(), home: f[5].into(), shell: f[6].into(),
            passwd_state: "unknown".into(), last_chg_days: None, expire_days: None,
        })
    }).collect();

    let mut shadow_readable = false;
    if ctx.sensitive_full() {
        ctx.copy_logical("/etc/shadow", 16 << 20, false, true).ok();
        ctx.copy_logical("/etc/gshadow", 16 << 20, false, true).ok();
    }
    if let Some(sh_txt) = read_small_text(&ctx.resolve_src("/etc/shadow"), 32 << 20) {
        shadow_readable = true;
        let mut states: HashMap<String, (String, Option<i64>, Option<i64>)> = HashMap::new();
        for l in sh_txt.lines() {
            let f: Vec<&str> = l.split(':').collect();
            if f.len() < 2 || f[0].is_empty() { continue; }
            let st = if f[1].is_empty() { "empty" }
                else if f[1] == "!!" { "nologin-hash" }
                else if f[1].starts_with('!') || f[1].starts_with('*') { "locked" }
                else { "set" };
            let last_chg = f.get(2).and_then(|s| s.parse::<i64>().ok());
            let exp = f.get(7).and_then(|s| s.parse::<i64>().ok());
            states.insert(f[0].to_string(), (st.to_string(), last_chg, exp));
        }
        for a in &mut accounts_vec {
            if let Some((st, lc, ex)) = states.get(&a.name) {
                a.passwd_state = st.clone();
                a.last_chg_days = *lc;
                a.expire_days = *ex;
            }
        }
        if let Ok(meta) = std::fs::metadata(ctx.resolve_src("/etc/shadow")) {
            let meta_info = json!({"size": meta.len(), "mtime_ns": meta.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_nanos() as i64), "line_count": sh_txt.lines().count(), "hash_content_copied": ctx.sensitive_full()});
            let _ = ctx.write_json("config/shadow_metadata.json", &meta_info, Some("/etc/shadow"), false);
        }
    } else {
        ctx.degrade("/etc/shadow unreadable: password states marked unknown", "PRIVILEGE", Some("/etc/shadow"));
    }

    let group_txt = read_small_text(&ctx.resolve_src("/etc/group"), 16 << 20).unwrap_or_default();
    let groups: Vec<Value> = group_txt.lines().filter_map(|l| {
        let f: Vec<&str> = l.split(':').collect();
        if f.len() < 3 { return None; }
        Some(json!({"name": f[0], "gid": f[2].parse::<u32>().unwrap_or(0), "members": f.get(3).map(|m| m.split(',').filter(|x| !x.is_empty()).collect::<Vec<_>>()).unwrap_or_default()}))
    }).collect();

    ctx.mirror_into("/etc/sssd", "raw", 32 << 20, u64::MAX, false, None);
    let sssd_cache = ctx.mirror_into("/var/lib/sss/db", "raw", 256 << 20, u64::MAX, true, None);

    let _ = ctx.write_jsonl("config/accounts_parsed.jsonl", &accounts_vec.iter().map(|a| json!({
        "name": a.name, "uid": a.uid, "gid": a.gid, "gecos": a.gecos, "home": a.home, "shell": a.shell,
        "passwd_state": a.passwd_state, "last_chg_days": a.last_chg_days, "expire_days": a.expire_days,
    })).collect::<Vec<_>>(), Some("/etc/passwd"));
    let _ = ctx.write_json("config/groups.json", &json!(groups), Some("/etc/group"), false);
    let _ = ctx.write_json("config/accounts_summary.json", &json!({
        "account_count": accounts_vec.len(),
        "uid0_count": accounts_vec.iter().filter(|a| a.uid == 0).count(),
        "shadow_readable": shadow_readable,
        "sensitive_policy": if ctx.sensitive_full() { "full" } else { "metadata-only" },
        "sssd_cache_files_copied": sssd_cache.copied,
        "note": "SSSD .ldb cache copied for offline AD/LDAP user resolution; no target NSS .so modules dlopen'ed",
    }), Some("/etc/passwd"), false);

    let mut txt = format!("账号数: {} (UID=0 数量: {})  shadow可读: {}\n", accounts_vec.len(), accounts_vec.iter().filter(|a| a.uid == 0).count(), shadow_readable);
    txt.push_str("UID\tNAME\tPASSWD_STATE\tSHELL\tHOME\n");
    for a in &accounts_vec {
        txt.push_str(&format!("{}\t{}\t{}\t{}\t{}\n", a.uid, a.name, a.passwd_state, a.shell, a.home));
    }
    ctx.readable.push(("03-users.txt".into(), txt));
}

pub fn in_check_scope(path: &str) -> bool {
    let std_bin = ["/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/"].iter().any(|p| path.starts_with(p));
    if std_bin { return true; }
    if path.contains("/security/pam_") && path.ends_with(".so") { return true; }
    let fname = path.rsplit('/').next().unwrap_or("");
    fname.starts_with("ld-linux") || fname.starts_with("ld-musl") || fname.starts_with("libc.so.") || fname == "sshd" || fname == "sudo" || fname == "login"
}

fn digest_file_linux(path: &Path, algo: &str, cancel: &linuxinfosc_core::CancelToken) -> Option<String> {
    let (mut f, _) = oslinux::open_file_safe(path, true).ok()?;
    let mut h = HashKind::by_name(algo)?;
    let mut buf = [0u8; 256 * 1024];
    loop {
        if cancel.is_cancelled() { return None; }
        let n = f.read(&mut buf).ok()?;
        if n == 0 { break; }
        h.update(&buf[..n]);
    }
    Some(h.finalize_hex())
}

pub fn packages(ctx: &mut CollectorContext) {
    let dpkg_info = ctx.resolve_src("/var/lib/dpkg/info");
    let rpm_dirs = ["/var/lib/rpm", "/usr/lib/sysimage/rpm"];
    let rpm_dir_hit = rpm_dirs.iter().find(|d| ctx.resolve_src(d).is_dir()).copied();
    let pacman_local = ctx.resolve_src("/var/lib/pacman/local");
    let apk_installed = ctx.resolve_src("/lib/apk/db/installed");

    let mut installed = Vec::new();
    let mut expected: Vec<pkg_parse::ExpectedFile> = Vec::new();
    let mut manager = "unknown".to_string();
    let mut raw_db_copied = 0u64;

    if dpkg_info.is_dir() {
        manager = "dpkg".into();
        if let Ok(t) = std::fs::read_to_string(ctx.resolve_src("/var/lib/dpkg/status")) {
            installed = pkg_parse::parse_dpkg_status(&t);
        }
        ctx.copy_logical("/var/lib/dpkg/status", 128 << 20, false, false).ok();
        ctx.copy_logical("/var/lib/dpkg/diversions", 16 << 20, false, false).ok();
        raw_db_copied += 1;
        let mut map: HashMap<String, String> = HashMap::new();
        if let Ok(rd) = std::fs::read_dir(&dpkg_info) {
            for e in rd.flatten() {
                if ctx.cancel.is_cancelled() { break; }
                if !e.file_name().to_string_lossy().ends_with(".md5sums") { continue; }
                if let Ok(t) = ctx.read_regular_text(&e.path(), 64 << 20) {
                    for (p, md5) in pkg_parse::parse_dpkg_md5sums(&t) {
                        map.insert(p.clone(), md5.clone());
                        expected.push(pkg_parse::ExpectedFile {
                            path: p, digest: md5, algo: "md5".into(), mode: None, size: None, flags: None, skip_verify: false,
                        });
                    }
                }
            }
        }
        let _ = map;
    } else if let Some(rdir) = rpm_dir_hit {
        manager = "rpm".into();
        let base_resolved = ctx.resolve_src(rdir);
        let logical_base = rdir;
        for cand in ["rpmdb.sqlite", "Packages", "Packages.db"] {
            let p = base_resolved.join(cand);
            if !p.is_file() { continue; }
            let logical_file = format!("{logical_base}/{cand}");
            ctx.copy_logical(&logical_file, u64::MAX, false, false).ok();
            for ext in ["-wal", "-shm"] {
                if base_resolved.join(format!("{cand}{ext}")).is_file() {
                    ctx.copy_logical(&format!("{logical_file}{ext}"), 64 << 20, false, false).ok();
                }
            }
            raw_db_copied += 1;
            if let Ok(data) = std::fs::read(&p) {
                let mut blobs: Vec<Vec<u8>> = Vec::new();
                if cand == "rpmdb.sqlite" {
                    if let Ok(db) = SqliteReader::open(&data) {
                        if let Ok(Some((root, _))) = db.find_table("Packages") {
                            if let Ok(rows) = db.read_table(root) {
                                for row in rows {
                                    for v in row {
                                        if let SqlValue::Blob(b) = v { blobs.push(b.clone()); }
                                    }
                                }
                            }
                        }
                    }
                } else {
                    let _ = extract_bdb_values(&data, |b| blobs.push(b.to_vec()));
                }
                for b in &blobs {
                    match pkg_parse::parse_rpm_header(b) {
                        Ok(pkg) if !pkg.name.is_empty() => {
                            installed.push(pkg_parse::InstalledPkg {
                                name: pkg.name, version: pkg.version, release: Some(pkg.release), arch: pkg.arch,
                                install_time: pkg.install_time, manager: "rpm".into(), status: "installed".into(),
                            });
                            for f in pkg.files {
                                expected.push(f);
                            }
                        }
                        _ => {}
                    }
                }
            }
            break; // use first found rpmdb backend
        }
    } else if pacman_local.is_dir() {
        manager = "pacman".into();
        if let Ok(rd) = std::fs::read_dir(&pacman_local) {
            for e in rd.flatten() {
                if ctx.cancel.is_cancelled() { break; }
                let dpath = e.path().join("desc");
                let fpath = e.path().join("files");
                if let (Ok(dtxt), Ok(ftxt)) = (std::fs::read_to_string(dpath), std::fs::read_to_string(fpath)) {
                    let (pkg, files) = pkg_parse::parse_pacman_desc_files(&dtxt, &ftxt);
                    if let Some(p) = pkg { installed.push(p); }
                    for (p, dig) in files {
                        let (algo, hex) = dig.as_deref().and_then(|s| s.split_once(':')).unwrap_or(("", ""));
                        let ok_dig = matches!(algo, "md5" | "sha256");
                        expected.push(pkg_parse::ExpectedFile {
                            path: p, digest: hex.to_string(), algo: algo.to_string(),
                            mode: None, size: None, flags: None, skip_verify: !ok_dig || hex.is_empty(),
                        });
                    }
                }
            }
        }
    } else if apk_installed.is_file() {
        manager = "apk".into();
        ctx.copy_logical("/lib/apk/db/installed", 128 << 20, false, false).ok();
        if let Ok(t) = std::fs::read_to_string(&apk_installed) {
            let (pks, files) = pkg_parse::parse_apk_installed(&t);
            installed = pks;
            expected = files;
        }
    }

    if manager == "rpm" && installed.is_empty() {
        ctx.degrade("rpmdb file copied but 0 packages parsed (unsupported backend such as SUSE NDB or format mismatch); raw rpmdb preserved for offline analysis", "PACKAGE", None);
    }
    if manager == "unknown" {
        ctx.emit_job_status(ArtifactStatus::NotApplicable, Some("NOT_APPLICABLE"), Some("no supported package database (dpkg/rpm/pacman/apk) found"));
        return;
    }

    let _ = ctx.write_jsonl("baseline/installed_packages.jsonl", &installed, Some("/var/lib/dpkg/status"));
    ctx.copy_logical("/etc/alpine-release", 64, false, false).ok();

    let scope_dirs_filter = |path: &str| -> bool { in_check_scope(path) };
    let narrow_lite = ctx.opts.profile == Profile::Lite;
    let max_checks: usize = if narrow_lite { 20_000 } else { 150_000 };

    let mut checked = 0usize;
    let mut skipped_out_of_scope = 0usize;
    let mut skipped_flags = 0usize;
    let mut unreadable = 0usize;
    let mut tampered = Vec::new();
    let mut missing = Vec::new();

    for f in &expected {
        if ctx.cancel.is_cancelled() { break; }
        if checked >= max_checks { break; }
        if f.skip_verify {
            skipped_flags += 1;
            continue;
        }
        if !scope_dirs_filter(&f.path) {
            skipped_out_of_scope += 1;
            continue;
        }
        let full = ctx.resolve_src(&f.path);
        if !full.exists() {
            missing.push(json!({"path": f.path, "expected_digest": f.digest, "algo": f.algo}));
            continue;
        }
        let start_check = Instant::now();
        match digest_file_linux(&full, &f.algo, &ctx.cancel) {
            Some(actual) => {
                checked += 1;
                if !actual.eq_ignore_ascii_case(&f.digest) {
                    tampered.push(json!({
                        "path": f.path, "algo": f.algo, "expected": f.digest, "actual": actual,
                        "digest_match_check_ms": start_check.elapsed().as_millis() as u64,
                    }));
                }
            }
            None => unreadable += 1,
        }
    }

    let _ = ctx.write_jsonl("baseline/tampered_files.jsonl", &tampered, Some("package_baseline"));
    let _ = ctx.write_jsonl("baseline/missing_files.jsonl", &missing, Some("package_baseline"));
    let _ = ctx.write_json("baseline/summary.json", &json!({
        "package_manager": manager,
        "packages_parsed": installed.len(),
        "expected_file_entries": expected.len(),
        "files_checked_digest": checked,
        "skipped_out_of_scope": skipped_out_of_scope,
        "skipped_config_ghost_or_no_digest_flags": skipped_flags,
        "unreadable_files": unreadable,
        "tampered_count": tampered.len(),
        "missing_count": missing.len(),
        "raw_db_files_copied": raw_db_copied,
    }), None, false);
}

pub fn capabilities(ctx: &mut CollectorContext) {
    let strict = ctx.opts.profile == Profile::Strict;
    let dirs: Vec<&str> = if strict {
        vec!["/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin", "/lib", "/lib64", "/usr/lib"]
    } else {
        vec!["/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin"]
    };
    let max_files = if strict { 300_000 } else { 60_000 };
    let deadline = Instant::now() + Duration::from_secs(if strict { 600 } else { 60 });

    let mut rows = Vec::new();
    let mut files_seen = 0usize;
    let mut suid_count = 0usize;
    let mut fcap_count = 0usize;

    for d in dirs {
        let root = ctx.resolve_src(d);
        if !root.is_dir() { continue; }
        let mut stack = vec![root];
        while let Some(cur) = stack.pop() {
            if files_seen >= max_files || Instant::now() >= deadline || ctx.cancel.is_cancelled() { break; }
            let Ok(rd) = std::fs::read_dir(&cur) else { continue };
            for e in rd.flatten() {
                let p = e.path();
                let Ok(lm) = std::fs::symlink_metadata(&p) else { continue };
                if lm.is_dir() { stack.push(p); continue; }
                if !lm.is_file() { continue; }
                files_seen += 1;
                #[allow(unused)]
                use std::os::unix::fs::PermissionsExt as _;
                let mode = lm.permissions().mode() & 0o7777;
                let is_suid = (mode & 0o4000) != 0;
                let is_sgid = (mode & 0o2000) != 0;
                if is_suid { suid_count += 1; }

                let caps_raw = oslinux::get_xattr_path(&p, "security.capability").ok().flatten();
                let caps = caps_raw.as_deref().and_then(parse_vfs_cap_data);
                if caps.is_some() { fcap_count += 1; }

                if is_suid || is_sgid || caps.is_some() {
                    rows.push(json!({
                        "path": ctx.logical_of(&p),
                        "mode_octal": format!("{:04o}", mode),
                        "suid": is_suid,
                        "sgid": is_sgid,
                        "file_caps": caps,
                    }));
                }
            }
        }
    }

    let _ = ctx.write_jsonl("baseline/capabilities_and_suid.jsonl", &rows, Some("/usr/bin"));

    let mut flag_rows = Vec::new();
    for p in ["/etc/passwd", "/etc/shadow", "/etc/ld.so.preload", "/etc/crontab", "/etc/ssh/sshd_config", "/root"] {
        let rp = ctx.resolve_src(p);
        if let Some(flags) = oslinux::fs_flags_path(&rp) {
            flag_rows.push(json!({
                "path": p, "fs_flags_hex": format!("{flags:#x}"),
                "immutable_flag": (flags & 0x10) != 0,
                "append_only_flag": (flags & 0x20) != 0,
            }));
        }
    }
    let _ = ctx.write_json("baseline/critical_file_fs_flags.json", &json!(flag_rows), Some("/etc/passwd"), false);
    let _ = ctx.write_json("baseline/capabilities_summary.json", &json!({
        "files_scanned": files_seen, "suid_files": suid_count, "files_with_file_caps_xattr": fcap_count,
        "suid_or_fcap_rows_written": rows.len(), "strict_wide_scan": strict,
    }), Some("/usr/bin"), false);
}
