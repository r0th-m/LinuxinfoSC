use std::path::{Path, PathBuf};

use linuxinfosc_core::spec::LogsPolicy;
use linuxinfosc_platform::oslinux;
use linuxinfosc_platform::utmp;
use linuxinfosc_report::{ArtifactRecord, ArtifactStatus};
use serde_json::{json, Value};

use crate::ctx::CollectorContext;

fn log_budget_total(ctx: &CollectorContext) -> u64 {
    if ctx.opts.logs_policy == LogsPolicy::Full {
        return u64::MAX;
    }
    let avail = oslinux::statvfs_path(&ctx.evidence_dir).map(|s| s.avail_bytes).unwrap_or(4 << 30);
    let cap = (4u64 << 30).min(avail / 2);
    cap
}

fn emit_log_budget_skip(ctx: &mut CollectorContext, logical_src: &str, size: u64, reason_note: &str) {
    let mut r = ArtifactRecord::status_only(&ctx.id.clone(), ArtifactStatus::Skipped, Some("LOG_BUDGET"), Some(reason_note));
    r.source_path = Some(logical_src.to_string());
    r.source_size = Some(size);
    r.size = 0;
    ctx.push_record(r);
}

fn list_files_direct(dir: &Path) -> Vec<(PathBuf, u64)> {
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_file() {
                let sz = e.metadata().map(|m| m.len()).unwrap_or(0);
                out.push((p, sz));
            }
        }
    }
    out
}

fn list_files_recursive(dir: &Path, max_entries: usize) -> Vec<(PathBuf, u64)> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        if out.len() >= max_entries { break; }
        if let Ok(rd) = std::fs::read_dir(&d) {
            for e in rd.flatten() {
                let p = e.path();
                if p.is_dir() { stack.push(p); } else if p.is_file() {
                    let sz = e.metadata().map(|m| m.len()).unwrap_or(0);
                    out.push((p, sz));
                }
            }
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

pub fn auditd(ctx: &mut CollectorContext) {
    let etc_audit = ctx.resolve_src("/etc/audit");
    let var_audit = ctx.resolve_src("/var/log/audit");
    if !etc_audit.exists() && !var_audit.exists() {
        ctx.emit_job_status(ArtifactStatus::NotApplicable, Some("NOT_APPLICABLE"), Some("/etc/audit and /var/log/audit both absent (auditd not installed)"));
        return;
    }
    if etc_audit.is_dir() {
    }
    ctx.mirror_into("/etc/audit", "raw", 32 << 20, u64::MAX, false, None);

    let policy = ctx.opts.logs_policy;
    let share_budget = log_budget_total(ctx) / 2; // half to auditd, rest shared by journal/syslog
    let mut used = 0u64;
    let mut copied_files = 0u64;
    let mut budget_skipped = 0u64;
    let mut unreadable = 0u64;
    let mut inventory = Vec::new();

    for (p, sz) in list_files_recursive(&var_audit, 10_000) {
        let logical = ctx.logical_of(&p);
        inventory.push(json!({"source_path": logical, "size": sz, "dest_mirror": format!("raw{logical}")}));
        if policy == LogsPolicy::Inventory {
            continue;
        }
        if share_budget != u64::MAX && used + sz > share_budget {
            budget_skipped += 1;
            emit_log_budget_skip(ctx, &logical, sz, &format!("auditd log budget exceeded ({used} + {sz} > {share_budget}); full source listed in inventory"));
            continue;
        }
        match ctx.copy_one(&p, &format!("raw{logical}"), u64::MAX, false, false) {
            Ok(n) => { used += n; copied_files += 1; }
            Err(_) => unreadable += 1,
        }
    }

    let _ = ctx.write_jsonl("logs/auditd_inventory.jsonl", &inventory, Some("/var/log/audit"));
    let status_txt = format!(
        "auditd status summary\netc_audit_present={}\nvar_audit_present={}\nfiles_copied={}\nbytes_copied={}\nbudget_skipped={}\nunreadable={}\npolicy={}\n",
        etc_audit.exists(), var_audit.exists(), copied_files, used, budget_skipped, unreadable, format!("{:?}", policy)
    );
    let _ = ctx.write_bytes("logs/auditd_STATUS.txt", status_txt.as_bytes(), Some("/var/log/audit"), false, false);
    if copied_files == 0 && var_audit.exists() && policy == LogsPolicy::Full {
        ctx.degrade("no audit.log files could be copied", "PRIVILEGE", Some("/var/log/audit"));
    }
}

pub fn journal(ctx: &mut CollectorContext) {
    let mut entries: Vec<(PathBuf, u64, &'static str)> = Vec::new();
    for (dir, tag) in [("/var/log/journal", "persistent"), ("/run/log/journal", "runtime")] {
        let rp = ctx.resolve_src(dir);
        for (p, sz) in list_files_recursive(&rp, 20_000) {
            if p.extension().map(|e| e == "journal" || e.to_string_lossy().starts_with("journal")).unwrap_or(false) || p.to_string_lossy().ends_with(".journal~") || p.file_name().map(|n| n.to_string_lossy().starts_with("system@")).unwrap_or(false) {
                entries.push((p, sz, tag));
            } else if p.to_string_lossy().contains(".journal") {
                entries.push((p, sz, tag));
            }
        }
    }

    let _ = ctx.copy_logical("/etc/systemd/journald.conf", 4 << 20, false, false);
    ctx.mirror_into("/etc/systemd/journald.conf.d", "raw", 8 << 20, u64::MAX, false, None);

    if entries.is_empty() {
        ctx.emit_job_status(ArtifactStatus::NotApplicable, Some("NOT_APPLICABLE"), Some("no journal files found in /var/log/journal or /run/log/journal"));
        return;
    }

    let mut inventory = Vec::new();
    for (p, sz, tag) in &entries {
        inventory.push(json!({"source_path": ctx.logical_of(p), "size": sz, "location": tag}));
    }
    let _ = ctx.write_jsonl("logs/journal_inventory.jsonl", &inventory, Some("/var/log/journal"));

    if ctx.opts.logs_policy == LogsPolicy::Inventory {
        ctx.write_dir_listing("/var/log", "logs/var_log_listing.txt");
        return;
    }

    let total_budget = log_budget_total(ctx);
    // Reserve part of budget for auditd/syslog: cap journal at half of total budget unless strict full
    let budget = if total_budget == u64::MAX { u64::MAX } else { total_budget / 2 };
    let mut used = 0u64;
    let mut copied = 0u64;
    let mut skipped_budget = 0u64;
    let mut failed = 0u64;

    // Prioritize active .journal files first
    entries.sort_by(|a, b| {
        let act_a = a.0.extension().map(|e| e == "journal").unwrap_or(false);
        let act_b = b.0.extension().map(|e| e == "journal").unwrap_or(false);
        act_b.cmp(&act_a).then_with(|| a.0.cmp(&b.0))
    });

    for (p, sz, _tag) in &entries {
        if ctx.cancel.is_cancelled() { break; }
        let logical = ctx.logical_of(p);
        if budget != u64::MAX && used + *sz > budget {
            skipped_budget += 1;
            emit_log_budget_skip(ctx, &logical, *sz, &format!("journal budget exceeded ({used} + {sz} > {budget}); inventory written and not truncated"));
            continue;
        }
        match ctx.copy_one(p, &format!("raw{logical}"), u64::MAX, false, false) {
            Ok(n) => { used += n; copied += 1; }
            Err(_) => failed += 1,
        }
    }

    let _ = ctx.write_json("logs/journal_STATUS.json", &json!({
        "files_discovered": entries.len(),
        "files_copied": copied,
        "bytes_copied": used,
        "budget_skipped": skipped_budget,
        "failed_or_unreadable": failed,
        "budget_bytes": if budget == u64::MAX { Value::String("unlimited".into()) } else { json!(budget) },
        "runtime_journal_included": entries.iter().any(|e| e.2 == "runtime"),
    }), Some("/var/log/journal"), false);
}

pub fn syslog(ctx: &mut CollectorContext) {
    let var_log = ctx.resolve_src("/var/log");
    ctx.write_dir_listing("/var/log", "logs/var_log_listing.txt");
    if !var_log.is_dir() {
        ctx.emit_job_status(ArtifactStatus::NotApplicable, Some("NOT_APPLICABLE"), Some("/var/log directory absent"));
        return;
    }

    let bases = ["auth.log", "secure", "syslog", "messages", "daemon.log", "kern.log", "cron", "cron.log",
                 "boot.log", "maillog", "mail.log", "faillog"];
    let all_entries = list_files_direct(&var_log);
    let mut chosen: Vec<(PathBuf, u64, usize)> = Vec::new();
    for (p, sz) in &all_entries {
        let fname = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        for (prio, base) in bases.iter().enumerate() {
            if &fname == base || fname.starts_with(&format!("{base}.")) || fname.starts_with(&format!("{base}-")) {
                if !fname.ends_with(".tmp") {
                    chosen.push((p.clone(), *sz, prio));
                }
                break;
            }
        }
    }
    chosen.sort_by(|a, b| a.2.cmp(&b.2).then_with(|| a.0.cmp(&b.0)));

    let inv: Vec<Value> = chosen.iter().map(|(p, sz, _)| json!({"source_path": ctx.logical_of(p), "size": sz})).collect();
    let _ = ctx.write_jsonl("logs/syslog_inventory.jsonl", &inv, Some("/var/log"));

    collect_web_logs(ctx);

    if ctx.opts.logs_policy == LogsPolicy::Inventory {
        return;
    }

    let budget = log_budget_total(ctx) / 4;
    let mut used = 0u64;
    let mut copied = 0u64;
    let mut skipped_budget = 0u64;
    for (p, sz, _) in &chosen {
        if ctx.cancel.is_cancelled() { break; }
        let logical = ctx.logical_of(p);
        if budget != u64::MAX && used + *sz > budget {
            skipped_budget += 1;
            emit_log_budget_skip(ctx, &logical, *sz, "syslog budget exceeded; source listed in syslog_inventory.jsonl");
            continue;
        }
        if ctx.copy_one(p, &format!("raw{logical}"), u64::MAX, false, false).is_ok() {
            used += *sz;
            copied += 1;
        }
    }
    if copied == 0 && ctx.opts.logs_policy != LogsPolicy::Inventory {
        ctx.miss("no classic syslog text files (auth.log/secure/messages/syslog) found; system may log only to journald or be minimal", Some("/var/log"));
    }
    let _ = ctx.write_json("logs/syslog_summary.json", &json!({
        "files_selected": chosen.len(),
        "files_copied": copied,
        "bytes_copied": used,
        "budget_skipped": skipped_budget,
        "policy": format!("{:?}", ctx.opts.logs_policy),
    }), Some("/var/log"), false);
}

struct WebLogCand {
    logical: String,
    kind: &'static str,
    origin: &'static str,
    size: u64,
    mtime_secs: u64,
    prio: u32,
}

fn is_rotated_web_log(fname: &str) -> bool {
    if fname.ends_with(".gz") || fname.ends_with(".bz2") || fname.ends_with(".xz") || fname.ends_with(".zst") {
        return true;
    }
    if let Some(stem) = fname.strip_suffix(".log") {
        return stem.chars().any(|c| c.is_ascii_digit());
    }
    false
}

fn web_prio_and_kind(fname: &str) -> (u32, &'static str) {
    let low = fname.to_ascii_lowercase();
    let kind: &'static str = if low.contains("access") { "access" } else if low.contains("error") { "error" } else { "web_other" };
    let active = matches!(low.as_str(), "access.log" | "access_log" | "error.log" | "error_log" | "catalina.out");
    let prio = if active { 0 } else if low.ends_with(".gz") || low.ends_with(".xz") || low.ends_with(".bz2") || low.ends_with(".zst") { 3 } else if is_rotated_web_log(&low) { 2 } else { 1 };
    (prio, kind)
}

fn scan_web_log_dir(ctx: &CollectorContext, dir_logical: &str, origin: &'static str, out: &mut std::collections::BTreeMap<String, WebLogCand>) {
    let rp = ctx.resolve_src(dir_logical);
    if !rp.is_dir() {
        return;
    }
    for (p, sz) in list_files_recursive(&rp, 10_000) {
        let fname = p.file_name().map(|n| n.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
        if fname.ends_with(".tmp") || fname.ends_with(".pid") { continue; }
        if !(fname.contains(".log") || fname.contains("access_log") || fname.contains("error_log") || fname.starts_with("catalina.out") || fname.ends_with(".txt")) {
            continue;
        }
        let logical = ctx.logical_of(&p);
        let mtime = std::fs::symlink_metadata(&p).ok().and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs()).unwrap_or(0);
        let (prio, kind) = web_prio_and_kind(&fname);
        out.entry(logical.clone()).or_insert(WebLogCand { logical, kind, origin, size: sz, mtime_secs: mtime, prio });
    }
}

fn extract_web_logs_from_conf(conf_text: &str, directives: &[&str]) -> (Vec<(String, &'static str)>, usize) {
    let mut out = Vec::new();
    let mut dynamic_skipped = 0usize;
    for raw_line in conf_text.lines() {
        let line = raw_line.trim();
        if line.starts_with('#') || line.is_empty() { continue; }
        let code_part = line.split('#').next().unwrap_or(line).trim_end_matches(';').trim();
        let mut toks = code_part.split_whitespace();
        let Some(tok0) = toks.next() else { continue };
        if !directives.iter().any(|d| d.eq_ignore_ascii_case(tok0)) { continue; }
        let Some(raw_path) = toks.next() else { continue };
        let p = raw_path.trim_matches('"').trim_matches('\'').trim_end_matches(';');
        if p.contains('$') {
            dynamic_skipped += 1;
            continue;
        }
        if !p.starts_with('/') || p.starts_with("/dev/") || p.contains("..") { continue; }
        let kind: &'static str = if tok0.eq_ignore_ascii_case("error_log") || tok0.eq_ignore_ascii_case("ErrorLog") { "error" } else { "access" };
        if out.len() < 64 { out.push((p.to_string(), kind)); }
    }
    (out, dynamic_skipped)
}

fn collect_web_logs(ctx: &mut CollectorContext) {
    let mut cands: std::collections::BTreeMap<String, WebLogCand> = std::collections::BTreeMap::new();
    for d in ["/var/log/nginx", "/var/log/apache2", "/var/log/httpd"] {
        scan_web_log_dir(ctx, d, "web_log_dir", &mut cands);
    }
    let mut dynamic_paths_skipped = 0usize;
    let mut conf_files_read = 0usize;
    let mut conf_candidates: Vec<String> = vec!["/etc/nginx/nginx.conf".to_string()];
    for cdir in ["/etc/nginx/conf.d", "/etc/nginx/sites-enabled", "/etc/httpd/conf.d", "/etc/apache2/conf-enabled", "/etc/apache2/sites-enabled"] {
        if let Ok(rd) = std::fs::read_dir(ctx.resolve_src(cdir)) {
            for e in rd.flatten() {
                if conf_candidates.len() >= 128 { break; }
                if e.path().is_file() || e.file_type().map(|t| t.is_symlink()).unwrap_or(false) {
                    conf_candidates.push(ctx.logical_of(&e.path()));
                }
            }
        }
    }
    for cp in conf_candidates.into_iter().take(128) {
        let rp = ctx.resolve_src(&cp);
        let Ok(txt) = ctx.read_regular_text(&rp, 1 << 20) else { continue };
        conf_files_read += 1;
        let directives = if cp.starts_with("/etc/nginx") { &["access_log", "error_log"][..] } else { &["CustomLog", "ErrorLog"][..] };
        let (found, dyn_skipped) = extract_web_logs_from_conf(&txt, directives);
        dynamic_paths_skipped += dyn_skipped;
        for (logical, kind) in found {
            if cands.contains_key(&logical) { continue; }
            let rp = ctx.resolve_src(&logical);
            let Ok(m) = std::fs::symlink_metadata(&rp) else { continue };
            if !m.is_file() { continue; }
            let mtime = m.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs()).unwrap_or(0);
            cands.insert(logical.clone(), WebLogCand { logical, kind, origin: "server_conf", size: m.len(), mtime_secs: mtime, prio: 1 });
        }
    }

    for d in ["/var/log/tomcat", "/var/log/tomcat7", "/var/log/tomcat8", "/var/log/tomcat9", "/var/log/tomcat10"] {
        scan_web_log_dir(ctx, d, "tomcat_dir", &mut cands);
    }
    if ctx.opts.offline_root.is_none() {
        let mut tomcat_bases: Vec<String> = Vec::new();
        if let Ok(rd) = std::fs::read_dir("/proc") {
            for e in rd.flatten() {
                let n = e.file_name().to_string_lossy().into_owned();
                if n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()) { continue; }
                let cmd_p = format!("/proc/{n}/cmdline");
                let Some(raw) = read_small_text_safe(ctx, &cmd_p, 64 << 10) else { continue };
                for arg in raw.split('\0') {
                    if let Some(base) = arg.strip_prefix("-Dcatalina.base=") {
                        let base = base.trim();
                        if base.starts_with('/') && !base.contains("..") && tomcat_bases.len() < 32 && !tomcat_bases.iter().any(|b| b == base) {
                            tomcat_bases.push(base.to_string());
                        }
                    }
                }
            }
        }
        for base in tomcat_bases {
            scan_web_log_dir(ctx, &format!("{base}/logs"), "tomcat_proc_catalina_base", &mut cands);
        }
    }

    let mut list: Vec<WebLogCand> = cands.into_values().collect();
    list.sort_by(|a, b| a.prio.cmp(&b.prio).then_with(|| b.mtime_secs.cmp(&a.mtime_secs)).then_with(|| a.logical.cmp(&b.logical)));

    let inv: Vec<Value> = list.iter().map(|c| json!({
        "source_path": c.logical, "size": c.size, "mtime_secs": c.mtime_secs, "kind": c.kind, "origin": c.origin,
    })).collect();
    let _ = ctx.write_jsonl("logs/web_logs_inventory.jsonl", &inv, Some("/var/log"));

    let policy = ctx.opts.logs_policy;
    let budget = if policy == LogsPolicy::Full || ctx.opts.copy_logs { u64::MAX } else { log_budget_total(ctx) / 4 };
    let mut copied = 0u64;
    let mut bytes_copied = 0u64;
    let mut skipped_budget = 0u64;
    let mut failed = 0u64;
    if policy != LogsPolicy::Inventory {
        for c in &list {
            if ctx.cancel.is_cancelled() { break; }
            if budget != u64::MAX && bytes_copied + c.size > budget {
                skipped_budget += 1;
                if skipped_budget <= 50 {
                    emit_log_budget_skip(ctx, &c.logical, c.size, "web log budget exceeded (individual skip records capped at 50); full list in web_logs_inventory.jsonl and web_logs_summary.json");
                }
                continue;
            }
            match ctx.copy_logical(&c.logical, u64::MAX, false, false) {
                Ok(n) if n > 0 || c.size == 0 => { copied += 1; bytes_copied += n; }
                Ok(_) => { copied += 1; }
                Err(_) => { failed += 1; }
            }
        }
    }

    let _ = ctx.write_json("logs/web_logs_summary.json", &json!({
        "candidates_found": list.len(),
        "files_copied": copied,
        "bytes_copied": bytes_copied,
        "budget_skipped": skipped_budget,
        "failed": failed,
        "web_budget_bytes": if budget == u64::MAX { Value::Null } else { json!(budget) },
        "conf_files_read": conf_files_read,
        "dynamic_config_paths_skipped": dynamic_paths_skipped,
        "policy": format!("{:?}", policy),
        "copy_logs_override": ctx.opts.copy_logs,
    }), Some("/var/log"), false);
}

fn read_small_text_safe(ctx: &CollectorContext, logical: &str, max: u64) -> Option<String> {
    ctx.read_regular_text(&ctx.resolve_src(logical), max).ok()
}

pub fn pkg_history(ctx: &mut CollectorContext) {
    let mut copied = 0usize;
    let mut targets: Vec<String> = Vec::new();
    for d in ["/var/log/apt", "/var/log/unattended-upgrades"] {
        let rp = ctx.resolve_src(d);
        if rp.is_dir() {
            for (p, _) in list_files_direct(&rp) {
                if let Some(n) = p.file_name() {
                    targets.push(format!("{d}/{}", n.to_string_lossy()));
                }
            }
        }
    }
    for prefix in ["/var/log/dpkg.log", "/var/log/yum.log", "/var/log/dnf.log", "/var/log/dnf.rpm.log", "/var/log/pacman.log"] {
        let parent = Path::new(prefix).parent().unwrap_or(Path::new("/var/log"));
        let fname = Path::new(prefix).file_name().unwrap().to_string_lossy().into_owned();
        if let Ok(rd) = std::fs::read_dir(ctx.resolve_src(&parent.to_string_lossy())) {
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().into_owned();
                if name == fname || name.starts_with(&format!("{fname}.")) || name.starts_with(&format!("{fname}-")) {
                    targets.push(format!("{}/{}", parent.to_string_lossy(), name));
                }
            }
        }
    }
    ctx.mirror_into("/var/log/zypp", "raw", 32 << 20, u64::MAX, false, None);
    for t in targets {
        if ctx.copy_logical(&t, u64::MAX, false, false).unwrap_or(0) > 0 {
            copied += 1;
        }
    }
    let mut cloud_copied = 0usize;
    if let Ok(rd) = std::fs::read_dir(ctx.resolve_src("/var/log")) {
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            if n.starts_with("cloud-init") && n.contains("log") && e.path().is_file() {
                if ctx.copy_logical(&format!("/var/log/{n}"), u64::MAX, false, false).is_ok() {
                    cloud_copied += 1;
                }
            }
        }
    }
    let cloud_etc_copied = if ctx.resolve_src("/etc/cloud").is_dir() {
        ctx.mirror_into("/etc/cloud", "raw", 32 << 20, 8 << 20, false, None).copied
    } else { 0 };
    let cloud_lib_st = if ctx.resolve_src("/var/lib/cloud").is_dir() {
        Some(copy_cloud_text_tree(ctx, "/var/lib/cloud", "logs/cloud_init_lib_listing.tsv", 128 << 20, 16 << 20, true))
    } else { None };

    let _ = ctx.write_json("logs/pkg_history_summary.json", &json!({
        "package_log_files_copied": copied,
        "cloud_init_log_files_copied": cloud_copied,
        "cloud_init_etc_files_copied": cloud_etc_copied,
        "cloud_init_lib_text_tree": cloud_lib_st,
        "note": "cloud-init scripts and user-data copied as bootstrap evidence with contains_secrets=true (scripts may embed bootstrap secrets); sem/ lock dirs and *.pkl binary caches listed only",
    }), Some("/var/log"), false);
}

pub fn login_raw(ctx: &mut CollectorContext) {
    let var_log = ctx.resolve_src("/var/log");
    let mut any_raw = false;
    let mut wtmp_events = Vec::new();
    let mut btmp_events = Vec::new();

    for base in ["wtmp", "btmp", "lastlog", "faillog"] {
        if let Ok(rd) = std::fs::read_dir(&var_log) {
            for e in rd.flatten() {
                let n = e.file_name().to_string_lossy().into_owned();
                let is_match = if base == "wtmp" || base == "btmp" {
                    n == base || n.starts_with(&format!("{base}.")) || n.starts_with(&format!("{base}-"))
                } else {
                    n == base
                };
                if !is_match || !e.path().is_file() { continue; }
                let logical = format!("/var/log/{n}");
                ctx.copy_logical(&logical, 512 << 20, false, false).ok();
                if ctx.records.iter().any(|r| r.source_path.as_deref() == Some(&logical) && r.status.is_evidence()) {
                    any_raw = true;
                }
                if e.path().is_file() {
                    if let Ok(bytes) = std::fs::read(e.path()) {
                        if n.starts_with("wtmp") {
                            let rep = utmp::parse_utmp_384(&bytes, false);
                            for ev in rep.events {
                                wtmp_events.push(json!({"source_file": logical, "event": ev}));
                            }
                        } else if n.starts_with("btmp") {
                            let rep = utmp::parse_utmp_384(&bytes, true);
                            for ev in rep.events {
                                btmp_events.push(json!({"source_file": logical, "event": ev}));
                            }
                        }
                    }
                }
            }
        }
    }
    let _ = ctx.write_jsonl("logs/wtmp_parsed.jsonl", &wtmp_events, Some("/var/log/wtmp"));
    let _ = ctx.write_jsonl("logs/btmp_parsed.jsonl", &btmp_events, Some("/var/log/btmp"));
    let _ = ctx.write_json("logs/login_raw_summary.json", &json!({
        "raw_login_files_present": any_raw,
        "wtmp_events_parsed_assumed_glibc384": wtmp_events.len(),
        "btmp_events_parsed_assumed_glibc384": btmp_events.len(),
        "note": "Raw binary files under raw/var/log are authoritative; JSONL is derived best-effort view",
    }), Some("/var/log"), false);
}

#[derive(Default, serde::Serialize)]
struct TextTreeStats {
    files_seen: u64,
    copied: u64,
    bytes_copied: u64,
    skipped_ext_or_binary: u64,
    skipped_single_cap: u64,
    skipped_total_budget: u64,
    symlinks_listed_only: u64,
    skipped_sem_files: u64,
}

fn is_text_tree_candidate(name_lower: &str, size: u64) -> bool {
    if name_lower.ends_with(".key") || name_lower.ends_with(".prv") || name_lower.starts_with("id_rsa") || name_lower.starts_with("id_ed25519") {
        return false;
    }
    let deny_ext = [".so", ".a", ".o", ".pyc", ".pkl", ".whl", ".jar", ".war", ".zip", ".gz", ".tgz", ".bz2", ".xz", ".zst", ".deb", ".rpm", ".png", ".jpg", ".jpeg", ".gif", ".ico", ".db", ".sqlite", ".sqlite3", ".so.0"];
    if deny_ext.iter().any(|e| name_lower.ends_with(e)) {
        return false;
    }
    let allow_ext = [".log", ".txt", ".json", ".xml", ".yaml", ".yml", ".conf", ".cfg", ".ini", ".sh", ".py", ".pl", ".rb", ".ps1", ".bat", ".cmd", ".properties", ".out", ".err", ".csv", ".list", ".service", ".timer", ".socket", ".target"];
    if allow_ext.iter().any(|e| name_lower.ends_with(e)) || name_lower.contains(".log.") {
        return true;
    }
    let no_ext = !name_lower.rsplit('/').next().unwrap_or(name_lower).contains('.');
    let special_names = ["user-data", "runcmd", "stdout", "stderr", "output", "result", "goalstate", "settings", "status", "script", "cloud.cfg"];
    if special_names.contains(&name_lower) || name_lower.starts_with("ovf-env") || name_lower.starts_with("extensionsettings") {
        return true;
    }
    no_ext && size <= (4 << 20)
}

fn copy_cloud_text_tree(
    ctx: &mut CollectorContext,
    logical_root: &str,
    listing_rel: &str,
    max_total_bytes: u64,
    max_single_bytes: u64,
    secrets_label: bool,
) -> TextTreeStats {
    let mut st = TextTreeStats::default();
    let root_resolved = ctx.resolve_src(logical_root);
    let mut stack = vec![root_resolved.clone()];
    let mut listing: Vec<String> = vec!["DISPOSITION\tSIZE\tLOGICAL_PATH\tREASON".to_string()];
    while let Some(d) = stack.pop() {
        if ctx.cancel.is_cancelled() { break; }
        let Ok(rd) = std::fs::read_dir(&d) else {
            listing.push(format!("SKIP_DIR\t0\t{}\tREAD_DIR_FAILED", ctx.logical_of(&d)));
            continue;
        };
        for e in rd.flatten() {
            let p = e.path();
            let logical = ctx.logical_of(&p);
            let Ok(meta) = std::fs::symlink_metadata(&p) else { continue };
            if meta.is_dir() {
                if p.file_name().map(|n| n == "sem").unwrap_or(false) {
                    st.skipped_sem_files += 1;
                    continue;
                }
                stack.push(p);
                continue;
            }
            st.files_seen += 1;
            if meta.file_type().is_symlink() {
                st.symlinks_listed_only += 1;
                let tgt = std::fs::read_link(&p).map(|t| t.to_string_lossy().into_owned()).unwrap_or_default();
                listing.push(format!("SYMLINK_ONLY\t0\t{}\t-> {}", logical, tgt));
                continue;
            }
            if !meta.is_file() {
                continue;
            }
            let sz = meta.len();
            let name_low = e.file_name().to_string_lossy().to_ascii_lowercase();
            if !is_text_tree_candidate(&name_low, sz) {
                st.skipped_ext_or_binary += 1;
                listing.push(format!("SKIP_TYPE\t{}\t{}\tBIN_OR_NON_TEXT_EXTENSION_LISTED_ONLY", sz, logical));
                continue;
            }
            if sz > max_single_bytes {
                st.skipped_single_cap += 1;
                listing.push(format!("SKIP_SIZE\t{}\t{}\tEXCEEDS_SINGLE_CAP", sz, logical));
                continue;
            }
            if st.bytes_copied + sz > max_total_bytes {
                st.skipped_total_budget += 1;
                listing.push(format!("SKIP_TOTAL_BUDGET\t{}\t{}\tEXCEEDS_TREE_TOTAL_BUDGET", sz, logical));
                continue;
            }
            let dest = format!("raw{}", logical.replace('\\', "/"));
            match ctx.copy_one(&p, &dest, max_single_bytes, false, secrets_label) {
                Ok(n) => {
                    st.copied += 1;
                    st.bytes_copied += n;
                    listing.push(format!("COPIED\t{}\t{}\tSHA256_IN_MANIFEST", n, logical));
                }
                Err(err) => {
                    listing.push(format!("COPY_FAILED\t{}\t{}\t{}", sz, logical, err.reason_code));
                }
            }
        }
    }
    listing.sort_by(|a, b| {
        let la = a.split('\t').nth(2).unwrap_or("");
        let lb = b.split('\t').nth(2).unwrap_or("");
        la.cmp(lb)
    });
    let _ = ctx.write_bytes(listing_rel, format!("{}\n", listing.join("\n")).as_bytes(), Some(logical_root), true, false);
    st
}

fn approx_dir_size(p: &Path, cap_stop: u64) -> u64 {
    let mut total = 0u64;
    let mut stack = vec![p.to_path_buf()];
    let mut visited = 0u32;
    while let Some(d) = stack.pop() {
        if total >= cap_stop || visited > 200_000 { break; }
        if let Ok(rd) = std::fs::read_dir(&d) {
            for e in rd.flatten() {
                visited += 1;
                let ep = e.path();
                if ep.is_dir() { stack.push(ep); } else if let Ok(m) = e.metadata() { total += m.len(); }
            }
        }
    }
    total
}

pub fn cloud_agents(ctx: &mut CollectorContext) {
    let p0: [(&str, &str); 14] = [
        ("/usr/local/aegis", "ali_aegis"), ("/usr/local/qcloud/YunJing", "tencent_yunjing"),
        ("/usr/local/hostguard", "huawei_hss"), ("/opt/qingteng", "qingteng"), ("/usr/local/safedog", "safedog_usr"),
        ("/etc/safedog", "safedog_etc"), ("/Sangfor/EDR", "sangfor_s"), ("/sf/edr", "sangfor_sf"),
        ("/opt/ds_agent", "trend_ds"), ("/var/opt/ds_agent", "trend_ds_log"), ("/var/log/microsoft/mdatp", "mde"),
        ("/var/log/osquery", "osquery"), ("/var/ossec", "wazuh"), ("/var/log/amazon/ssm", "aws_ssm"),
    ];
    let p1: [(&str, &str); 13] = [
        ("/var/opt/microsoft/azuremonitoragent", "azure_ama"), ("/var/opt/microsoft/omsagent", "azure_oms"),
        ("/var/log/google-cloud-ops-agent", "gcp_ops_log"), ("/var/lib/google-cloud-ops-agent", "gcp_ops_buf"),
        ("/etc/falco", "falco_conf"), ("/usr/local/yunsuo_agent", "yunsuo"), ("/usr/local/uniagent", "huawei_uniagent"),
        ("/usr/local/qcloud/stargate", "tencent_stargate"), ("/usr/local/qcloud/monitor/barad", "tencent_barad"),
        ("/usr/local/hosteye", "baidu_hosteye"), ("/usr/local/jcloud-agent", "jd_jcs"), ("/usr/local/uhids", "ucloud_uhids"),
        ("/var/log/falco", "falco_log"),
    ];
    let p2: [(&str, &str); 7] = [
        ("/usr/local/cloudmonitor", "ali_cloudmonitor"), ("/opt/aws/amazon-cloudwatch-agent", "aws_cloudwatch"),
        ("/var/log/zabbix", "zabbix"), ("/var/log/datadog", "datadog"), ("/var/log/newrelic-infra", "newrelic"),
        ("/opt/node_exporter", "node_exporter"), ("/usr/local/qcloud", "tencent_root"),
    ];

    let mut presence_lines = String::new();
    let mut found_p0 = 0usize;
    let mut found_p1 = 0usize;
    let cap_bytes = ctx.opts.max_cloud_dir_mb * 1024 * 1024;

    let handle_copy_dir = |ctx: &mut CollectorContext, path: &str, name: &str| {
        let rp = ctx.resolve_src(path);
        if !rp.exists() { return false; }
        let sz = approx_dir_size(&rp, cap_bytes + 1);
        if sz > cap_bytes {
            let listing = list_files_recursive(&rp, 50_000);
            let mut list_txt = String::new();
            for (f, fsz) in &listing {
                list_txt.push_str(&format!("{}\t{}\n", fsz, ctx.logical_of(f)));
                let fname = f.file_name().map(|s| s.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
                let is_log_text = fname.ends_with(".log") || fname.ends_with(".txt") || fname.ends_with(".json")
                    || fname.contains(".log.") || fname.ends_with(".log.gz");
                if is_log_text {
                    ctx.copy_logical(&ctx.logical_of(f), 32 << 20, true, false).ok();
                }
            }
            let _ = ctx.write_bytes(&format!("cloud_agents/{}_{}_listing.txt", sanitize_simple(name), sanitize_simple(path)), list_txt.as_bytes(), Some(path), true, false);
        } else {
            ctx.mirror_into(path, "raw", cap_bytes.max(64 << 20), u64::MAX, false, None);
        }
        true
    };

    for (path, name) in p0 {
        if handle_copy_dir(ctx, path, name) {
            presence_lines.push_str(&format!("P0_FOUND\t{name}\t{path}\n"));
            found_p0 += 1;
        } else {
            presence_lines.push_str(&format!("MISSING\t{name}\t{path}\n"));
        }
    }
    for (path, name) in p1 {
        if handle_copy_dir(ctx, path, name) {
            presence_lines.push_str(&format!("P1_FOUND\t{name}\t{path}\n"));
            found_p1 += 1;
        } else {
            presence_lines.push_str(&format!("MISSING\t{name}\t{path}\n"));
        }
    }
    for (path, name) in p2 {
        let rp = ctx.resolve_src(path);
        if rp.is_dir() {
            presence_lines.push_str(&format!("P2_FOUND\t{name}\t{path}\n"));
            ctx.write_dir_listing(path, &format!("cloud_agents/p2_{name}_listing.txt"));
        } else {
            presence_lines.push_str(&format!("MISSING\t{name}\t{path}\n"));
        }
    }
    ctx.copy_logical("/var/log/falco_events.log", 16 << 20, false, false).ok();

    let _ = ctx.write_bytes("cloud_agents/_presence.txt", presence_lines.as_bytes(), None, true, false);
    let text_trees_spec: [(&str, &str, u64, u64, bool); 14] = [
        ("/usr/local/share/aliyun-assist", "ali_assist_share", 128, 16, true),
        ("/var/log/aliyun-assist", "ali_assist_log", 64, 16, false),
        ("/usr/local/aliyun-assist", "ali_assist_usr", 64, 16, true),
        ("/usr/local/qcloud/tat_agent", "tencent_tat_usr", 64, 16, true),
        ("/var/log/tat_agent", "tencent_tat_log", 64, 16, false),
        ("/var/lib/tat_agent", "tencent_tat_state", 64, 16, true),
        ("/etc/amazon/ssm", "aws_ssm_etc", 16, 4, false),
        ("/var/lib/amazon/ssm", "aws_ssm_state", 128, 16, true),
        ("/var/lib/waagent", "azure_waagent_lib", 256, 16, true),
        ("/var/log/waagent", "azure_waagent_logdir", 32, 16, false),
        ("/var/log/azure", "azure_ext_logs", 128, 16, false),
        ("/etc/google", "gcp_etc", 16, 4, false),
        ("/var/log/google-guest-agent", "gcp_agent_log", 32, 16, false),
        ("/var/lib/google-guest-agent", "gcp_agent_lib", 32, 16, false),
    ];
    let mut text_tree_entries = Vec::new();
    let mut found_text_trees = 0usize;
    for (logical, tag, total_mb, single_mb, secret_lbl) in text_trees_spec {
        if !ctx.resolve_src(logical).is_dir() {
            presence_lines.push_str(&format!("TEXT_TREE_MISSING\t{}\t{}\n", tag, logical));
            continue;
        }
        found_text_trees += 1;
        let st = copy_cloud_text_tree(ctx, logical, &format!("cloud_agents/{}_listing.tsv", tag), total_mb << 20, single_mb << 20, secret_lbl);
        presence_lines.push_str(&format!("TEXT_TREE_FOUND\t{}\t{}\t{}\tcopied={}\n", tag, logical, st.copied, st.skipped_single_cap + st.skipped_total_budget + st.skipped_ext_or_binary));
        text_tree_entries.push(json!({"tag": tag, "source_root": logical, "stats": st}));
    }
    if ctx.resolve_src("/var/log/waagent.log").is_file() {
        ctx.copy_logical("/var/log/waagent.log", 64 << 20, true, false).ok();
    }

    let _ = ctx.write_bytes("cloud_agents/_presence.txt", presence_lines.as_bytes(), None, true, false);
    let _ = ctx.write_json("cloud_agents/summary.json", &json!({
        "p0_found": found_p0, "p1_found": found_p1,
        "text_trees_found": found_text_trees,
        "text_trees": text_tree_entries,
        "note": "Agent presence/absence is recorded as objective facts (agent disabled/killed is context for analyst); large dirs capped with listing; text_trees copy scripts/logs (marked contains_secrets when task/provisioning scripts may embed secrets) and list binaries/large files without copying them",
    }), None, false);
}

fn sanitize_simple(s: &str) -> String {
    s.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' }).collect()
}

pub fn sysstat(ctx: &mut CollectorContext) {
    let rp = ctx.resolve_src("/var/log/sa");
    if !rp.is_dir() {
        ctx.emit_job_status(ArtifactStatus::NotApplicable, Some("NOT_APPLICABLE"), Some("/var/log/sa not present (sysstat not installed/enabled)"));
        return;
    }
    let st = ctx.mirror_into("/var/log/sa", "raw", 256 << 20, u64::MAX, false, None);
    if st.copied == 0 {
        ctx.emit_job_status(ArtifactStatus::NotApplicable, Some("CAP_MISSING"), Some("/var/log/sa exists but no files readable"));
    }
}
