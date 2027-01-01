use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use serde_json::json;

use crate::ctx::{read_small_text, CollectorContext};

pub fn enumerate_homes(ctx: &CollectorContext) -> Vec<(String, String, bool)> {
    let current_uid = unsafe { libc::getuid() };
    let mut home_to_user: BTreeMap<String, String> = BTreeMap::new();
    let mut current_home: Option<String> = None;
    if let Some(txt) = read_small_text(&ctx.resolve_src("/etc/passwd"), 16 << 20) {
        for l in txt.lines() {
            let f: Vec<&str> = l.split(':').collect();
            if f.len() < 6 || f[0].starts_with('#') || f[5].is_empty() || !f[5].starts_with('/') { continue; }
            if f[2].parse::<u32>().unwrap_or(0) == current_uid {
                current_home = Some(f[5].to_string());
            }
            home_to_user.entry(f[5].to_string()).or_insert_with(|| f[0].to_string());
        }
    }
    home_to_user.entry("/root".to_string()).or_insert_with(|| "root".to_string());
    if let Ok(rd) = std::fs::read_dir(ctx.resolve_src("/home")) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() || e.file_type().map(|t| t.is_symlink()).unwrap_or(false) {
                let name = e.file_name().to_string_lossy().into_owned();
                let logical = format!("/home/{name}");
                let uname = name.clone();
                home_to_user.entry(logical).or_insert(uname);
            }
        }
    }

    let mut out = Vec::new();
    let mut seen_label = BTreeSet::new();
    for (h, u) in home_to_user {
        let mut label = u;
        if !seen_label.insert(label.clone()) {
            label = h.trim_start_matches('/').replace('/', "_");
            seen_label.insert(label.clone());
        }
        let is_current = current_home.as_deref() == Some(h.as_str()) || (current_home.is_none() && unsafe { libc::geteuid() } == 0 && h == "/root");
        out.push((label, h, is_current));
    }
    out.sort_by(|a, b| a.1.cmp(&b.1));
    out
}

fn dest_user_file(label: &str, is_current: bool, category: &str, logical_rel_file: &str) -> String {
    if is_current {
        format!("user/{category}/{logical_rel_file}")
    } else {
        let safe_label: String = label.chars().map(|c| if c.is_alphanumeric() || c == '_' || c == '-' { c } else { '_' }).collect();
        format!("Users/{safe_label}/{category}/{logical_rel_file}")
    }
}

pub fn shell_history(ctx: &mut CollectorContext) {
    let hist_files = [".bash_history", ".zsh_history", ".python_history", ".mysql_history", ".psql_history",
                      ".rediscli_history", ".sqlite_history", ".viminfo", ".lesshst", ".node_repl_history"];
    let homes = enumerate_homes(ctx);
    let mut inv = Vec::new();
    let mut copied = 0usize;
    for (label, home, is_cur) in homes {
        if !ctx.resolve_src(&home).is_dir() { continue; }
        for fname in hist_files {
            let logical = format!("{home}/{fname}");
            let rp = ctx.resolve_src(&logical);
            if std::fs::symlink_metadata(&rp).is_err() { continue; }
            let dest = dest_user_file(&label, is_cur, "shell_history", fname);
            match ctx.copy_one(&rp, &dest, u64::MAX, false, false) {
                Ok(sz) => {
                    copied += 1;
                    inv.push(json!({"user": label, "source_path": logical, "dest": dest, "size": sz}));
                    if let Some(last) = ctx.records.last_mut() {
                        if last.path == dest { last.contains_pii = true; }
                    }
                }
                Err(_) => inv.push(json!({"user": label, "source_path": logical, "copied": false})),
            }
        }
    }
    let _ = ctx.write_json("user/shell_history_inventory.json", &json!({ "files_copied": copied, "entries": inv }), Some("/home"), false);
}

pub fn ssh_artifacts(ctx: &mut CollectorContext) {
    let homes = enumerate_homes(ctx);
    let mut inv = Vec::new();
    let mut proxy_lines = Vec::new();
    let mut copied = 0usize;
    let public_names = ["known_hosts", "known_hosts.old", "authorized_keys", "authorized_keys2", "rc", "config", "environment"];

    for (label, home, is_cur) in homes {
        let ssh_rel = format!("{home}/.ssh");
        let ssh_res = ctx.resolve_src(&ssh_rel);
        if !ssh_res.is_dir() { continue; }
        let mut names: Vec<String> = Vec::new();
        if let Ok(rd) = std::fs::read_dir(&ssh_res) {
            for e in rd.flatten() {
                if e.path().is_file() || e.path().is_symlink() {
                    names.push(e.file_name().to_string_lossy().into_owned());
                }
            }
        }
        for fname in names {
            let logical = format!("{ssh_rel}/{fname}");
            let rp = ctx.resolve_src(&logical);
            let is_public = public_names.contains(&fname.as_str()) || fname.ends_with(".pub");
            let dest = dest_user_file(&label, is_cur, "ssh", &fname);
            let meta_entry = if is_public {
                let r = ctx.copy_one(&rp, &dest, u64::MAX, false, false);
                if r.is_ok() { copied += 1; }
                json!({"path": logical, "kind": "ssh_public_or_config", "copied": r.is_ok()})
            } else if ctx.sensitive_full() {
                let r = ctx.copy_one(&rp, &dest, u64::MAX, false, true);
                if r.is_ok() { copied += 1; }
                json!({"path": logical, "kind": "possible_private_key", "copied": r.is_ok(), "secrets_flag": true})
            } else {
                let m = std::fs::metadata(&rp).ok();
                json!({
                    "path": logical, "kind": "possible_private_key_metadata_only", "copied": false,
                    "size": m.as_ref().map(|m| m.len()), "note": "private key content not copied in metadata-only mode"
                })
            };
            inv.push(json!({"user": label, "entry": meta_entry}));
            if fname == "config" {
                if let Some(txt) = read_small_text(&rp, 4 << 20) {
                    for l in txt.lines() {
                        let t = l.trim();
                        if t.starts_with("ProxyCommand") || t.starts_with("LocalCommand") || t.starts_with("Match exec") {
                            proxy_lines.push(json!({"source": logical, "directive": t}));
                        }
                    }
                }
            }
        }
    }
    let _ = ctx.write_json("user/ssh_inventory.json", &json!({ "files_copied": copied, "entries": inv }), Some("/home"), false);
    if !proxy_lines.is_empty() {
        let _ = ctx.write_jsonl("user/ssh_proxy_directives.jsonl", &proxy_lines, Some("~/.ssh/config"));
    }
}

pub fn recent_docs(ctx: &mut CollectorContext) {
    let homes = enumerate_homes(ctx);
    let mut count = 0usize;
    for (label, home, is_cur) in homes {
        let xbel = format!("{home}/.local/share/recently-used.xbel");
        let rp = ctx.resolve_src(&xbel);
        if rp.is_file() {
            ctx.copy_one(&rp, &dest_user_file(&label, is_cur, "recent_docs", "recently-used.xbel"), 64 << 20, false, false).ok();
            count += 1;
        }
        let gvfs = format!("{home}/.local/share/gvfs-metadata");
        let gp = ctx.resolve_src(&gvfs);
        if gp.is_dir() {
            let n = ctx.mirror_into(&gvfs, &dest_user_file(&label, is_cur, "recent_docs/gvfs-metadata", ""), 32 << 20, u64::MAX, false, None);
            let _ = n;
            count += 1;
        }
    }
    let _ = ctx.write_json("user/recent_docs_summary.json", &json!({ "homes_with_recent_artifacts": count }), Some("/home"), false);
}

pub fn browser(ctx: &mut CollectorContext) {
    let chromium_rel_roots = [
        ".config/google-chrome", ".config/chromium", ".config/microsoft-edge",
        "snap/chromium/common/chromium", ".var/app/com.google.Chrome/config/google-chrome",
        ".var/app/org.chromium.Chromium/config/chromium",
    ];
    let chromium_files = [
        "History", "History-wal", "History-shm", "History-journal", "Cookies", "Cookies-wal", "Cookies-shm",
        "Login Data", "Login Data-wal", "Login Data-journal", "Web Data", "Bookmarks", "Preferences",
        "Secure Preferences", "Favicons",
    ];
    let firefox_files = [
        "places.sqlite", "places.sqlite-wal", "places.sqlite-shm", "cookies.sqlite", "cookies.sqlite-wal", "cookies.sqlite-shm",
        "logins.json", "key4.db", "key3.db", "cert9.db", "prefs.js", "user.js", "extensions.json", "sessionstore.jsonlz4",
    ];

    let total_budget: u64 = if ctx.opts.profile == linuxinfosc_core::spec::Profile::Strict { 8 << 30 } else { 2 << 30 };
    let mut used_bytes = 0u64;
    let mut copied_files = 0usize;
    let mut browsers_found: BTreeSet<String> = BTreeSet::new();

    let copy_helper = |ctx: &mut CollectorContext, src_logical: &str, dest: &str, used: &mut u64| -> bool {
        let rp = ctx.resolve_src(src_logical);
        let Ok(meta) = std::fs::metadata(&rp) else { return false };
        let sz = meta.len();
        if *used + sz > total_budget {
            let mut r = linuxinfosc_report::ArtifactRecord::status_only(&ctx.id.clone(), linuxinfosc_report::ArtifactStatus::Skipped, Some("SIZE_CAP"), Some("browser collection byte budget exceeded (source listed in summary)"));
            r.source_path = Some(src_logical.to_string());
            r.source_size = Some(sz);
            ctx.push_record(r);
            return false;
        }
        match ctx.copy_one(&rp, dest, u64::MAX, false, false) {
            Ok(n) => {
                *used += n;
                if let Some(last) = ctx.records.last_mut() { last.contains_pii = true; }
                true
            }
            Err(_) => false,
        }
    };

    for (label, home, is_cur) in enumerate_homes(ctx) {
        let dest_base = |cat: &str, rel: &str| dest_user_file(&label, is_cur, cat, rel);

        for root_rel in chromium_rel_roots {
            let logical_root = format!("{home}/{root_rel}");
            let res_root = ctx.resolve_src(&logical_root);
            if !res_root.is_dir() { continue; }
            browsers_found.insert(root_rel.to_string());
            let bname = root_rel.rsplit('/').next().unwrap_or("chromium").to_string();
            copy_helper(ctx, &format!("{logical_root}/Local State"), &dest_base(&format!("browser/{bname}"), "Local State"), &mut used_bytes);

            let mut profiles: Vec<String> = Vec::new();
            for sub in ["Default", "Guest Profile", "System Profile"] {
                if res_root.join(sub).is_dir() { profiles.push(sub.to_string()); }
            }
            if let Ok(rd) = std::fs::read_dir(&res_root) {
                for e in rd.flatten() {
                    let nm = e.file_name().to_string_lossy().into_owned();
                    if nm.starts_with("Profile ") && e.path().is_dir() { profiles.push(nm); }
                }
            }
            if profiles.is_empty() && chromium_files.iter().any(|f| res_root.join(f).is_file()) {
                profiles.push(".".to_string());
            }
            for prof in profiles {
                let logical_prof = if prof == "." { logical_root.clone() } else { format!("{logical_root}/{prof}") };
                let prof_label = if prof == "." { "Default" } else { prof.as_str() };
                for f in chromium_files {
                    let src = format!("{logical_prof}/{f}");
                    if ctx.resolve_src(&src).is_file() {
                        let dest_rel_name = f.replace(' ', "_");
                        let dest = dest_base(&format!("browser/{bname}/{prof_label}"), &dest_rel_name);
                        if copy_helper(ctx, &src, &dest, &mut used_bytes) { copied_files += 1; }
                    }
                }
            }
        }

        let ff_root_rel = format!("{home}/.mozilla/firefox");
        let ff_root = ctx.resolve_src(&ff_root_rel);
        if ff_root.is_dir() {
            browsers_found.insert("firefox".into());
            if let Some(ini) = read_small_text(&ff_root.join("profiles.ini"), 1 << 20) {
                let _ = ctx.write_bytes(&dest_base("browser/firefox", "profiles.ini"), ini.as_bytes(), Some(&format!("{ff_root_rel}/profiles.ini")), true, false);
            }
            let mut prof_dirs: Vec<PathBuf> = Vec::new();
            if let Ok(rd) = std::fs::read_dir(&ff_root) {
                for e in rd.flatten() {
                    let p = e.path();
                    if p.is_dir() && (p.join("places.sqlite").is_file() || p.join("cookies.sqlite").is_file() || p.join("prefs.js").is_file()) {
                        prof_dirs.push(p);
                    }
                }
            }
            for pd in prof_dirs {
                let pname = pd.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                let logical_pd = format!("{ff_root_rel}/{pname}");
                for f in firefox_files {
                    let src = format!("{logical_pd}/{f}");
                    if ctx.resolve_src(&src).is_file() {
                        let dest = dest_base(&format!("browser/firefox/{pname}"), f);
                        if copy_helper(ctx, &src, &dest, &mut used_bytes) { copied_files += 1; }
                    }
                }
            }
        }
    }

    let browser_integrations_summary = crate::p5_browser::collect(ctx);

    let _ = ctx.write_json("user/browser_summary.json", &json!({
        "browser_roots_seen": browsers_found,
        "browser_artifact_files_copied": copied_files,
        "bytes_copied": used_bytes,
        "budget_bytes": total_budget,
        "browser_integrations_summary": browser_integrations_summary,
        "decryption_note": "Raw SQLite databases + WAL/SHM + Local State copied; decryption/cookie parsing left to offline machine; extension/policy/pkcs11/native-host structured metadata in user/browser_integrations.jsonl",
    }), Some("/home"), false);
}

pub fn remote_access(ctx: &mut CollectorContext) {
    let sys_dirs = ["/etc/frp", "/etc/nps", "/etc/teamviewer", "/opt/teamviewer/config", "/etc/oray", "/usr/local/sunlogin", "/root/.anydesk", "/root/.config/rustdesk"];
    let user_dirs = [".anydesk", ".config/rustdesk", ".config/sunlogin", ".local/share/SunloginClient", ".config/teamviewer"];
    let allowed_exts = ["conf", "ini", "toml", "yaml", "yml", "json", "log", "cfg", "txt", "service"];

    let mut copied = 0usize;
    let mut found_roots = Vec::new();

    let mut scan_one = |ctx: &mut CollectorContext, logical_dir: &str, dest_base: &str| {
        let rp = ctx.resolve_src(logical_dir);
        if !rp.is_dir() { return; }
        found_roots.push(logical_dir.to_string());
        let mut stack = vec![(rp.clone(), 0usize)];
        while let Some((d, depth)) = stack.pop() {
            if depth > 4 { continue; }
            if let Ok(rd) = std::fs::read_dir(&d) {
                for e in rd.flatten() {
                    let p = e.path();
                    if p.is_dir() { stack.push((p, depth + 1)); continue; }
                    if !p.is_file() { continue; }
                    let fname = p.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
                    let ext = fname.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
                    let is_allowed = allowed_exts.contains(&ext.as_str()) || fname.ends_with(".log");
                    if !is_allowed { continue; }
                    let sz = e.metadata().map(|m| m.len()).unwrap_or(0);
                    if sz > 8 * 1024 * 1024 { continue; }
                    let rel = p.strip_prefix(&rp).unwrap_or(&p).to_string_lossy().replace('\\', "/");
                    let dest = format!("{}/{}", dest_base.trim_end_matches('/'), rel);
                    if ctx.copy_one(&p, &dest, 8 << 20, false, false).is_ok() {
                        copied += 1;
                    }
                }
            }
        }
    };

    for d in sys_dirs {
        let prefix = format!("user/remote_access/{}", d.trim_start_matches('/').replace('/', "_"));
        scan_one(ctx, d, &prefix);
    }
    for (label, home, is_cur) in enumerate_homes(ctx) {
        for rd_rel in user_dirs {
            let logical = format!("{home}/{rd_rel}");
            let dest = if is_cur {
                format!("user/remote_access/{label}_{}", rd_rel.replace('/', "_"))
            } else {
                format!("Users/{label}/remote_access/{}", rd_rel.replace('/', "_"))
            };
            scan_one(ctx, &logical, &dest);
        }
    }

    let _ = ctx.write_json("user/remote_access_summary.json", &json!({
        "roots_found": found_roots,
        "files_copied": copied,
        "filter_note": "Only config/log text extensions collected; binaries and updates excluded",
    }), Some("/etc"), false);
    if found_roots.is_empty() {
        ctx.emit_job_status(linuxinfosc_report::ArtifactStatus::NotApplicable, Some("NOT_APPLICABLE"), Some("no known remote access / tunnel tool directories found"));
    }
}

pub fn credentials(ctx: &mut CollectorContext) {
    let home_files = [".kube/config", ".docker/config.json", ".aws/credentials", ".aws/config",
                      ".aliyun/config.json", ".ossutilconfig", ".s3cfg", ".obsutilconfig",
                      ".npmrc", ".pypirc", ".netrc", ".git-credentials",
                      ".tccli/default.configure", ".config/gcloud/application_default_credentials.json",
                      ".config/gcloud/credentials.db"];
    let home_cred_dirs = [".azure", ".config/gcloud/legacy_credentials", ".tccli"];
    let mut entries = Vec::new();
    let full = ctx.sensitive_full();

    for (label, home, _is_cur) in enumerate_homes(ctx) {
        for f in home_files {
            let logical = format!("{home}/{f}");
            let rp = ctx.resolve_src(&logical);
            if !rp.is_file() { continue; }
            let copied = if full {
                ctx.copy_logical(&logical, 32 << 20, false, true).is_ok()
            } else { false };
            let meta = std::fs::metadata(&rp).ok();
            entries.push(json!({
                "user": label, "path": logical, "size": meta.as_ref().map(|m| m.len()),
                "mtime_secs": meta.and_then(|m| m.modified().ok()).and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs()),
                "content_collected": copied,
            }));
        }
        for d in home_cred_dirs {
            let d_logical = format!("{home}/{d}");
            let d_rp = ctx.resolve_src(&d_logical);
            if !d_rp.is_dir() { continue; }
            if let Ok(rd) = std::fs::read_dir(&d_rp) {
                for e in rd.flatten().take(200) {
                    let ep = e.path();
                    if !ep.is_file() { continue; }
                    let fname = e.file_name().to_string_lossy().into_owned();
                    if fname.ends_with(".log") || fname.ends_with(".lock") { continue; }
                    let logical = format!("{d_logical}/{fname}");
                    let copied = if full {
                        ctx.copy_logical(&logical, 32 << 20, false, true).is_ok()
                    } else { false };
                    let meta = std::fs::metadata(&ep).ok();
                    entries.push(json!({
                        "user": label, "path": logical, "size": meta.as_ref().map(|m| m.len()),
                        "mtime_secs": meta.and_then(|m| m.modified().ok()).and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs()),
                        "content_collected": copied,
                    }));
                }
            }
        }
    }

    for dir in ["/etc/wireguard", "/etc/openvpn"] {
        if let Ok(rd) = std::fs::read_dir(ctx.resolve_src(dir)) {
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().into_owned();
                if !name.ends_with(".conf") && !name.ends_with(".ovpn") { continue; }
                let logical = format!("{dir}/{name}");
                let copied = if full { ctx.copy_logical(&logical, 16 << 20, false, true).is_ok() } else { false };
                entries.push(json!({"user": "system", "path": logical, "content_collected": copied}));
            }
        }
    }

    let _ = ctx.write_json("sensitive/credentials_inventory.json", &json!({
        "sensitive_policy": if full { "full" } else { "metadata-only" },
        "potential_secret_files_seen": entries.len(),
        "entries": entries,
    }), Some("/home"), true);
}
