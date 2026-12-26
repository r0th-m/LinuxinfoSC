use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;

use serde_json::{json, Value};

use crate::ctx::CollectorContext;

pub fn normalize_logical(p: &str) -> String {
    let mut stack: Vec<&str> = Vec::new();
    for seg in p.split('/') {
        match seg {
            "" | "." => {}
            ".." => { stack.pop(); }
            s => stack.push(s),
        }
    }
    format!("/{}", stack.join("/"))
}

pub fn parent_logical(p: &str) -> String {
    let norm = normalize_logical(p);
    match norm.rfind('/') {
        Some(0) | None => "/".to_string(),
        Some(i) => norm[..i].to_string(),
    }
}

pub fn resolve_symlink_in_root(ctx: &CollectorContext, start_logical: &str) -> Option<(String, usize)> {
    let mut cur = normalize_logical(start_logical);
    let mut hops = 0usize;
    loop {
        if hops >= 40 { return None; }
        let rp = ctx.resolve_src(&cur);
        let Ok(lm) = std::fs::symlink_metadata(&rp) else { return None };
        if !lm.file_type().is_symlink() {
            return Some((cur, hops));
        }
        let Ok(t) = std::fs::read_link(&rp) else { return None };
        let ts = t.to_string_lossy();
        cur = if ts.starts_with('/') {
            normalize_logical(&ts)
        } else {
            normalize_logical(&format!("{}/{}", parent_logical(&cur), ts))
        };
        hops += 1;
    }
}

pub fn lexical_mode(ctx: &CollectorContext, logical: &str) -> Option<u32> {
    let rp = ctx.resolve_src(logical);
    let lm = std::fs::symlink_metadata(&rp).ok()?;
    if lm.file_type().is_symlink() && ctx.opts.offline_root.is_none() {
        if let Ok(m) = std::fs::metadata(&rp) {
            return Some(m.mode());
        }
    }
    Some(lm.mode())
}

pub fn command_target_info(ctx: &CollectorContext, phase: &str, raw_cmd: &str) -> Value {
    let trimmed = raw_cmd.trim_start();
    let after_mods = trimmed.trim_start_matches(|c| matches!(c, '-' | '@' | ':' | '+' | '!'));
    let s = after_mods.trim_start();
    let argv0: String = if s.starts_with('"') || s.starts_with('\'') {
        let q = s.chars().next().unwrap();
        let mut out = String::new();
        let mut esc = false;
        for c in s[1..].chars() {
            if esc { out.push(c); esc = false; continue; }
            if c == '\\' { esc = true; continue; }
            if c == q { break; }
            out.push(c);
        }
        out
    } else {
        s.split_whitespace().next().unwrap_or("").to_string()
    };

    let mut obj = serde_json::Map::new();
    obj.insert("phase".into(), json!(phase));
    obj.insert("command_raw".into(), json!(raw_cmd));
    obj.insert("argv0".into(), json!(argv0));

    if argv0.is_empty() || !argv0.starts_with('/') || argv0.contains('%') {
        obj.insert("target_state".into(), json!("unresolved"));
        obj.insert("target_exists".into(), Value::Null);
        obj.insert("target_executable".into(), Value::Null);
        return Value::Object(obj);
    }
    let norm = normalize_logical(&argv0);
    let rp = ctx.resolve_src(&norm);
    match std::fs::symlink_metadata(&rp) {
        Ok(lm) => {
            let (exists, exec_flag) = if lm.file_type().is_symlink() {
                if let Some((resolved, _)) = resolve_symlink_in_root(ctx, &norm) {
                    let rrp = ctx.resolve_src(&resolved);
                    match std::fs::symlink_metadata(&rrp) {
                        Ok(tm) => (true, tm.mode() & 0o111 != 0),
                        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => (false, false),
                        Err(_) => (false, false),
                    }
                } else {
                    (false, false)
                }
            } else {
                (true, lm.mode() & 0o111 != 0)
            };
            obj.insert("resolved_logical_path".into(), json!(norm));
            obj.insert("target_state".into(), json!(if exists { "present" } else { "missing" }));
            obj.insert("target_exists".into(), json!(exists));
            obj.insert("target_executable".into(), json!(exec_flag));
        }
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            obj.insert("resolved_logical_path".into(), json!(norm));
            obj.insert("target_state".into(), json!("inaccessible"));
            obj.insert("target_exists".into(), Value::Null);
            obj.insert("target_executable".into(), Value::Null);
        }
        Err(_) => {
            obj.insert("resolved_logical_path".into(), json!(norm));
            obj.insert("target_state".into(), json!("missing"));
            obj.insert("target_exists".into(), json!(false));
            obj.insert("target_executable".into(), json!(false));
        }
    }
    Value::Object(obj)
}

pub fn systemd_dropin_dnames(unit_name: &str) -> Vec<String> {
    let Some((stem, ext)) = unit_name.rsplit_once('.') else {
        return vec![format!("{unit_name}.d")];
    };
    let mut names = vec![format!("{ext}.d")];
    let mut prefixes = Vec::new();
    let mut prefix = stem;
    while let Some(idx) = prefix.rfind('-') {
        prefix = &prefix[..idx];
        prefixes.push(format!("{prefix}-.{ext}.d"));
    }
    prefixes.reverse();
    names.extend(prefixes);
    if let Some(at_pos) = stem.find('@') {
        let suffix = &stem[at_pos + 1..];
        if !suffix.is_empty() {
            let tmpl_prefix = &stem[..at_pos + 1];
            names.push(format!("{tmpl_prefix}.{ext}.d"));
        }
    }
    names.push(format!("{stem}.{ext}.d"));
    let mut dedup = Vec::new();
    for n in names {
        if !dedup.contains(&n) { dedup.push(n); }
    }
    dedup
}

pub fn trigger_target_unit(ctx_name: &str, unit_val: Option<&str>) -> (Option<String>, &'static str) {
    if let Some(u) = unit_val.map(|s| s.trim()).filter(|s| !s.is_empty()) {
        if u.ends_with(".service") || u.ends_with(".mount") {
            return (Some(u.to_string()), "Unit=");
        }
    }
    if let Some(stem) = ctx_name.strip_suffix(".timer") {
        return (Some(format!("{stem}.service")), "stem_convention");
    }
    if let Some(stem) = ctx_name.strip_suffix(".socket") {
        return (Some(format!("{stem}.service")), "stem_convention");
    }
    if let Some(stem) = ctx_name.strip_suffix(".path") {
        return (Some(format!("{stem}.service")), "stem_convention");
    }
    if let Some(stem) = ctx_name.strip_suffix(".automount") {
        return (Some(format!("{stem}.mount")), "stem_convention");
    }
    (None, "none")
}

pub fn wildcard_match(pat: &str, name: &str) -> bool {
    let p: Vec<char> = pat.chars().collect();
    let n: Vec<char> = name.chars().collect();
    let (mut pi, mut ni) = (0usize, 0usize);
    let mut star: Option<usize> = None;
    let mut match_n = 0usize;
    while ni < n.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == n[ni]) {
            pi += 1;
            ni += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            pi += 1;
            match_n = ni;
        } else if let Some(s) = star {
            pi = s + 1;
            match_n += 1;
            ni = match_n;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' { pi += 1; }
    pi == p.len()
}

pub fn expand_glob_in_root(ctx: &CollectorContext, pattern_logical: &str) -> Vec<String> {
    let norm = normalize_logical(pattern_logical);
    if !norm.contains('*') && !norm.contains('?') {
        return vec![norm];
    }
    let parts: Vec<String> = norm.trim_start_matches('/').split('/').map(|s| s.to_string()).collect();
    let mut cur_paths: Vec<String> = vec![String::new()];
    for part in &parts {
        if part.is_empty() { continue; }
        let mut next_paths = Vec::new();
        if part.contains('*') || part.contains('?') {
            for base in &cur_paths {
                let logical_dir = if base.is_empty() { "/".to_string() } else { format!("/{base}") };
                let rp = ctx.resolve_src(&logical_dir);
                if let Ok(rd) = std::fs::read_dir(&rp) {
                    for e in rd.flatten() {
                        let fname = e.file_name().to_string_lossy().to_string();
                        if wildcard_match(part, &fname) {
                            let joined = if base.is_empty() { fname } else { format!("{base}/{fname}") };
                            next_paths.push(joined);
                        }
                    }
                }
            }
        } else {
            for base in &cur_paths {
                let joined = if base.is_empty() { part.clone() } else { format!("{base}/{part}") };
                next_paths.push(joined);
            }
        }
        cur_paths = next_paths;
        if cur_paths.len() > 8192 { cur_paths.truncate(8192); break; }
    }
    cur_paths.into_iter().map(|s| format!("/{s}")).collect()
}

pub fn strip_hash_comment(line: &str) -> &str {
    let mut in_dq = false;
    let mut in_sq = false;
    for (i, ch) in line.char_indices() {
        match ch {
            '"' if !in_sq => in_dq = !in_dq,
            '\'' if !in_dq => in_sq = !in_sq,
            '#' if !in_dq && !in_sq => return &line[..i],
            _ => {}
        }
    }
    line
}

pub fn parse_udev_rule_line(line: &str) -> Vec<(String, String, String)> {
    let mut fields = Vec::new();
    let mut cur = String::new();
    let mut in_q = false;
    for ch in line.chars() {
        match ch {
            '"' => { in_q = !in_q; cur.push(ch); }
            ',' if !in_q => {
                if !cur.trim().is_empty() { fields.push(cur.trim().to_string()); }
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    if !cur.trim().is_empty() { fields.push(cur.trim().to_string()); }

    let mut out = Vec::new();
    for f in fields {
        if !f.contains('=') { continue; }
        let eq_pos = f.find('=').unwrap();
        let lhs = f[..eq_pos].trim();
        let last_ch = lhs.chars().last().unwrap_or(' ');
        let (lhs_clean, op) = if matches!(last_ch, '+' | ':' | '-') {
            (&lhs[..lhs.len() - 1], format!("{last_ch}="))
        } else {
            (lhs, "=".to_string())
        };
        let val = f[eq_pos + 1..].trim().trim_matches('"').to_string();
        let key = lhs_clean.trim();
        let base_key = key.split('{').next().unwrap_or(key).to_string();
        let kind = match (base_key.as_str(), op.as_str()) {
            ("RUN", _) => {
                if key.contains("{builtin}") { Some("RUN_builtin") } else { Some("RUN_program") }
            }
            ("IMPORT", _) if key.contains("program") => Some("IMPORT_program"),
            ("PROGRAM", _) => Some("PROGRAM_match"),
            ("WANTS", _) => Some("WANTS_unit"),
            _ => None,
        };
        if let Some(k) = kind {
            out.push((k.to_string(), key.to_string(), val));
        }
    }
    out
}

pub fn udev_logical_lines(text: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut start_ln = 1usize;
    for (idx, raw) in text.lines().enumerate() {
        let t = raw.trim();
        if cur.is_empty() {
            start_ln = idx + 1;
            if t.is_empty() || t.starts_with('#') { continue; }
        }
        let stripped = strip_hash_comment(t).trim_end();
        let backslashes = stripped.chars().rev().take_while(|c| *c == '\\').count();
        if backslashes % 2 == 1 {
            cur.push_str(&stripped[..stripped.len() - 1]);
            cur.push(' ');
        } else {
            cur.push_str(stripped);
            out.push((start_ln, cur.trim().to_string()));
            cur.clear();
        }
    }
    if !cur.trim().is_empty() {
        out.push((start_ln, cur.trim().to_string()));
    }
    out
}

pub fn collect_udev_effective(ctx: &mut CollectorContext) -> Value {
    let dirs: [(&str, u32); 5] = [
        ("/etc/udev/rules.d", 0),
        ("/run/udev/rules.d", 1),
        ("/usr/local/lib/udev/rules.d", 2),
        ("/usr/lib/udev/rules.d", 3),
        ("/lib/udev/rules.d", 4),
    ];
    let mut by_fname: BTreeMap<String, (u32, String, PathBuf, bool)> = BTreeMap::new();
    for (dir, rank) in dirs {
        let rp = ctx.resolve_src(dir);
        let Ok(rd) = std::fs::read_dir(&rp) else { continue };
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if !name.ends_with(".rules") { continue; }
            let p = e.path();
            let is_null_mask = std::fs::symlink_metadata(&p).map(|m| {
                if m.file_type().is_symlink() {
                    std::fs::read_link(&p).map(|t| t == PathBuf::from("/dev/null")).unwrap_or(false)
                } else { false }
            }).unwrap_or(false);
            let logical = format!("{dir}/{name}");
            let should_replace = match by_fname.get(&name) {
                Some((cur_r, _, _, _)) => rank < *cur_r,
                None => true,
            };
            if should_replace {
                by_fname.insert(name, (rank, logical, p, is_null_mask));
            }
        }
    }

    let mut actions = Vec::new();
    let mut masked_files = Vec::new();
    let mut evaluated = 0usize;
    for (fname, (_r, logical, p, is_null_mask)) in &by_fname {
        let content = ctx.read_regular_text(p, 8 << 20).unwrap_or_default();
        let trimmed = content.trim();
        if *is_null_mask || trimmed.is_empty() {
            masked_files.push(json!({"rules_filename": fname, "winning_source": logical, "empty_or_null_mask": true}));
            continue;
        }
        evaluated += 1;
        for (ln, rule_line) in udev_logical_lines(&content) {
            for (kind, key, val) in parse_udev_rule_line(&rule_line) {
                let unit_hint = val.split_whitespace().find(|t| t.ends_with(".service")).map(|s| s.to_string());
                actions.push(json!({
                    "rules_filename": fname,
                    "source": logical,
                    "line_number": ln,
                    "kind": kind,
                    "key": key,
                    "value": val,
                    "systemd_unit_hint": unit_hint,
                    "raw_rule": rule_line,
                }));
            }
        }
    }

    let count = actions.len();
    let _ = ctx.write_jsonl("persistence/udev_effective_actions.jsonl", &actions, Some("/etc/udev/rules.d"));
    json!({
        "distinct_udev_rule_filenames": by_fname.len(),
        "effective_rules_files_evaluated": evaluated,
        "masked_rules_filenames": masked_files,
        "effective_udev_actions_extracted": count,
        "note": "Udev filename precedence /etc > /run > /usr/local/lib > /usr/lib > /lib with empty and /dev/null masks evaluated; RUN{program}, RUN{builtin}, IMPORT{program}, PROGRAM and WANTS directives parsed; raw files mirrored under raw/",
    })
}

pub fn collect_loader_config(ctx: &mut CollectorContext) -> Value {
    let mut preload_items = Vec::new();
    let preload_logical = "/etc/ld.so.preload";
    if let Ok(txt) = ctx.read_regular_text(&ctx.resolve_src(preload_logical), 4 << 20) {
        for (ln, raw) in txt.lines().enumerate() {
            let clean = strip_hash_comment(raw);
            for tok in clean.split_whitespace() {
                let norm = normalize_logical(tok);
                let exists = std::fs::symlink_metadata(ctx.resolve_src(&norm)).is_ok();
                preload_items.push(json!({
                    "token": tok,
                    "normalized_logical_path": norm,
                    "target_entry_exists": exists,
                    "source": preload_logical,
                    "line_number": ln + 1,
                }));
            }
        }
    }

    let mut seen_files: BTreeSet<String> = BTreeSet::new();
    let mut pending: Vec<(String, bool)> = Vec::new();
    pending.push(("/etc/ld.so.conf".to_string(), true));
    if let Ok(rd) = std::fs::read_dir(ctx.resolve_src("/etc/ld.so.conf.d")) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if !name.ends_with(".conf") { continue; }
            pending.push((format!("/etc/ld.so.conf.d/{name}"), false));
        }
    }

    let mut search_dirs = Vec::new();
    let mut includes = Vec::new();
    let mut missing_includes = Vec::new();
    while let Some((file_lg, via_include)) = pending.pop() {
        let norm_file = normalize_logical(&file_lg);
        if !seen_files.insert(norm_file.clone()) { continue; }
        if seen_files.len() > 4096 { break; }
        let Ok(content) = ctx.read_regular_text(&ctx.resolve_src(&norm_file), 8 << 20) else { continue };
        let parent_lg = parent_logical(&norm_file);
        for (ln, raw) in content.lines().enumerate() {
            let v = strip_hash_comment(raw).trim();
            if v.is_empty() { continue; }
            if let Some(rest) = v.strip_prefix("include") {
                if rest.chars().next().map(|c| c.is_whitespace()).unwrap_or(false) {
                    for pat in rest.split_whitespace() {
                        let full_pat = if pat.starts_with('/') {
                            normalize_logical(pat)
                        } else {
                            normalize_logical(&format!("{parent_lg}/{pat}"))
                        };
                        let matched = expand_glob_in_root(ctx, &full_pat);
                        if matched.is_empty() {
                            missing_includes.push(json!({"pattern": pat, "expanded_pattern": full_pat, "referenced_from": norm_file, "line_number": ln + 1}));
                        }
                        for m in &matched {
                            includes.push(json!({
                                "pattern": pat,
                                "matched_logical_path": m,
                                "referenced_from": norm_file,
                                "line_number": ln + 1,
                            }));
                        }
                        let mut sorted_m = matched;
                        sorted_m.sort();
                        for m in sorted_m.into_iter().rev() {
                            pending.push((m, true));
                        }
                    }
                    continue;
                }
            }
            let search_dir = if v.starts_with('/') { normalize_logical(v) } else { normalize_logical(&format!("{parent_lg}/{v}")) };
            let rp = ctx.resolve_src(&search_dir);
            let dir_exists = std::fs::metadata(&rp).map(|m| m.is_dir()).unwrap_or(false);
            search_dirs.push(json!({
                "search_directory": search_dir,
                "source_file": norm_file,
                "line_number": ln + 1,
                "found_via_include": via_include,
                "directory_exists": dir_exists,
            }));
        }
    }

    let summary = json!({
        "ld_so_preload_items_count": preload_items.len(),
        "ld_so_conf_files_parsed": seen_files.len(),
        "ld_so_search_directories_count": search_dirs.len(),
        "ld_so_includes_expanded_count": includes.len(),
        "ld_so_preload_items": preload_items,
        "ld_so_search_directories": search_dirs,
        "ld_so_unresolved_include_globs": missing_includes,
        "note": "ld.so.preload tokens and recursive ld.so.conf include globs evaluated lexically inside scan root without executing ldconfig",
    });
    let _ = ctx.write_json("persistence/ld_so_config_summary.json", &summary, Some("/etc/ld.so.conf"), true);
    summary
}

pub fn collect_alternatives(ctx: &mut CollectorContext) -> Value {
    let mut entries = Vec::new();
    let mut missing_target = 0usize;
    if let Ok(rd) = std::fs::read_dir(ctx.resolve_src("/etc/alternatives")) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            let logical = format!("/etc/alternatives/{name}");
            let p = e.path();
            let Ok(lm) = std::fs::symlink_metadata(&p) else { continue };
            if lm.is_dir() { continue; }
            let raw_target = if lm.file_type().is_symlink() {
                std::fs::read_link(&p).ok().map(|t| t.to_string_lossy().to_string())
            } else { None };
            if let Some(rt) = &raw_target {
                ctx.note_symlink(&logical, rt.clone());
            }
            let resolved = resolve_symlink_in_root(ctx, &logical).map(|(p, _)| p);
            let target_exists = resolved.as_ref().map(|r| std::fs::symlink_metadata(ctx.resolve_src(r)).is_ok()).unwrap_or(false);
            if !target_exists { missing_target += 1; }
            entries.push(json!({
                "alternative_name": name,
                "link_path": logical,
                "link_target_raw": raw_target,
                "resolved_target_logical": resolved,
                "resolved_target_exists": target_exists,
                "mtime_ns": lm.mtime() * 1_000_000_000 + lm.mtime_nsec(),
            }));
        }
    }
    entries.sort_by(|a, b| a["alternative_name"].as_str().cmp(&b["alternative_name"].as_str()));
    let count = entries.len();
    let _ = ctx.write_json("persistence/alternatives_symlinks.json", &json!(entries), Some("/etc/alternatives"), false);
    json!({
        "alternatives_entries_count": count,
        "alternatives_entries_with_missing_target": missing_target,
        "note": "Symlink targets resolved lexically inside scan root; target binaries are not copied or executed",
    })
}

pub fn collect_network_hooks(ctx: &mut CollectorContext) -> Value {
    let dirs = [
        "/etc/NetworkManager/dispatcher.d",
        "/etc/network/if-up.d",
        "/etc/network/if-down.d",
        "/etc/dhcp/dhclient-enter-hooks.d",
        "/etc/dhcp/dhclient-exit-hooks.d",
        "/etc/ppp/ip-up.d",
        "/etc/ppp/ip-down.d",
    ];
    let mut mirrored_dirs = Vec::new();
    for d in dirs {
        let stats = ctx.mirror_into(d, "raw", 32 << 20, 8 << 20, false, None);
        if stats.missing_paths == 0 || ctx.resolve_src(d).exists() {
            mirrored_dirs.push(d.to_string());
        }
    }

    let mut entries = Vec::new();
    for d in &mirrored_dirs {
        collect_hook_files_recursive(ctx, d, d, 0, &mut entries);
    }
    entries.sort_by(|a, b| a["logical_path"].as_str().cmp(&b["logical_path"].as_str()));
    let total = entries.len();
    let exec_count = entries.iter().filter(|e| e["executable"].as_bool().unwrap_or(false)).count();
    let _ = ctx.write_json("persistence/network_hook_files.json", &json!(entries), Some("/etc/NetworkManager/dispatcher.d"), false);
    json!({
        "network_hook_directories_present": mirrored_dirs,
        "network_hook_files_total": total,
        "network_hook_files_executable": exec_count,
        "note": "NetworkManager dispatcher (including pre-up/pre-down/no-wait subdirs), ifupdown and DHCP/PPP hook scripts mirrored raw; metadata includes executable bit and symlink target without executing scripts",
    })
}

fn collect_hook_files_recursive(ctx: &mut CollectorContext, cur_logical: &str, root_logical: &str, depth: usize, out: &mut Vec<Value>) {
    if depth > 4 { return; }
    let rp = ctx.resolve_src(cur_logical);
    let Ok(rd) = std::fs::read_dir(&rp) else { return };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        let logical = format!("{}/{}", cur_logical.trim_end_matches('/'), name);
        let p = e.path();
        let Ok(lm) = std::fs::symlink_metadata(&p) else { continue };
        if lm.is_dir() {
            collect_hook_files_recursive(ctx, &logical, root_logical, depth + 1, out);
            continue;
        }
        if lm.file_type().is_symlink() {
            if let Ok(t) = std::fs::read_link(&p) {
                ctx.note_symlink(&logical, t.to_string_lossy().to_string());
            }
        }
        let is_exec = if let Some(m) = lexical_mode(ctx, &logical) { m & 0o111 != 0 } else { false };
        out.push(json!({
            "logical_path": logical,
            "hook_root": root_logical,
            "is_symlink": lm.file_type().is_symlink(),
            "size": lm.len(),
            "executable": is_exec,
            "mtime_ns": lm.mtime() * 1_000_000_000 + lm.mtime_nsec(),
        }));
    }
}

pub fn collect_mount_and_autofs_hooks(ctx: &mut CollectorContext) -> Value {
    let _ = ctx.copy_logical("/etc/auto.master", 4 << 20, false, false);
    let _ = ctx.mirror_into("/etc/auto.master.d", "raw", 16 << 20, 4 << 20, false, None);

    let mut master_lines = Vec::new();
    let mut master_sources = vec!["/etc/auto.master".to_string()];
    if let Ok(rd) = std::fs::read_dir(ctx.resolve_src("/etc/auto.master.d")) {
        for e in rd.flatten() {
            let fname = e.file_name().to_string_lossy().to_string();
            if !fname.ends_with(".autofs") { continue; }
            master_sources.push(format!("/etc/auto.master.d/{fname}"));
        }
    }
    for src in master_sources {
        if let Ok(txt) = ctx.read_regular_text(&ctx.resolve_src(&src), 4 << 20) {
            for (ln, raw) in txt.lines().enumerate() {
                let v = strip_hash_comment(raw).trim();
                if v.is_empty() { continue; }
                let f: Vec<&str> = v.split_whitespace().collect();
                let map_spec = f.get(1).copied().unwrap_or("");
                let is_program_map = map_spec.starts_with('/');
                let resolved_map = resolve_symlink_in_root(ctx, map_spec).map(|(p, _)| p);
                let map_exists = if is_program_map {
                    std::fs::symlink_metadata(ctx.resolve_src(map_spec)).is_ok()
                } else {
                    std::fs::symlink_metadata(ctx.resolve_src(&normalize_logical(map_spec))).is_ok()
                };
                master_lines.push(json!({
                    "source": src,
                    "line_number": ln + 1,
                    "mount_point": f.first().copied().unwrap_or(""),
                    "map_specification": map_spec,
                    "extra_options": if f.len() > 2 { Some(f[2..].join(" ")) } else { None },
                    "map_kind": if is_program_map { "executable_program_map" } else { "map_file_or_builtin" },
                    "map_entry_exists": map_exists,
                    "resolved_map_logical": resolved_map,
                    "raw_line": v,
                }));
            }
        }
    }

    let mut fstab_x_systemd = Vec::new();
    if let Ok(txt) = ctx.read_regular_text(&ctx.resolve_src("/etc/fstab"), 4 << 20) {
        for (ln, raw) in txt.lines().enumerate() {
            let v = strip_hash_comment(raw).trim();
            if v.is_empty() { continue; }
            let f: Vec<&str> = v.split_whitespace().collect();
            if f.len() < 4 { continue; }
            let xs: Vec<&str> = f[3].split(',').filter(|o| o.starts_with("x-systemd.")).collect();
            if xs.is_empty() { continue; }
            fstab_x_systemd.push(json!({
                "line_number": ln + 1,
                "device_spec": f[0],
                "mount_point": f[1],
                "fs_type": f[2],
                "x_systemd_options": xs.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
                "has_x_systemd_automount": xs.iter().any(|o| o.starts_with("x-systemd.automount")),
                "raw_line": v,
            }));
        }
    }

    let mut media_markers = Vec::new();
    for base in ["/media", "/run/media", "/mnt"] {
        let rp = ctx.resolve_src(base);
        let Ok(rd) = std::fs::read_dir(&rp) else { continue };
        for e in rd.flatten() {
            let Ok(lm) = std::fs::symlink_metadata(&e.path()) else { continue };
            if !lm.is_dir() { continue; }
            let mdir_logical = format!("{base}/{}", e.file_name().to_string_lossy());
            let autorun_candidates = [".autorun", "autorun", "autorun.sh"];
            let mut found_autorun: Option<String> = None;
            let mut autorun_marks = Vec::new();
            for name in autorun_candidates {
                let al = format!("{mdir_logical}/{name}");
                if std::fs::symlink_metadata(ctx.resolve_src(&al)).is_ok() {
                    let selected = found_autorun.is_none();
                    if selected { found_autorun = Some(al.clone()); }
                    autorun_marks.push(json!({"path": al, "selected": selected}));
                }
            }
            let autoopen_candidates = [".autoopen", "autoopen"];
            let mut found_autoopen: Option<String> = None;
            let mut autoopen_marks = Vec::new();
            for name in autoopen_candidates {
                let al = format!("{mdir_logical}/{name}");
                if std::fs::symlink_metadata(ctx.resolve_src(&al)).is_ok() {
                    let selected = found_autoopen.is_none();
                    if selected { found_autoopen = Some(al.clone()); }
                    autoopen_marks.push(json!({"path": al, "selected": selected}));
                }
            }
            if found_autorun.is_some() || found_autoopen.is_some() {
                let mut autoopen_target_info = Value::Null;
                if let Some(ao_path) = &found_autoopen {
                    if let Ok(txt) = ctx.read_regular_text(&ctx.resolve_src(ao_path), 4096) {
                        let first = txt.lines().map(|l| l.trim()).find(|l| !l.is_empty()).unwrap_or("").to_string();
                        let valid_rel = !first.is_empty() && !first.starts_with('/') && !first.split('/').any(|s| s == "..");
                        let target_logical = format!("{mdir_logical}/{first}");
                        let target_meta = if valid_rel { std::fs::symlink_metadata(ctx.resolve_src(&target_logical)).ok() } else { None };
                        autoopen_target_info = json!({
                            "requested_target": first,
                            "valid_relative_no_parent_traversal": valid_rel,
                            "target_entry_exists": target_meta.is_some(),
                            "target_is_executable": target_meta.as_ref().map(|m| m.mode() & 0o111 != 0),
                            "target_not_executable": target_meta.as_ref().map(|m| m.mode() & 0o111 == 0),
                        });
                    }
                }
                media_markers.push(json!({
                    "media_root": mdir_logical,
                    "autorun_candidates": autorun_marks,
                    "autoopen_candidates": autoopen_marks,
                    "selected_autorun": found_autorun,
                    "selected_autoopen": found_autoopen,
                    "autoopen_target_validation": autoopen_target_info,
                }));
            }
        }
    }

    let _ = ctx.write_json("persistence/mount_autofs_hooks.json", &json!({
        "autofs_master_lines": master_lines,
        "fstab_x_systemd_entries": fstab_x_systemd,
        "mounted_media_autorun_markers": media_markers,
        "note": "Static autofs master maps, fstab x-systemd.* options and existing media autorun/autoopen markers; no media mounted and no marker executed",
    }), Some("/etc/auto.master"), false);

    json!({
        "autofs_master_lines_count": master_lines.len(),
        "autofs_executable_program_maps_count": master_lines.iter().filter(|m| m["map_kind"] == "executable_program_map").count(),
        "fstab_x_systemd_entries_count": fstab_x_systemd.len(),
        "mounted_media_with_autorun_or_autoopen_markers_count": media_markers.len(),
    })
}

pub fn collect_cron_run_parts_and_line_flags(ctx: &mut CollectorContext) -> Vec<Value> {
    let mut dir_set: BTreeSet<String> = [
        "/etc/cron.hourly".to_string(),
        "/etc/cron.daily".to_string(),
        "/etc/cron.weekly".to_string(),
        "/etc/cron.monthly".to_string(),
    ].into_iter().collect();
    if let Ok(txt) = ctx.read_regular_text(&ctx.resolve_src("/etc/crontab"), 4 << 20) {
        for raw in txt.lines() {
            let v = strip_hash_comment(raw);
            if let Some(pos) = v.find("run-parts") {
                let after = &v[pos + "run-parts".len()..];
                for tok in after.split_whitespace() {
                    if tok.starts_with('/') {
                        dir_set.insert(normalize_logical(tok));
                    }
                }
            }
        }
    }
    let mut jobs = Vec::new();
    for dir in &dir_set {
        let dir = dir.as_str();
        let rp = ctx.resolve_src(dir);
        let Ok(rd) = std::fs::read_dir(&rp) else { continue };
        for e in rd.flatten() {
            let fname = e.file_name().to_string_lossy().to_string();
            let logical = format!("{dir}/{fname}");
            let p = e.path();
            let Ok(lm) = std::fs::symlink_metadata(&p) else { continue };
            if lm.is_dir() { continue; }
            let exec_mode = lexical_mode(ctx, &logical).map(|m| m & 0o111 != 0).unwrap_or(false);
            let has_dot = fname.contains('.');
            let is_symlink = lm.file_type().is_symlink();
            let link_target = if is_symlink { std::fs::read_link(&p).ok().map(|t| t.to_string_lossy().to_string()) } else { None };
            if let Some(t) = &link_target { ctx.note_symlink(&logical, t.clone()); }
            jobs.push(json!({
                "source": logical,
                "run_parts_directory": dir,
                "executable": exec_mode,
                "filename_contains_dot": has_dot,
                "filename_starts_with_dot": fname.starts_with('.'),
                "run_parts_would_run_default": exec_mode && !has_dot && !fname.starts_with('.'),
                "is_symlink": is_symlink,
                "symlink_target": link_target,
                "size": lm.len(),
                "mtime_ns": lm.mtime() * 1_000_000_000 + lm.mtime_nsec(),
                "note": "run_parts_would_run_default checks classic run-parts executable bit and no-dot filename convention; cron daemon run-parts implementation/options on target may differ",
            }));
        }
    }
    jobs.sort_by(|a, b| a["source"].as_str().cmp(&b["source"].as_str()));
    jobs
}

pub fn parse_desktop_file(text: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let mut in_desktop_entry = false;
    for raw in text.lines() {
        let l = raw.trim_end_matches('\r').trim();
        if l.is_empty() || l.starts_with('#') { continue; }
        if l.starts_with('[') && l.ends_with(']') {
            in_desktop_entry = l == "[Desktop Entry]";
            continue;
        }
        if !in_desktop_entry { continue; }
        if let Some((k, v)) = l.split_once('=') {
            out.entry(k.trim().to_string()).or_insert_with(|| v.trim().to_string());
        }
    }
    out
}

pub fn collect_xdg_desktop_persistence(ctx: &mut CollectorContext) -> Value {
    let mut system_map: BTreeMap<String, (String, BTreeMap<String, String>)> = BTreeMap::new();
    let sys_dir = "/etc/xdg/autostart";
    let rp = ctx.resolve_src(sys_dir);
    if let Ok(rd) = std::fs::read_dir(&rp) {
        for e in rd.flatten() {
            let fname = e.file_name().to_string_lossy().to_string();
            if !fname.ends_with(".desktop") { continue; }
            let logical = format!("{sys_dir}/{fname}");
            if let Ok(txt) = ctx.read_regular_text(&e.path(), 4 << 20) {
                system_map.insert(fname, (logical, parse_desktop_file(&txt)));
            }
        }
    }

    let mut user_entries = Vec::new();
    let mut system_effective = Vec::new();
    for (fname, (logical, kv)) in &system_map {
        let hidden = kv.get("Hidden").map(|v| v.eq_ignore_ascii_case("true")).unwrap_or(false);
        let exec = kv.get("Exec").cloned().unwrap_or_default();
        system_effective.push(json!({
            "desktop_file": fname,
            "source": logical,
            "origin": "system",
            "hidden": hidden,
            "effective_autostart": !hidden && !exec.is_empty(),
            "exec": exec,
            "only_show_in": kv.get("OnlyShowIn").cloned().unwrap_or_default(),
        }));
    }

    for (label, home, is_cur) in crate::p5::enumerate_homes(ctx) {
        let au_logical = format!("{home}/.config/autostart");
        let rp = ctx.resolve_src(&au_logical);
        let Ok(rd) = std::fs::read_dir(&rp) else { continue };
        for e in rd.flatten() {
            let fname = e.file_name().to_string_lossy().to_string();
            if !fname.ends_with(".desktop") { continue; }
            let logical = format!("{au_logical}/{fname}");
            let Ok(txt) = ctx.read_regular_text(&e.path(), 4 << 20) else { continue };
            let kv = parse_desktop_file(&txt);
            let hidden = kv.get("Hidden").map(|v| v.eq_ignore_ascii_case("true")).unwrap_or(false);
            let shadows_system = system_map.contains_key(&fname);
            let exec = kv.get("Exec").cloned().unwrap_or_default();
            user_entries.push(json!({
                "desktop_file": fname,
                "source": logical,
                "origin": "user",
                "user_label": label,
                "user_dir_kind": if is_cur { "current_user" } else { "other_user" },
                "hidden": hidden,
                "shadows_system_desktop_file": shadows_system,
                "masks_system_autostart_via_hidden": hidden && shadows_system,
                "effective_user_autostart": !hidden && !exec.is_empty(),
                "exec": exec,
                "only_show_in": kv.get("OnlyShowIn").cloned().unwrap_or_default(),
                "no_display": kv.get("NoDisplay").cloned().unwrap_or_default(),
            }));
        }
    }

    let mut app_launcher_entries = Vec::new();
    let mut load_ext_count = 0usize;
    for app_root in ["/usr/share/applications", "/usr/local/share/applications"] {
        collect_desktop_exec_recursive(ctx, app_root, app_root, 0, &mut app_launcher_entries, &mut load_ext_count);
    }

    let system_disabled_hidden = system_effective.iter().filter(|e| e["hidden"] == true).count();
    let _ = ctx.write_json("persistence/xdg_autostart_effective.json", &json!({
        "system_xdg_autostart_entries": system_effective,
        "user_xdg_autostart_entries": user_entries,
        "application_launcher_desktop_exec_entries": app_launcher_entries,
        "note": "XDG autostart Hidden=true user override and /usr/share/applications Exec= evaluated statically; NoDisplay/OnlyShowIn reported raw without scoring",
    }), Some("/etc/xdg/autostart"), false);

    json!({
        "system_xdg_desktop_files_parsed": system_map.len(),
        "system_xdg_desktop_hidden_true_count": system_disabled_hidden,
        "user_xdg_desktop_files_parsed": user_entries.len(),
        "user_xdg_hidden_true_masking_system_count": user_entries.iter().filter(|e| e["masks_system_autostart_via_hidden"] == true).count(),
        "application_desktop_files_with_exec_scanned": app_launcher_entries.len(),
        "application_desktop_entries_with_load_extension_arg": load_ext_count,
    })
}

fn collect_desktop_exec_recursive(ctx: &CollectorContext, cur: &str, _root: &str, depth: usize, out: &mut Vec<Value>, load_ext_count: &mut usize) {
    if depth > 3 { return; }
    let rp = ctx.resolve_src(cur);
    let Ok(rd) = std::fs::read_dir(&rp) else { return };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        let logical = format!("{}/{}", cur.trim_end_matches('/'), name);
        let p = e.path();
        let Ok(lm) = std::fs::symlink_metadata(&p) else { continue };
        if lm.is_dir() {
            collect_desktop_exec_recursive(ctx, &logical, _root, depth + 1, out, load_ext_count);
            continue;
        }
        if !name.ends_with(".desktop") { continue; }
        let Ok(txt) = ctx.read_regular_text(&p, 4 << 20) else { continue };
        let kv = parse_desktop_file(&txt);
        if let Some(exec) = kv.get("Exec") {
            let load_exts = extract_load_extension_args(exec);
            if !load_exts.is_empty() { *load_ext_count += 1; }
            out.push(json!({
                "source": logical,
                "name": kv.get("Name").cloned().unwrap_or_default(),
                "exec": exec,
                "no_display": kv.get("NoDisplay").cloned().unwrap_or_default(),
                "hidden": kv.get("Hidden").cloned().unwrap_or_default(),
                "load_extension_arguments": load_exts,
            }));
        }
    }
}

pub fn extract_load_extension_args(exec: &str) -> Vec<String> {
    let mut out = Vec::new();
    let toks: Vec<&str> = exec.split_whitespace().collect();
    let mut i = 0usize;
    while i < toks.len() {
        let t = toks[i];
        if let Some(v) = t.strip_prefix("--load-extension=") {
            for p in v.split(',') { if !p.is_empty() { out.push(p.trim_matches('"').to_string()); } }
        } else if t == "--load-extension" && i + 1 < toks.len() {
            i += 1;
            for p in toks[i].split(',') { if !p.is_empty() { out.push(p.trim_matches('"').to_string()); } }
        }
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use linuxinfosc_core::CancelToken;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    fn tmp_root(tag: &str) -> std::path::PathBuf {
        let ns = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let p = std::env::temp_dir().join(format!("p6_hooks_test_{}_{}_{}", tag, std::process::id(), ns));
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn systemd_dropin_dir_chain_order() {
        assert_eq!(systemd_dropin_dnames("foo-bar.service"), vec!["service.d", "foo-.service.d", "foo-bar.service.d"]);
        assert_eq!(systemd_dropin_dnames("foo@inst.service"), vec!["service.d", "foo@.service.d", "foo@inst.service.d"]);
        assert_eq!(systemd_dropin_dnames("foo-bar@inst.service"), vec!["service.d", "foo-.service.d", "foo-bar@.service.d", "foo-bar@inst.service.d"]);
        assert_eq!(systemd_dropin_dnames("service.service"), vec!["service.d", "service.service.d"]);
    }

    #[test]
    fn udev_and_wildcard_and_load_extension_parsers() {
        let line = r#"ACTION=="add", SUBSYSTEM=="block", RUN+="/bin/run me.sh", IMPORT{program}="/usr/bin/probe --x", RUN{builtin}+="kmod load foo", WANTS="evil.service""#;
        let parsed = parse_udev_rule_line(line);
        let kinds: Vec<&str> = parsed.iter().map(|x| x.0.as_str()).collect();
        assert_eq!(kinds, vec!["RUN_program", "IMPORT_program", "RUN_builtin", "WANTS_unit"]);
        assert_eq!(parsed[0].2, "/bin/run me.sh");
        assert_eq!(parsed[1].2, "/usr/bin/probe --x");

        let logical = udev_logical_lines("RUN+=\"/bin/a\\\n  b\"\n# comment\nACTION==\"add\", RUN+=\"/bin/c\"\n");
        assert_eq!(logical.len(), 2, "continued line must merge");

        assert!(wildcard_match("*.conf", "evil.conf"));
        assert!(!wildcard_match("*.conf", "evil.conf.bak"));
        assert!(wildcard_match("a?c*", "abcdef"));
        assert!(!wildcard_match("a?c*", "ac"));

        let le = extract_load_extension_args("--no-sandbox --load-extension=/tmp/ext1,/tmp/ext2 --load-extension /tmp/ext3");
        assert_eq!(le, vec!["/tmp/ext1", "/tmp/ext2", "/tmp/ext3"]);
    }

    #[test]
    fn desktop_and_command_target_helpers() {
        let kv = parse_desktop_file("[Desktop Entry]\nName[zh_CN]=DemoZh\nName=Demo\nHidden=true\nExec=/usr/bin/demo %U\n[Desktop Action x]\nExec=/other\n");
        assert_eq!(kv.get("Name").map(|s| s.as_str()), Some("Demo"));
        assert_eq!(kv.get("Hidden").map(|s| s.as_str()), Some("true"));
        assert_eq!(kv.get("Exec").map(|s| s.as_str()), Some("/usr/bin/demo %U"));

        let root = tmp_root("cmd_target");
        fs::create_dir_all(root.join("bin")).unwrap();
        fs::write(root.join("bin/tool"), b"#!/bin/sh\n").unwrap();
        fs::set_permissions(root.join("bin/tool"), fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(root.join("plain.txt"), b"x").unwrap();

        let mut opts = linuxinfosc_core::spec::RunOpts::default();
        opts.offline_root = Some(root.clone());
        let evd = tmp_root("cmd_evd");
        let ctx = CollectorContext::new("test", opts, evd.clone(), CancelToken::new());

        let t1 = command_target_info(&ctx, "ExecStart", "+/bin/tool --flag");
        assert_eq!(t1["target_state"], "present");
        assert_eq!(t1["target_executable"], true);

        let t2 = command_target_info(&ctx, "ExecStartPre", "/plain.txt");
        assert_eq!(t2["target_state"], "present");
        assert_eq!(t2["target_executable"], false);

        let t3 = command_target_info(&ctx, "ExecStart", "/missing/file");
        assert_eq!(t3["target_state"], "missing");

        let t4 = command_target_info(&ctx, "ExecStart", "python3 -c pass");
        assert_eq!(t4["target_state"], "unresolved");
        assert!(t4["target_exists"].is_null());

        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&evd);
    }
}
