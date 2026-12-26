use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Read;
use std::path::PathBuf;

use linuxinfosc_core::path::sanitize_name;
use linuxinfosc_platform::cfg_parse::{self, SystemdUnitData};
use serde_json::{json, Value};

use crate::ctx::{read_small_text, CollectorContext};

fn unit_file_ext(name: &str) -> bool {
    const EXTS: [&str; 8] = [".service", ".timer", ".path", ".socket", ".target", ".mount", ".automount", ".slice"];
    EXTS.iter().any(|e| name.ends_with(e))
}

pub fn systemd(ctx: &mut CollectorContext) {
    #[derive(Clone)]
    struct UnitMain {
        rank: u32,
        logical: String,
        text: String,
        masked: bool,
        mtime_ns: i64,
    }
    struct DropFile {
        unit_dir_rank: u32,
        filename: String,
        logical: String,
        is_null_mask: bool,
        content: String,
    }
    struct ScopeSpec {
        principal: String,
        scope_kind: &'static str,
        dirs: Vec<(String, u32)>,
    }

    let unit_file_ext = |name: &str| -> bool {
        unit_file_ext(name)
    };

    let mut scopes: Vec<ScopeSpec> = vec![
        ScopeSpec {
            principal: "system".into(),
            scope_kind: "system",
            dirs: vec![
                ("/etc/systemd/system".into(), 1),
                ("/run/systemd/system".into(), 2),
                ("/usr/local/lib/systemd/system".into(), 3),
                ("/lib/systemd/system".into(), 4),
                ("/usr/lib/systemd/system".into(), 5),
            ],
        },
        ScopeSpec {
            principal: "all users".into(),
            scope_kind: "user",
            dirs: vec![
                ("/etc/systemd/user".into(), 6),
                ("/run/systemd/user".into(), 7),
                ("/usr/local/lib/systemd/user".into(), 8),
                ("/usr/lib/systemd/user".into(), 9),
                ("/lib/systemd/user".into(), 10),
            ],
        },
    ];

    let mut home_to_uid: BTreeMap<String, u32> = BTreeMap::new();
    if let Some(txt) = crate::ctx::read_small_text(&ctx.resolve_src("/etc/passwd"), 16 << 20) {
        for l in txt.lines() {
            let f: Vec<&str> = l.split(':').collect();
            if f.len() >= 6 {
                if let Ok(uid) = f[2].parse::<u32>() {
                    home_to_uid.entry(f[5].to_string()).or_insert(uid);
                }
            }
        }
    }

    for (label, home, _cur) in crate::p5::enumerate_homes(ctx) {
        let mut udirs: Vec<(String, u32)> = vec![
            (format!("{home}/.config/systemd/user"), 20),
            (format!("{home}/.local/share/systemd/user"), 22),
        ];
        if let Some(uid) = home_to_uid.get(&home).copied().or_else(|| label.parse::<u32>().ok()) {
            udirs.push((format!("/run/user/{uid}/systemd/user"), 21));
        }
        udirs.sort_by_key(|d| d.1);
        scopes.push(ScopeSpec { principal: label, scope_kind: "user", dirs: udirs });
    }

    let mut all_rows: Vec<Value> = Vec::new();
    let mut links_flat: Vec<Value> = Vec::new();
    let mut trigger_links: Vec<Value> = Vec::new();
    let mut generator_files_all: Vec<String> = Vec::new();
    let mut generator_copied_total = 0usize;
    let mut user_unit_files_copied = 0usize;
    let mut masked_units_total = 0usize;
    let mut distinct_units_total = 0usize;

    for sc in &scopes {
        let mut main_map: BTreeMap<String, UnitMain> = BTreeMap::new();
        let mut locations: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut enabled_links: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut dropin_files: BTreeMap<String, Vec<DropFile>> = BTreeMap::new();
        let mut template_instances: BTreeMap<String, String> = BTreeMap::new();

        let mut scan_unit_dir = |ctx: &mut CollectorContext, logical_dir: &str, rank: u32, is_generator: bool| -> usize {
            let rp = ctx.resolve_src(logical_dir);
            if !rp.is_dir() { return 0; }
            let mut count = 0usize;
            let Ok(rd) = std::fs::read_dir(&rp) else { return 0 };
            for e in rd.flatten() {
                let p = e.path();
                let name = e.file_name().to_string_lossy().to_string();
                let full_logical = format!("{}/{}", logical_dir.trim_end_matches('/'), name);

                if !is_generator && (name.ends_with(".wants") || name.ends_with(".requires")) && p.is_dir() {
                    if let Ok(wrd) = std::fs::read_dir(&p) {
                        for l in wrd.flatten() {
                            let ln = l.file_name().to_string_lossy().into_owned();
                            let lp = l.path();
                            if lp.is_symlink() {
                                if let Ok(t) = std::fs::read_link(&lp) {
                                    let ts = t.to_string_lossy().to_string();
                                    ctx.note_symlink(&format!("{full_logical}/{ln}"), ts);
                                    if let Some(tname) = t.file_name() {
                                        let tname_s = tname.to_string_lossy().to_string();
                                        if let Some((tstem, _)) = tname_s.rsplit_once('.') {
                                            if tstem.ends_with('@') && ln != tname_s {
                                                template_instances.entry(ln.clone()).or_insert_with(|| tname_s.clone());
                                            }
                                        }
                                    }
                                }
                            }
                            enabled_links.entry(ln.clone()).or_default().push(format!("{full_logical}/{ln}"));
                        }
                    }
                    continue;
                }

                if !is_generator && name.ends_with(".d") && p.is_dir() {
                    if let Ok(drd) = std::fs::read_dir(&p) {
                        for d in drd.flatten() {
                            let dn = d.file_name().to_string_lossy().to_string();
                            if !dn.ends_with(".conf") { continue; }
                            let dp = d.path();
                            let dl_logical = format!("{full_logical}/{dn}");
                            let is_null_mask = std::fs::symlink_metadata(&dp).map(|m| {
                                m.file_type().is_symlink() && std::fs::read_link(&dp).map(|t| t == PathBuf::from("/dev/null")).unwrap_or(false)
                            }).unwrap_or(false);
                            if is_null_mask {
                                if let Ok(t) = std::fs::read_link(&dp) {
                                    ctx.note_symlink(&dl_logical, t.to_string_lossy().to_string());
                                }
                            } else {
                                ctx.copy_logical(&dl_logical, 16 << 20, false, false).ok();
                                count += 1;
                            }
                            let content = if is_null_mask { String::new() } else { ctx.read_regular_text(&dp, 16 << 20).unwrap_or_default() };
                            dropin_files.entry(name.clone()).or_default().push(DropFile {
                                unit_dir_rank: rank,
                                filename: dn,
                                logical: dl_logical,
                                is_null_mask,
                                content,
                            });
                        }
                    }
                    continue;
                }

                if is_generator {
                    if p.is_file() {
                        ctx.copy_logical(&full_logical, 16 << 20, false, false).ok();
                        count += 1;
                        generator_files_all.push(full_logical);
                    }
                    continue;
                }

                if !unit_file_ext(&name) { continue; }
                let mut link_target = None;
                if p.is_symlink() {
                    if let Ok(t) = std::fs::read_link(&p) {
                        let ts = t.to_string_lossy().to_string();
                        ctx.note_symlink(&full_logical, ts.clone());
                        link_target = Some(ts);
                    }
                }
                let is_mask = link_target.as_deref().map(|t| t.trim() == "/dev/null").unwrap_or(false);
                if !is_mask {
                    ctx.copy_logical(&full_logical, 16 << 20, false, false).ok();
                    count += 1;
                }
                locations.entry(name.clone()).or_default().push(full_logical.clone());
                let should_set = match main_map.get(&name) {
                    Some(cur) => rank < cur.rank,
                    None => true,
                };
                if should_set {
                    let text = if is_mask { String::new() } else { ctx.read_regular_text(&p, 16 << 20).unwrap_or_default() };
                    let mtime_ns = std::fs::metadata(&p).ok().and_then(|m| m.modified().ok())
                        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_nanos() as i64).unwrap_or(0);
                    main_map.insert(name.clone(), UnitMain { rank, logical: full_logical, text, masked: is_mask, mtime_ns });
                }
            }
            count
        };

        let mut copied_in_scope = 0usize;
        for (logical_dir, rank) in &sc.dirs {
            copied_in_scope += scan_unit_dir(ctx, logical_dir, *rank, false);
        }
        if sc.scope_kind == "user" && sc.principal != "all users" {
            user_unit_files_copied += copied_in_scope;
        } else {
            generator_copied_total += copied_in_scope;
        }

        for (gen_dir, gen_rank) in [
            ("/etc/systemd/system-generators".to_string(), 30u32),
            ("/run/systemd/system-generators".to_string(), 31),
            ("/usr/lib/systemd/system-generators".to_string(), 32),
        ] {
            if sc.scope_kind == "system" {
                scan_unit_dir(ctx, &gen_dir, gen_rank, true);
            }
        }

        let mut names: BTreeSet<String> = main_map.keys().cloned().collect();
        for (inst, tmpl) in &template_instances {
            if main_map.contains_key(tmpl) { names.insert(inst.clone()); }
        }

        for name in &names {
            let (base_text, main_logical, mtime_ns, masked, inst_from) = if let Some(u) = main_map.get(name) {
                (u.text.clone(), u.logical.clone(), u.mtime_ns, u.masked, Value::Null)
            } else if let Some(tmpl_name) = template_instances.get(name) {
                if let Some(t) = main_map.get(tmpl_name) {
                    (t.text.clone(), t.logical.clone(), t.mtime_ns, t.masked, json!(t.logical))
                } else {
                    continue;
                }
            } else {
                continue;
            };

            let dnames = crate::p6_hooks::systemd_dropin_dnames(name);
            let mut parse_drops: Vec<(String, String)> = Vec::new();
            let mut applied_dropins: Vec<String> = Vec::new();
            let mut masked_dropins: Vec<String> = Vec::new();

            for (d_idx, dname) in dnames.iter().enumerate() {
                let mut best_by_file: BTreeMap<String, (u32, DropFile)> = BTreeMap::new();
                if let Some(files) = dropin_files.get(dname) {
                    for f in files {
                        let replace = match best_by_file.get(&f.filename) {
                            Some((cur_rank, _)) => f.unit_dir_rank < *cur_rank,
                            None => true,
                        };
                        if replace {
                            best_by_file.insert(f.filename.clone(), (f.unit_dir_rank, DropFile {
                                unit_dir_rank: f.unit_dir_rank,
                                filename: f.filename.clone(),
                                logical: f.logical.clone(),
                                is_null_mask: f.is_null_mask,
                                content: f.content.clone(),
                            }));
                        }
                    }
                }
                for (_fn, (_r, f)) in best_by_file {
                    if f.is_null_mask {
                        masked_dropins.push(f.logical);
                    } else {
                        applied_dropins.push(f.logical.clone());
                        parse_drops.push((format!("{d_idx:03}:{}", f.filename), f.content));
                    }
                }
            }

            let parsed: SystemdUnitData = if masked {
                SystemdUnitData::default()
            } else {
                cfg_parse::parse_systemd_unit(&base_text, parse_drops)
            };
            if masked { masked_units_total += 1; }

            let mut exec_targets = Vec::new();
            for (phase, list) in [
                ("ExecCondition", &parsed.exec_condition),
                ("ExecStartPre", &parsed.exec_start_pre),
                ("ExecStart", &parsed.exec_start),
                ("ExecStartPost", &parsed.exec_start_post),
            ] {
                for cmd in list {
                    exec_targets.push(crate::p6_hooks::command_target_info(ctx, phase, cmd));
                }
            }

            let (trig_target, trig_src) = if name.ends_with(".timer") || name.ends_with(".socket") || name.ends_with(".path") || name.ends_with(".automount") {
                let uval = if parsed.unit.trim().is_empty() { None } else { Some(parsed.unit.as_str()) };
                crate::p6_hooks::trigger_target_unit(name, uval)
            } else {
                (None, "none")
            };
            if let Some(tt) = &trig_target {
                trigger_links.push(json!({
                    "trigger_unit": name,
                    "principal": sc.principal,
                    "target_unit": tt,
                    "link_source": trig_src,
                }));
            }

            all_rows.push(json!({
                "unit_name": name,
                "principal": sc.principal,
                "scope": sc.scope_kind,
                "main_path": main_logical,
                "locations": locations.get(name).cloned().unwrap_or_default(),
                "mtime_ns": mtime_ns,
                "masked": masked,
                "instantiated_from_template": inst_from,
                "wants_or_requires_links": enabled_links.get(name).cloned().unwrap_or_default(),
                "applied_dropin_files": applied_dropins,
                "masked_dropin_files": masked_dropins,
                "exec_command_targets": exec_targets,
                "trigger_activates_unit": trig_target.map(|s| json!(s)).unwrap_or(Value::Null),
                "trigger_link_source": trig_src,
                "parsed": parsed,
            }));
            distinct_units_total += 1;
        }

        for (u, links) in &enabled_links {
            for l in links {
                links_flat.push(json!({"unit": u, "link_path": l, "principal": sc.principal}));
            }
        }
    }

    all_rows.sort_by(|a, b| {
        let ak = format!("{}/{}", a["principal"].as_str().unwrap_or(""), a["unit_name"].as_str().unwrap_or(""));
        let bk = format!("{}/{}", b["principal"].as_str().unwrap_or(""), b["unit_name"].as_str().unwrap_or(""));
        ak.cmp(&bk)
    });

    let _ = ctx.write_jsonl("persistence/systemd_units.jsonl", &all_rows, Some("/etc/systemd/system"));
    let _ = ctx.write_json("persistence/systemd_wants_links.json", &json!(links_flat), Some("/etc/systemd/system"), false);
    let mount_hooks_summary = crate::p6_hooks::collect_mount_and_autofs_hooks(ctx);

    generator_files_all.sort();
    generator_files_all.dedup();
    let dropins_attached: usize = all_rows.iter().map(|r| r["applied_dropin_files"].as_array().map(|a| a.len()).unwrap_or(0)).sum();
    let _ = ctx.write_json("persistence/systemd_summary.json", &json!({
        "distinct_units_parsed": distinct_units_total,
        "dropins_attached": dropins_attached,
        "user_unit_files_copied": user_unit_files_copied,
        "generator_and_unit_files_copied": generator_copied_total,
        "generator_files_copied_paths": generator_files_all,
        "enabled_or_required_links_recorded": links_flat.len(),
        "masked_units_count": masked_units_total,
        "scopes_evaluated": scopes.len(),
        "trigger_to_target_unit_links": trigger_links,
        "mount_autofs_and_media_hooks_summary": mount_hooks_summary,
        "note": "Per-principal effective units; drop-in chain evaluated in systemd precedence order (ext.d, prefix-.ext.d, template foo@.ext.d, unit .d) and lexical filename order with /dev/null drop-in masks. Target existence/executable are static file checks only.",
    }), Some("/etc/systemd/system"), false);
}

pub fn cron_at(ctx: &mut CollectorContext) {
    ctx.copy_logical("/etc/crontab", 4 << 20, false, false).ok();
    ctx.copy_logical("/etc/anacrontab", 4 << 20, false, false).ok();
    ctx.copy_logical("/etc/incron.conf", 4 << 20, false, false).ok();
    for d in ["/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly",
              "/var/spool/cron", "/var/spool/cron/crontabs", "/var/spool/at", "/var/spool/cron/atjobs",
              "/var/spool/incron", "/etc/incron.d"] {
        ctx.mirror_into(d, "raw", 32 << 20, u64::MAX, false, None);
    }

    let mut lines = Vec::new();
    if let Some(t) = read_small_text(&ctx.resolve_src("/etc/crontab"), 4 << 20) {
        for l in t.lines() {
            let t2 = l.trim();
            if !t2.is_empty() && !t2.starts_with('#') { lines.push(json!({"source": "/etc/crontab", "line": t2, "entry_type": "crontab_line"})); }
        }
    }
    for dir in ["/etc/cron.d", "/var/spool/cron/crontabs", "/var/spool/cron"] {
        if let Ok(rd) = std::fs::read_dir(ctx.resolve_src(dir)) {
            for e in rd.flatten() {
                if !e.path().is_file() { continue; }
                let fname = e.file_name().to_string_lossy().to_string();
                if fname.starts_with('.') || fname == "crontab" { continue; }
                if let Ok(t) = ctx.read_regular_text(&e.path(), 16 << 20) {
                    let src = format!("{dir}/{fname}");
                    for l in t.lines() {
                        let t2 = l.trim();
                        if !t2.is_empty() && !t2.starts_with('#') { lines.push(json!({"source": src, "line": t2, "entry_type": "crontab_line"})); }
                    }
                }
            }
        }
    }
    let run_parts_jobs = crate::p6_hooks::collect_cron_run_parts_and_line_flags(ctx);
    let would_run_count = run_parts_jobs.iter().filter(|j| j["run_parts_would_run_default"] == true).count();
    let non_exec_or_dot_skipped = run_parts_jobs.len().saturating_sub(would_run_count);
    let _ = ctx.write_json("persistence/cron_run_parts_jobs.json", &json!(run_parts_jobs), Some("/etc/cron.daily"), false);
    let _ = ctx.write_jsonl("persistence/cron_parsed_lines.jsonl", &lines, Some("/etc/crontab"));
    let _ = ctx.write_json("persistence/cron_summary.json", &json!({
        "non_comment_cron_lines_extracted": lines.len(),
        "run_parts_candidate_files": run_parts_jobs.len(),
        "run_parts_would_run_default_count": would_run_count,
        "run_parts_non_exec_or_dotted_filename_count": non_exec_or_dot_skipped,
        "note": "crontab lines and run-parts script candidates are separate views; run-parts default eligibility is an objective convention indicator, raw scripts remain mirrored",
    }), Some("/etc/crontab"), false);
}

fn record_symlinks_recursive(ctx: &mut CollectorContext, logical_root: &str, max_links: usize) -> usize {
    let rp = ctx.resolve_src(logical_root);
    if !rp.is_dir() { return 0; }
    let mut n = 0usize;
    let mut stack = vec![(rp, 0usize)];
    while let Some((d, depth)) = stack.pop() {
        if n >= max_links || depth > 4 { break; }
        if let Ok(rd) = std::fs::read_dir(&d) {
            for e in rd.flatten() {
                let p = e.path();
                if p.is_symlink() {
                    if let Ok(t) = std::fs::read_link(&p) {
                        ctx.note_symlink(&ctx.logical_of(&p), t.to_string_lossy().into_owned());
                        n += 1;
                    }
                } else if p.is_dir() {
                    stack.push((p, depth + 1));
                }
            }
        }
    }
    n
}

pub fn init_openrc(ctx: &mut CollectorContext) {
    ctx.mirror_into("/etc/init.d", "raw", 32 << 20, u64::MAX, false, None);
    ctx.copy_logical("/etc/rc.local", 8 << 20, false, false).ok();
    ctx.copy_logical("/etc/rc.d/rc.local", 8 << 20, false, false).ok();

    let mut rc_links_count = 0usize;
    for d in ["/etc/rc0.d", "/etc/rc1.d", "/etc/rc2.d", "/etc/rc3.d", "/etc/rc4.d", "/etc/rc5.d", "/etc/rc6.d",
              "/etc/rc.d/rc0.d", "/etc/rc.d/rc1.d", "/etc/rc.d/rc2.d", "/etc/rc.d/rc3.d", "/etc/rc.d/rc4.d", "/etc/rc.d/rc5.d"] {
        rc_links_count += record_symlinks_recursive(ctx, d, 5000);
    }
    let openrc_links = record_symlinks_recursive(ctx, "/etc/runlevels", 20_000);
    ctx.mirror_into("/etc/conf.d", "raw", 16 << 20, u64::MAX, false, None);

    let network_hooks_summary = crate::p6_hooks::collect_network_hooks(ctx);
    let _ = ctx.write_json("persistence/init_openrc_summary.json", &json!({
        "sysv_rc_links": rc_links_count,
        "openrc_runlevel_links": openrc_links,
        "initd_dir_exists": ctx.resolve_src("/etc/init.d").is_dir(),
        "network_hooks_summary": network_hooks_summary,
    }), Some("/etc/init.d"), false);
}

fn user_dest(label: &str, is_cur: bool, sub: &str, fname: &str) -> String {
    if is_cur {
        format!("user/persistence/{sub}/{fname}")
    } else {
        let safe: String = label.chars().map(|c| if c.is_alphanumeric() || c == '_' || c == '-' { c } else { '_' }).collect();
        format!("Users/{safe}/persistence/{sub}/{fname}")
    }
}

pub fn shell_xdg(ctx: &mut CollectorContext) {
    for f in ["/etc/profile", "/etc/bash.bashrc", "/etc/bashrc", "/etc/zshrc", "/etc/zprofile",
              "/etc/zsh/zshrc", "/etc/zsh/zshenv"] {
        ctx.copy_logical(f, 16 << 20, false, false).ok();
    }
    for d in ["/etc/profile.d", "/etc/X11/Xsession.d", "/etc/update-motd.d", "/etc/motd.d", "/etc/xdg/autostart"] {
        ctx.mirror_into(d, "raw", 16 << 20, u64::MAX, false, None);
    }

    let rc_names = [".bashrc", ".bash_profile", ".bash_login", ".bash_logout", ".profile", ".zshrc", ".zshenv", ".xprofile", ".xinitrc"];
    let mut copied_user = 0usize;
    let mut xdg_exec = Vec::new();

    for (label, home, is_cur) in crate::p5::enumerate_homes(ctx) {
        for rn in rc_names {
            let logical = format!("{home}/{rn}");
            let rp = ctx.resolve_src(&logical);
            if std::fs::symlink_metadata(&rp).is_ok() {
                if ctx.copy_one(&rp, &user_dest(&label, is_cur, "shell_rc", rn), u64::MAX, false, false).is_ok() {
                    copied_user += 1;
                }
            }
        }
        let au = format!("{home}/.config/autostart");
        if ctx.resolve_src(&au).is_dir() {
            let _ = ctx.mirror_into(&au, &user_dest(&label, is_cur, "xdg_autostart", ""), 16 << 20, u64::MAX, false, None);
        }
    }

    if let Ok(rd) = std::fs::read_dir(ctx.resolve_src("/etc/xdg/autostart")) {
        for e in rd.flatten() {
            if let Ok(t) = ctx.read_regular_text(&e.path(), 16 << 20) {
                for l in t.lines() {
                    if l.trim_start().starts_with("Exec=") {
                        xdg_exec.push(json!({"source": format!("/etc/xdg/autostart/{}", e.file_name().to_string_lossy()), "exec": l.trim()}));
                    }
                }
            }
        }
    }
    let xdg_eff_summary = crate::p6_hooks::collect_xdg_desktop_persistence(ctx);
    let _ = ctx.write_jsonl("persistence/xdg_exec_lines.jsonl", &xdg_exec, Some("/etc/xdg/autostart"));
    let _ = ctx.write_json("persistence/shell_xdg_summary.json", &json!({
        "user_shell_rc_files_copied": copied_user,
        "xdg_desktop_persistence_summary": xdg_eff_summary,
    }), Some("/etc/profile"), false);
}

pub fn kernel_hooks(ctx: &mut CollectorContext) {
    for d in ["/etc/modprobe.d", "/etc/modules-load.d", "/run/modules-load.d", "/usr/lib/modules-load.d",
              "/etc/udev/rules.d", "/run/udev/rules.d", "/usr/local/lib/udev/rules.d", "/usr/lib/udev/rules.d", "/lib/udev/rules.d",
              "/etc/ld.so.conf.d"] {
        ctx.mirror_into(d, "raw", 32 << 20, u64::MAX, false, None);
    }
    ctx.copy_logical("/etc/modules", 4 << 20, false, false).ok();
    ctx.copy_logical("/etc/ld.so.conf", 4 << 20, false, false).ok();

    let mut modprobe_cmds = Vec::new();
    if let Ok(rd) = std::fs::read_dir(ctx.resolve_src("/etc/modprobe.d")) {
        for e in rd.flatten() {
            if let Ok(t) = ctx.read_regular_text(&e.path(), 16 << 20) {
                for l in t.lines() {
                    let s = l.trim();
                    if s.starts_with("install ") || s.starts_with("remove ") {
                        modprobe_cmds.push(json!({"source": format!("/etc/modprobe.d/{}", e.file_name().to_string_lossy()), "directive": s}));
                    }
                }
            }
        }
    }
    let _ = ctx.write_jsonl("persistence/modprobe_install_remove.jsonl", &modprobe_cmds, Some("/etc/modprobe.d"));

    let mut udev_run = Vec::new();
    for dir in ["/etc/udev/rules.d", "/usr/lib/udev/rules.d"] {
        if let Ok(rd) = std::fs::read_dir(ctx.resolve_src(dir)) {
            for e in rd.flatten() {
                if let Ok(t) = ctx.read_regular_text(&e.path(), 16 << 20) {
                    for l in t.lines() {
                        if l.contains("RUN") && l.contains('=') {
                            udev_run.push(json!({"source": format!("{dir}/{}", e.file_name().to_string_lossy()), "line": l.trim()}));
                        }
                    }
                }
            }
        }
    }
    let _ = ctx.write_jsonl("persistence/udev_run_lines.jsonl", &udev_run, Some("/etc/udev/rules.d"));

    let udev_eff = crate::p6_hooks::collect_udev_effective(ctx);
    let loader_cfg = crate::p6_hooks::collect_loader_config(ctx);
    let alts = crate::p6_hooks::collect_alternatives(ctx);

    let modules_load_count = {
        let mut cnt = 0usize;
        for d in ["/etc/modules-load.d", "/run/modules-load.d", "/usr/lib/modules-load.d", "/lib/modules-load.d"] {
            if let Ok(rd) = std::fs::read_dir(ctx.resolve_src(d)) {
                for e in rd.flatten() {
                    let fnm = e.file_name().to_string_lossy().to_string();
                    if !fnm.ends_with(".conf") { continue; }
                    let lg = format!("{d}/{fnm}");
                    if let Ok(txt) = ctx.read_regular_text(&e.path(), 4 << 20) {
                        for raw in txt.lines() {
                            let v = crate::p6_hooks::strip_hash_comment(raw).trim();
                            if !v.is_empty() { cnt += 1; }
                        }
                        let _ = lg;
                    }
                }
            }
        }
        if let Ok(txt) = ctx.read_regular_text(&ctx.resolve_src("/etc/modules"), 4 << 20) {
            for raw in txt.lines() {
                let v = crate::p6_hooks::strip_hash_comment(raw).trim();
                if !v.is_empty() { cnt += 1; }
            }
        }
        cnt
    };

    let _ = ctx.write_json("persistence/kernel_hooks_summary.json", &json!({
        "modprobe_install_remove_directives": modprobe_cmds.len(),
        "udev_run_lines_legacy_view": udev_run.len(),
        "modules_load_non_comment_module_count": modules_load_count,
        "udev_effective_actions_extracted": udev_eff["effective_udev_actions_extracted"],
        "udev_masked_rules_files_count": udev_eff["masked_rules_filenames"].as_array().map(|a| a.len()).unwrap_or(0),
        "ld_so_preload_items_count": loader_cfg["ld_so_preload_items_count"],
        "ld_so_conf_files_parsed": loader_cfg["ld_so_conf_files_parsed"],
        "ld_so_search_directories_count": loader_cfg["ld_so_search_directories_count"],
        "alternatives_entries_count": alts["alternatives_entries_count"],
        "alternatives_missing_target_count": alts["alternatives_entries_with_missing_target"],
        "note": "Full udev action details in udev_effective_actions.jsonl, ld.so config in ld_so_config_summary.json, alternatives in alternatives_symlinks.json",
    }), Some("/etc/modprobe.d"), false);
}

pub fn dbus_polkit(ctx: &mut CollectorContext) {
    let sys_service = ctx.resolve_src("/usr/share/dbus-1/system-services").is_dir();
    let polkit_dir = ctx.resolve_src("/etc/polkit-1/rules.d").is_dir() || ctx.resolve_src("/usr/share/polkit-1").is_dir();
    if !sys_service && !polkit_dir {
        ctx.emit_job_status(linuxinfosc_report::ArtifactStatus::NotApplicable, Some("NOT_APPLICABLE"), Some("no dbus system-services or polkit directories found"));
        return;
    }
    for d in ["/usr/share/dbus-1/system-services", "/usr/share/dbus-1/services"] {
        ctx.mirror_into(d, "raw", 32 << 20, u64::MAX, false, None);
    }
    for d in ["/etc/polkit-1/rules.d", "/usr/share/polkit-1/rules.d", "/usr/share/polkit-1/actions"] {
        ctx.mirror_into(d, "raw", 64 << 20, u64::MAX, false, None);
    }

    let mut execs = Vec::new();
    if let Ok(rd) = std::fs::read_dir(ctx.resolve_src("/usr/share/dbus-1/system-services")) {
        for e in rd.flatten() {
            if let Ok(t) = ctx.read_regular_text(&e.path(), 16 << 20) {
                for l in t.lines() {
                    if l.starts_with("Exec=") {
                        execs.push(json!({"source": e.file_name().to_string_lossy(), "exec": l}));
                    }
                }
            }
        }
    }
    let _ = ctx.write_jsonl("persistence/dbus_activation_exec.jsonl", &execs, Some("/usr/share/dbus-1/system-services"));
}

pub fn web(ctx: &mut CollectorContext) {
    let nginx_dir = ctx.resolve_src("/etc/nginx");
    let apache_dir = ctx.resolve_src("/etc/apache2").is_dir() || ctx.resolve_src("/etc/httpd").is_dir();
    let lighttpd_dir = ctx.resolve_src("/etc/lighttpd");
    if !nginx_dir.exists() && !apache_dir && !lighttpd_dir.exists() {
        ctx.emit_job_status(linuxinfosc_report::ArtifactStatus::NotApplicable, Some("NOT_APPLICABLE"), Some("no nginx/apache/lighttpd config directories found"));
        return;
    }

    ctx.copy_logical("/etc/nginx/nginx.conf", 8 << 20, false, false).ok();
    for d in ["/etc/nginx/conf.d", "/etc/nginx/sites-enabled", "/etc/nginx/sites-available", "/etc/nginx/modules-enabled",
              "/etc/httpd/conf", "/etc/httpd/conf.d", "/etc/httpd/conf.modules.d"] {
        ctx.mirror_into(d, "raw", 32 << 20, u64::MAX, false, None);
    }

    // Apache2 tree config-only copy
    let mut copied_conf_only = 0usize;
    for root in ["/etc/apache2", "/etc/lighttpd"] {
        let rp = ctx.resolve_src(root);
        if !rp.is_dir() { continue; }
        let mut stack = vec![rp.clone()];
        while let Some(d) = stack.pop() {
            if let Ok(rd) = std::fs::read_dir(&d) {
                for e in rd.flatten() {
                    let p = e.path();
                    if p.is_dir() { stack.push(p); continue; }
                    let fname = e.file_name().to_string_lossy().into_owned();
                    if fname.ends_with(".conf") || fname.ends_with(".load") || fname.ends_with(".info")
                        || fname == "ports.conf" || fname.ends_with(".rules") || fname == "lighttpd.conf" {
                        ctx.copy_one(&p, &format!("raw{root}/{}", p.strip_prefix(&rp).unwrap_or(&p).to_string_lossy()), 16 << 20, false, false).ok();
                        copied_conf_only += 1;
                    }
                }
            }
        }
    }

    let _ = ctx.write_json("persistence/web_summary.json", &json!({
        "nginx_present": nginx_dir.exists(), "apache_present": apache_dir, "lighttpd_present": lighttpd_dir.exists(),
        "extra_apache_lighttpd_config_files_copied": copied_conf_only,
    }), Some("/etc/nginx"), false);
}

pub fn orphan_exe(ctx: &mut CollectorContext) {
    let max_bytes = ctx.opts.max_orphan_bytes;
    let metadata_only = ctx.opts.profile == linuxinfosc_core::spec::Profile::Lite;
    let mut entries = Vec::new();
    let mut saved_count = 0usize;

    if let Ok(rd) = std::fs::read_dir("/proc") {
        for e in rd.flatten() {
            if ctx.cancel.is_cancelled() { break; }
            let name = e.file_name().to_string_lossy().into_owned();
            let Ok(pid) = name.parse::<u32>() else { continue };
            let Ok(target) = std::fs::read_link(format!("/proc/{pid}/exe")) else { continue };
            let ts = target.to_string_lossy().into_owned();
            if !ts.ends_with(" (deleted)") { continue; }
            let orig_path = ts.trim_end_matches(" (deleted)").to_string();
            let comm = std::fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default().trim().to_string();
            let uid = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()
                .and_then(|s| s.lines().find(|l| l.starts_with("Uid:")).and_then(|l| l.split_whitespace().nth(1)?.parse::<u32>().ok())).unwrap_or(0);

            let safe_comm = sanitize_name(&comm, 48);
            let src_fd_path = PathBuf::from(format!("/proc/{pid}/exe"));
            if metadata_only {
                entries.push(json!({"pid": pid, "comm": comm, "uid": uid, "original_path": orig_path, "saved": false, "reason": "lite profile metadata only"}));
                continue;
            }
            let dest_rel = format!("orphan_exes/{pid}_{safe_comm}.bin");
            // Open fd of deleted inode directly; write up to exact max_bytes (never cap+1)
            match std::fs::File::open(&src_fd_path) {
                Ok(mut f) => {
                    let src_sz = f.metadata().ok().map(|m| m.len()).unwrap_or(0);
                    let limit = max_bytes.min(src_sz);
                    let res = ctx.write_streaming(&dest_rel, Some(&format!("/proc/{pid}/exe")), false, false, false, |hw| {
                        use std::io::{Read, Write};
                        let mut limited = (&mut f).take(limit);
                        let mut buf = [0u8; 128 * 1024];
                        loop {
                            let n = limited.read(&mut buf).map_err(|e| linuxinfosc_core::CollectError::io("read deleted exe fd", &e))?;
                            if n == 0 { break; }
                            hw.write_all(&buf[..n]).map_err(|e| linuxinfosc_core::CollectError::io("write orphan exe", &e))?;
                        }
                        Ok(())
                    });
                    match res {
                        Ok(written) => {
                            saved_count += 1;
                            if let Some(last) = ctx.records.last_mut() {
                                last.source_size = Some(src_sz);
                                if src_sz > max_bytes {
                                    last.status = linuxinfosc_report::ArtifactStatus::Partial;
                                    last.note = Some(format!("truncated to exact cap {max_bytes} bytes (source {src_sz})"));
                                }
                            }
                            entries.push(json!({
                                "pid": pid, "comm": comm, "uid": uid, "original_path": orig_path,
                                "saved_as": dest_rel, "bytes_saved": written, "source_size": src_sz,
                                "truncated": src_sz > max_bytes,
                            }));
                        }
                        Err(e) => entries.push(json!({"pid": pid, "original_path": orig_path, "error": e.message})),
                    }
                }
                Err(e) => entries.push(json!({"pid": pid, "original_path": orig_path, "open_error": e.to_string()})),
            }
        }
    }

    let _ = ctx.write_json("orphan_exes.json", &json!({
        "orphan_processes_found": entries.len(),
        "binaries_saved": saved_count,
        "single_file_cap_bytes": max_bytes,
        "entries": entries,
    }), Some("/proc"), false);
}

pub fn deleted_open(ctx: &mut CollectorContext) {
    let mut seen_inode: HashMap<(u64, u64), String> = HashMap::new();
    let mut entries = Vec::new();
    let mut total_written = 0u64;
    let mut recovered = 0usize;
    let max_single = ctx.opts.max_deleted_single_bytes;
    let max_total = ctx.opts.max_deleted_total_bytes;

    'outer: for e in std::fs::read_dir("/proc").ok().into_iter().flatten().flatten() {
        let Ok(pid) = e.file_name().to_string_lossy().parse::<u32>() else { continue };
        let fd_dir = format!("/proc/{pid}/fd");
        let Ok(fds) = std::fs::read_dir(&fd_dir) else { continue };
        for fd in fds.flatten() {
            if ctx.cancel.is_cancelled() || total_written >= max_total { break 'outer; }
            let Ok(link) = std::fs::read_link(fd.path()) else { continue };
            let ls = link.to_string_lossy().into_owned();
            if !ls.ends_with(" (deleted)") { continue; }
            if ls.starts_with("socket:") || ls.starts_with("pipe:") || ls.starts_with("anon_inode:") { continue; }
            let orig = ls.trim_end_matches(" (deleted)");
            if orig.starts_with('/') == false && !orig.starts_with("/memfd:") { continue; }
            let fd_path = fd.path();
            let Ok(mut f) = std::fs::File::open(&fd_path) else { continue };
            let Ok(meta) = f.metadata() else { continue };
            use std::os::unix::fs::MetadataExt;
            if !meta.is_file() { continue; }
            let key = (meta.dev(), meta.ino());
            if seen_inode.contains_key(&key) { continue; }
            let src_sz = meta.len();
            let plan_bytes = src_sz.min(max_single);
            if total_written + plan_bytes > max_total {
                entries.push(json!({"pid": pid, "fd": fd.file_name().to_string_lossy(), "original_path": orig, "source_size": src_sz, "recovered": false, "reason": "total_recovery_budget_reached"}));
                continue;
            }
            let orig_clean = sanitize_name(&orig.replace('/', "_"), 80);
            let dest = format!("recovered_deleted/pid{pid}_{}_{orig_clean}.bin", key.1);
            let limit = plan_bytes;
            let res = ctx.write_streaming(&dest, Some(&format!("/proc/{pid}/fd/{}", fd.file_name().to_string_lossy())), true, false, false, |hw| {
                use std::io::Write;
                let mut limited = (&mut f).take(limit);
                let mut buf = [0u8; 128 * 1024];
                loop {
                    let n = limited.read(&mut buf).map_err(|e| linuxinfosc_core::CollectError::io("read deleted fd", &e))?;
                    if n == 0 { break; }
                    hw.write_all(&buf[..n]).map_err(|e| linuxinfosc_core::CollectError::io("write deleted file", &e))?;
                }
                Ok(())
            });
            if let Ok(n) = res {
                total_written += n;
                recovered += 1;
                seen_inode.insert(key, dest.clone());
                if let Some(last) = ctx.records.last_mut() {
                    last.source_size = Some(src_sz);
                    if src_sz > max_single {
                        last.status = linuxinfosc_report::ArtifactStatus::Partial;
                        last.note = Some(format!("truncated to single-file cap {max_single} bytes"));
                    }
                }
                entries.push(json!({"pid": pid, "fd": fd.file_name().to_string_lossy(), "original_path": orig, "inode": key.1, "saved_as": dest, "bytes": n, "source_size": src_sz}));
            }
        }
    }

    let _ = ctx.write_json("recovered_deleted/summary.json", &json!({
        "deleted_open_files_recovered": recovered,
        "bytes_written": total_written,
        "single_file_cap_bytes": max_single,
        "total_cap_bytes": max_total,
        "entries": entries,
    }), Some("/proc"), false);
}
