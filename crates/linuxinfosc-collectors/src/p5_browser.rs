use std::collections::BTreeMap;
use std::path::Path;

use serde_json::{json, Value};

use crate::ctx::CollectorContext;

const CHROMIUM_POLICY_DIRS: [&str; 5] = [
    "/etc/opt/chrome/policies",
    "/etc/chromium/policies",
    "/etc/chromium-browser/policies",
    "/etc/opt/edge/policies",
    "/etc/brave/policies",
];

const SYSTEM_NM_DIRS: [&str; 7] = [
    "/etc/opt/chrome/native-messaging-hosts",
    "/etc/chromium/native-messaging-hosts",
    "/etc/chromium-browser/native-messaging-hosts",
    "/etc/opt/edge/native-messaging-hosts",
    "/etc/brave/native-messaging-hosts",
    "/usr/lib/mozilla/native-messaging-hosts",
    "/usr/lib64/mozilla/native-messaging-hosts",
];

const SYSTEM_EXT_EXT_DIRS: [&str; 3] = [
    "/opt/google/chrome/extensions",
    "/usr/share/chromium/extensions",
    "/usr/share/google-chrome/extensions",
];

const CHROMIUM_USER_ROOTS: [&str; 10] = [
    ".config/google-chrome", ".config/chromium", ".config/microsoft-edge", ".config/BraveSoftware/Brave-Browser",
    ".config/chromium-browser", ".config/google-chrome-beta", ".config/google-chrome-unstable",
    ".config/opera", ".config/opera-beta", "snap/chromium/common/chromium",
];

fn dest_prefix_user(label: &str, is_cur: bool, cat: &str) -> String {
    if is_cur {
        format!("user/{cat}")
    } else {
        let safe: String = label.chars().map(|c| if c.is_alphanumeric() || c == '_' || c == '-' { c } else { '_' }).collect();
        format!("Users/{safe}/{cat}")
    }
}

pub fn parse_pkcs11_library(line: &str) -> Option<String> {
    for key in ["library=", "Library="] {
        if let Some(pos) = line.find(key) {
            let rest = &line[pos + key.len()..];
            if rest.starts_with('"') {
                let end = rest[1..].find('"').map(|i| i + 1).unwrap_or(rest.len() - 1);
                return Some(rest[1..end].to_string());
            }
            let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
            return Some(rest[..end].to_string());
        }
    }
    None
}

pub fn parse_pkcs11_name(line: &str) -> Option<String> {
    if let Some(pos) = line.find("name=") {
        let rest = &line[pos + 5..];
        if rest.starts_with('"') {
            let end = rest[1..].find('"').map(|i| i + 1).unwrap_or(rest.len() - 1);
            return Some(rest[1..end].to_string());
        }
        let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
        return Some(rest[..end].to_string());
    }
    None
}

fn json_from_file(ctx: &mut CollectorContext, p: &Path, logical: &str) -> Option<Value> {
    let txt = ctx.read_regular_text(p, 64 << 20).ok()?;
    serde_json::from_str::<Value>(&txt).ok().or_else(|| {
        ctx.log_err("JSON_PARSE", "CONFIG", "degraded", "warn", format!("browser integration JSON parse failed: {logical}"), Some(logical));
        None
    })
}

fn native_host_rows(ctx: &mut CollectorContext, logical_dir: &str, scope: &str, browser_hint: &str, out: &mut Vec<Value>) {
    let rp = ctx.resolve_src(logical_dir);
    let Ok(rd) = std::fs::read_dir(&rp) else { return };
    for e in rd.flatten() {
        let fname = e.file_name().to_string_lossy().to_string();
        if !fname.ends_with(".json") { continue; }
        let logical = format!("{}/{}", logical_dir.trim_end_matches('/'), fname);
        if let Some(v) = json_from_file(ctx, &e.path(), &logical) {
            let exec_path = v.get("path").and_then(|x| x.as_str()).unwrap_or("").to_string();
            let exec_info = if exec_path.is_empty() { Value::Null } else { crate::p6_hooks::command_target_info(ctx, "NativeMessagingPath", &exec_path) };
            out.push(json!({
                "integration_type": "native_messaging_host",
                "scope": scope,
                "browser_hint": browser_hint,
                "manifest_source": logical,
                "manifest_file_name": fname,
                "host_name": v.get("name").cloned().unwrap_or(Value::Null),
                "description": v.get("description").cloned().unwrap_or(Value::Null),
                "host_type": v.get("type").cloned().unwrap_or(Value::Null),
                "executable_path": exec_path,
                "executable_target_info": exec_info,
                "allowed_origins": v.get("allowed_origins").cloned().unwrap_or(Value::Null),
                "allowed_extensions": v.get("allowed_extensions").cloned().unwrap_or(Value::Null),
            }));
        }
    }
}

fn policy_file_rows(ctx: &mut CollectorContext, logical_file: &str, browser_hint: &str, out: &mut Vec<Value>) {
    let p = ctx.resolve_src(logical_file);
    if let Some(v) = json_from_file(ctx, &p, logical_file) {
        let pol = v.get("policies").filter(|x| x.is_object()).unwrap_or(&v);
        let mut matched_any = false;

        if let Some(arr) = pol.get("ExtensionInstallForcelist").and_then(|x| x.as_array()) {
            for item in arr.iter().filter_map(|x| x.as_str()) {
                let mut parts = item.splitn(2, ';');
                let id_part = parts.next().unwrap_or("");
                let url_part = parts.next();
                matched_any = true;
                out.push(json!({
                    "integration_type": "enterprise_policy_forcelist",
                    "policy_source": logical_file,
                    "browser_hint": browser_hint,
                    "extension_id_or_spec": id_part,
                    "update_url": url_part.map(|s| json!(s)).unwrap_or(Value::Null),
                    "raw_value": item,
                }));
            }
        }

        if let Some(settings) = pol.get("ExtensionSettings").and_then(|x| x.as_object()) {
            for (id, cfg) in settings {
                matched_any = true;
                out.push(json!({
                    "integration_type": "enterprise_policy_extension_settings",
                    "policy_source": logical_file,
                    "browser_hint": browser_hint,
                    "extension_id": id,
                    "installation_mode": cfg.get("installation_mode").cloned().unwrap_or(Value::Null),
                    "update_url": cfg.get("update_url").cloned().unwrap_or(Value::Null),
                    "toolbar_state": cfg.get("toolbar_state").cloned().unwrap_or(Value::Null),
                    "override_update_url": cfg.get("override_update_url").cloned().unwrap_or(Value::Null),
                }));
            }
        }

        if !matched_any {
            out.push(json!({
                "integration_type": "enterprise_policy_file_other",
                "policy_source": logical_file,
                "browser_hint": browser_hint,
                "top_level_policy_keys": pol.as_object().map(|m| m.keys().cloned().collect::<Vec<_>>()),
            }));
        }
    }
}

fn scan_policy_dir_jsons(ctx: &mut CollectorContext, logical_dir: &str, browser_hint: &str, out: &mut Vec<Value>) {
    for sub in ["managed", "recommended"] {
        let sub_lg = format!("{logical_dir}/{sub}");
        let rp = ctx.resolve_src(&sub_lg);
        if let Ok(rd) = std::fs::read_dir(&rp) {
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().to_string();
                if !name.ends_with(".json") { continue; }
                policy_file_rows(ctx, &format!("{sub_lg}/{name}"), browser_hint, out);
            }
        }
    }
    let rp = ctx.resolve_src(logical_dir);
    if let Ok(rd) = std::fs::read_dir(&rp) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if name.ends_with(".json") {
                policy_file_rows(ctx, &format!("{logical_dir}/{name}"), browser_hint, out);
            }
        }
    }
}

pub fn collect(ctx: &mut CollectorContext) -> Value {
    let mut rows: Vec<Value> = Vec::new();
    let mut policy_dirs_mirrored = 0usize;
    let mut nm_dirs_mirrored = 0usize;

    for (dir, hint) in [
        (CHROMIUM_POLICY_DIRS[0], "google-chrome"),
        (CHROMIUM_POLICY_DIRS[1], "chromium"),
        (CHROMIUM_POLICY_DIRS[2], "chromium-browser"),
        (CHROMIUM_POLICY_DIRS[3], "microsoft-edge"),
        (CHROMIUM_POLICY_DIRS[4], "brave"),
    ] {
        if ctx.resolve_src(dir).is_dir() {
            let _ = ctx.mirror_into(dir, "user/browser_system", 32 << 20, 8 << 20, false, None);
            policy_dirs_mirrored += 1;
        }
        scan_policy_dir_jsons(ctx, dir, hint, &mut rows);
    }

    if ctx.resolve_src("/etc/firefox/policies").is_dir() {
        let _ = ctx.mirror_into("/etc/firefox/policies", "user/browser_system", 16 << 20, 8 << 20, false, None);
        policy_dirs_mirrored += 1;
        scan_policy_dir_jsons(ctx, "/etc/firefox/policies", "firefox", &mut rows);
    }
    for ff_pol in ["/usr/lib/firefox/distribution/policies.json", "/usr/lib64/firefox/distribution/policies.json"] {
        let rp = ctx.resolve_src(ff_pol);
        if rp.is_file() {
            let _ = ctx.copy_logical(ff_pol, 8 << 20, false, false);
            policy_file_rows(ctx, ff_pol, "firefox", &mut rows);
        }
    }

    for (dir, hint) in [
        (SYSTEM_NM_DIRS[0], "google-chrome"), (SYSTEM_NM_DIRS[1], "chromium"),
        (SYSTEM_NM_DIRS[2], "chromium-browser"), (SYSTEM_NM_DIRS[3], "microsoft-edge"),
        (SYSTEM_NM_DIRS[4], "brave"), (SYSTEM_NM_DIRS[5], "firefox"), (SYSTEM_NM_DIRS[6], "firefox"),
    ] {
        if ctx.resolve_src(dir).is_dir() {
            let _ = ctx.mirror_into(dir, "user/browser_system", 32 << 20, 8 << 20, false, None);
            nm_dirs_mirrored += 1;
            native_host_rows(ctx, dir, "system", hint, &mut rows);
        }
    }

    for (dir, hint) in [(SYSTEM_EXT_EXT_DIRS[0], "google-chrome"), (SYSTEM_EXT_EXT_DIRS[1], "chromium"), (SYSTEM_EXT_EXT_DIRS[2], "google-chrome")] {
        if ctx.resolve_src(dir).is_dir() {
            let _ = ctx.mirror_into(dir, "user/browser_system", 32 << 20, 8 << 20, false, None);
            native_ext_json_rows(ctx, dir, hint, &mut rows);
        }
    }

    for (label, home, is_cur) in crate::p5::enumerate_homes(ctx) {
        for (user_nm_rel, hint) in [
            (".config/google-chrome/NativeMessagingHosts", "google-chrome"),
            (".config/chromium/NativeMessagingHosts", "chromium"),
            (".config/microsoft-edge/NativeMessagingHosts", "microsoft-edge"),
            (".config/BraveSoftware/Brave-Browser/NativeMessagingHosts", "brave"),
        ] {
            let u_nm_lg = format!("{home}/{user_nm_rel}");
            if ctx.resolve_src(&u_nm_lg).is_dir() {
                let prefix = dest_prefix_user(&label, is_cur, "browser_system");
                let _ = ctx.mirror_into(&u_nm_lg, &prefix, 16 << 20, 4 << 20, false, None);
                native_host_rows(ctx, &u_nm_lg, &label, hint, &mut rows);
            }
        }

        for root_rel in CHROMIUM_USER_ROOTS {
            let logical_root = format!("{home}/{root_rel}");
            let res_root = ctx.resolve_src(&logical_root);
            if !res_root.is_dir() { continue; }
            let bname = root_rel.rsplit('/').next().unwrap_or("chromium").to_string();
            let mut profiles: Vec<String> = Vec::new();
            for sub in ["Default", "Guest Profile", "System Profile"] {
                if res_root.join(sub).is_dir() { profiles.push(sub.to_string()); }
            }
            if let Ok(rd) = std::fs::read_dir(&res_root) {
                for e in rd.flatten() {
                    let nm = e.file_name().to_string_lossy().to_string();
                    if nm.starts_with("Profile ") && e.path().is_dir() { profiles.push(nm); }
                }
            }
            if profiles.is_empty() && (res_root.join("Preferences").is_file()) {
                profiles.push(".".to_string());
            }
            profiles.sort();
            profiles.dedup();

            for prof in profiles {
                let prof_lg = if prof == "." { logical_root.clone() } else { format!("{logical_root}/{prof}") };
                for pf in ["Preferences", "Secure Preferences"] {
                    let pf_lg = format!("{prof_lg}/{pf}");
                    let rp = ctx.resolve_src(&pf_lg);
                    if !rp.is_file() { continue; }
                    if let Some(v) = json_from_file(ctx, &rp, &pf_lg) {
                        if let Some(settings) = v.pointer("/extensions/settings").and_then(|x| x.as_object()) {
                            for (ext_id, st) in settings {
                                let path_rel = st.get("path").and_then(|x| x.as_str()).unwrap_or("").to_string();
                                let loc = st.get("location").cloned().unwrap_or(Value::Null);
                                let is_ext_dir = path_rel.starts_with("Extensions/") || st.get("from_webstore").and_then(|x| x.as_bool()).unwrap_or(false);
                                let has_location = !loc.is_null();
                                let ext_dir_lg = if path_rel.is_empty() { Value::Null } else if path_rel.starts_with('/') {
                                    json!(path_rel)
                                } else {
                                    json!(format!("{prof_lg}/{path_rel}"))
                                };
                                let ext_dir_exists = ext_dir_lg.as_str().map(|p| std::fs::symlink_metadata(ctx.resolve_src(p)).is_ok());
                                rows.push(json!({
                                    "integration_type": "chromium_extension_setting",
                                    "browser_hint": bname,
                                    "user_label": label,
                                    "profile": prof,
                                    "preferences_source": pf_lg,
                                    "preferences_kind": pf,
                                    "extension_id": ext_id,
                                    "path": path_rel,
                                    "extension_path_in_profile": ext_dir_lg,
                                    "extension_entry_present": ext_dir_exists,
                                    "is_likely_extension_entry": is_ext_dir || has_location,
                                    "state": st.get("state").cloned().unwrap_or(Value::Null),
                                    "location": loc,
                                    "from_webstore": st.get("from_webstore").cloned().unwrap_or(Value::Null),
                                    "was_installed_by_default": st.get("was_installed_by_default").cloned().unwrap_or(Value::Null),
                                    "install_time": st.get("install_time").cloned().unwrap_or(Value::Null),
                                    "name": st.pointer("/manifest/name").cloned().unwrap_or(Value::Null),
                                    "version": st.pointer("/manifest/version").cloned().unwrap_or(Value::Null),
                                    "manifest_version": st.pointer("/manifest/manifest_version").cloned().unwrap_or(Value::Null),
                                }));
                            }
                        }
                    }
                }
            }
        }

        let ff_root_lg = format!("{home}/.mozilla/firefox");
        let ff_root = ctx.resolve_src(&ff_root_lg);
        if ff_root.is_dir() {
            let ff_nm_lg = format!("{home}/.mozilla/native-messaging-hosts");
            if ctx.resolve_src(&ff_nm_lg).is_dir() {
                let prefix = dest_prefix_user(&label, is_cur, "browser_system");
                let _ = ctx.mirror_into(&ff_nm_lg, &prefix, 16 << 20, 4 << 20, false, None);
                native_host_rows(ctx, &ff_nm_lg, &label, "firefox", &mut rows);
            }

            if let Ok(rd) = std::fs::read_dir(&ff_root) {
                for e in rd.flatten() {
                    let pname = e.file_name().to_string_lossy().to_string();
                    let pd = e.path();
                    if !pd.is_dir() { continue; }
                    let is_prof = pd.join("prefs.js").is_file() || pd.join("extensions.json").is_file() || pd.join("places.sqlite").is_file();
                    if !is_prof { continue; }
                    let prof_lg = format!("{ff_root_lg}/{pname}");

                    let ex_json_lg = format!("{prof_lg}/extensions.json");
                    let ex_json_p = ctx.resolve_src(&ex_json_lg);
                    if ex_json_p.is_file() {
                        if let Some(v) = json_from_file(ctx, &ex_json_p, &ex_json_lg) {
                            if let Some(addons) = v.get("addons").and_then(|x| x.as_array()) {
                                for a in addons {
                                    let addon_id = a.get("id").cloned().unwrap_or(Value::Null);
                                    rows.push(json!({
                                        "integration_type": "firefox_extension",
                                        "user_label": label,
                                        "profile": pname,
                                        "source": ex_json_lg,
                                        "extension_id": addon_id,
                                        "addon_type": a.get("type").cloned().unwrap_or(Value::Null),
                                        "version": a.get("version").cloned().unwrap_or(Value::Null),
                                        "active": a.get("active").cloned().unwrap_or(Value::Null),
                                        "user_disabled": a.get("userDisabled").cloned().unwrap_or(Value::Null),
                                        "app_disabled": a.get("appDisabled").cloned().unwrap_or(Value::Null),
                                        "name": a.pointer("/defaultLocale/name").cloned().unwrap_or(Value::Null),
                                        "install_date": a.get("installDate").cloned().unwrap_or(Value::Null),
                                        "update_date": a.get("updateDate").cloned().unwrap_or(Value::Null),
                                        "install_path_or_dir": a.get("path").or_else(|| a.get("installPath")).cloned().unwrap_or(Value::Null),
                                    }));
                                }
                            }
                        }
                    }

                    let pk_lg = format!("{prof_lg}/pkcs11.txt");
                    let pk_p = ctx.resolve_src(&pk_lg);
                    if pk_p.is_file() {
                        let target_dest = if is_cur {
                            format!("user/browser/firefox/{pname}/pkcs11.txt")
                        } else {
                            format!("{}/pkcs11.txt", dest_prefix_user(&label, false, &format!("browser/firefox/{pname}")))
                        };
                        if ctx.copy_one(&pk_p, &target_dest, 2 << 20, false, false).is_ok() {
                            if let Ok(txt) = ctx.read_regular_text(&pk_p, 4 << 20) {
                                for (ln, raw) in txt.lines().enumerate() {
                                    let l = raw.trim();
                                    if l.is_empty() || l.starts_with('#') { continue; }
                                    if let Some(lib) = parse_pkcs11_library(l) {
                                        rows.push(json!({
                                            "integration_type": "firefox_pkcs11_module",
                                            "user_label": label,
                                            "profile": pname,
                                            "source": pk_lg,
                                            "line_number": ln + 1,
                                            "library_path": lib,
                                            "module_name": parse_pkcs11_name(l),
                                            "raw_line": l,
                                        }));
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    rows.sort_by(|a, b| {
        let ak = format!("{}|{}|{}", a["integration_type"].as_str().unwrap_or(""), a["policy_source"].as_str().or_else(|| a["manifest_source"].as_str()).unwrap_or(""), a["extension_id"].as_str().or_else(|| a["host_name"].as_str()).unwrap_or(""));
        let bk = format!("{}|{}|{}", b["integration_type"].as_str().unwrap_or(""), b["policy_source"].as_str().or_else(|| b["manifest_source"].as_str()).unwrap_or(""), b["extension_id"].as_str().or_else(|| b["host_name"].as_str()).unwrap_or(""));
        ak.cmp(&bk)
    });

    let mut counts_by_type: BTreeMap<String, usize> = BTreeMap::new();
    for r in &rows {
        if let Some(t) = r["integration_type"].as_str() {
            *counts_by_type.entry(t.to_string()).or_default() += 1;
        }
    }

    let _ = ctx.write_jsonl("user/browser_integrations.jsonl", &rows, Some("/etc/opt/chrome/policies"));

    json!({
        "integration_rows_total": rows.len(),
        "integration_counts_by_type": counts_by_type,
        "system_policy_directories_mirrored": policy_dirs_mirrored,
        "system_native_messaging_directories_mirrored": nm_dirs_mirrored,
        "note": "Structured static views of extension policies/settings, extensions.json, Firefox pkcs11.txt and native-messaging manifests. Values in Preferences/extension dirs are objective registration data, not decrypted or executed. Raw policy/manifest JSONs mirrored under user/browser_system/ and user-specific prefixes.",
    })
}

fn native_ext_json_rows(ctx: &mut CollectorContext, logical_dir: &str, browser_hint: &str, out: &mut Vec<Value>) {
    let rp = ctx.resolve_src(logical_dir);
    let Ok(rd) = std::fs::read_dir(&rp) else { return };
    for e in rd.flatten() {
        let fname = e.file_name().to_string_lossy().to_string();
        if !fname.ends_with(".json") { continue; }
        let logical = format!("{logical_dir}/{fname}");
        if let Some(v) = json_from_file(ctx, &e.path(), &logical) {
            out.push(json!({
                "integration_type": "external_extension_registration",
                "browser_hint": browser_hint,
                "source": logical,
                "extension_id_from_filename": fname.trim_end_matches(".json"),
                "external_crx": v.get("external_crx").cloned().unwrap_or(Value::Null),
                "external_update_url": v.get("external_update_url").cloned().unwrap_or(Value::Null),
            }));
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn pkcs11_line_parsing_quoted_and_plain() {
        let q = r#"library="/usr/lib/pkcs11/cool module.so" name="Cool Token 1""#;
        assert_eq!(super::parse_pkcs11_library(q).as_deref(), Some("/usr/lib/pkcs11/cool module.so"));
        assert_eq!(super::parse_pkcs11_name(q).as_deref(), Some("Cool Token 1"));
        let p = "library=/opt/p11/mod.so name=plain";
        assert_eq!(super::parse_pkcs11_library(p).as_deref(), Some("/opt/p11/mod.so"));
        assert_eq!(super::parse_pkcs11_name(p).as_deref(), Some("plain"));
    }
}
