use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

pub fn parse_os_release(text: &str) -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    for line in text.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = l.split_once('=') {
            let mut val = v.trim().to_string();
            if (val.starts_with('"') && val.ends_with('"') && val.len() >= 2)
                || (val.starts_with('\'') && val.ends_with('\'') && val.len() >= 2)
            {
                val = val[1..val.len() - 1].to_string();
            }
            m.insert(k.trim().to_string(), val);
        }
    }
    m
}

pub fn unescape_mount_field(s: &str) -> String {
    let mut out = String::new();
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && i + 3 < b.len() && b[i + 1].is_ascii_digit() && b[i + 2].is_ascii_digit() && b[i + 3].is_ascii_digit() {
            let code = (b[i + 1] - b'0') as u32 * 64 + (b[i + 2] - b'0') as u32 * 8 + (b[i + 3] - b'0') as u32;
            out.push(code as u8 as char);
            i += 4;
        } else {
            out.push(b[i] as char);
            i += 1;
        }
    }
    // bytes above were ASCII range for escaped codes; rebuild via lossy bytes for raw non-ASCII segments
    let mut raw = Vec::new();
    let bb = s.as_bytes();
    let mut j = 0;
    while j < bb.len() {
        if bb[j] == b'\\' && j + 3 < bb.len() && (b'0'..=b'7').contains(&bb[j + 1]) && (b'0'..=b'7').contains(&bb[j + 2]) && (b'0'..=b'7').contains(&bb[j + 3]) {
            raw.push((bb[j + 1] - b'0') * 64 + (bb[j + 2] - b'0') * 8 + (bb[j + 3] - b'0'));
            j += 4;
        } else {
            raw.push(bb[j]);
            j += 1;
        }
    }
    let _ = out;
    String::from_utf8_lossy(&raw).into_owned()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MountEntry {
    pub mount_id: u32,
    pub parent_id: u32,
    pub dev_major: u32,
    pub dev_minor: u32,
    pub root: String,
    pub mount_point: String,
    pub options: String,
    pub fs_type: String,
    pub source: String,
    pub super_options: String,
}

pub fn parse_mountinfo(text: &str) -> Vec<MountEntry> {
    let mut out = Vec::new();
    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        let Some(sep) = parts.iter().position(|&p| p == "-") else { continue };
        if sep < 6 || parts.len() < sep + 4 {
            continue;
        }
        let nums: Vec<u32> = parts[..3].iter().filter_map(|x| x.parse().ok()).collect();
        let (maj, min) = parts[2].split_once(':').map(|(a, b)| (a.parse().unwrap_or(0), b.parse().unwrap_or(0))).unwrap_or((0, 0));
        let _ = nums;
        out.push(MountEntry {
            mount_id: parts[0].parse().unwrap_or(0),
            parent_id: parts[1].parse().unwrap_or(0),
            dev_major: maj,
            dev_minor: min,
            root: unescape_mount_field(parts[3]),
            mount_point: unescape_mount_field(parts[4]),
            options: parts[5].to_string(),
            fs_type: parts[sep + 1].to_string(),
            source: unescape_mount_field(parts[sep + 2]),
            super_options: parts[sep + 3].to_string(),
        });
    }
    out
}

pub fn is_network_fs(fs: &str) -> bool {
    matches!(fs, "nfs" | "nfs4" | "cifs" | "smbfs" | "smb3" | "fuse.sshfs" | "ceph" | "glusterfs" | "fuse.glusterfs" | "9p" | "afs" | "lustre" | "fuse")
}

pub fn parse_pam_line(line: &str) -> Option<PamRule> {
    let l = line.trim();
    if l.is_empty() || l.starts_with('#') {
        return None;
    }
    let f: Vec<&str> = l.split_whitespace().collect();
    if f[0] == "@include" {
        if f.len() >= 2 {
            return Some(PamRule { kind: "@include".into(), control: String::new(), module: f[1].into(), args: f[2..].join(" ") });
        }
        return None;
    }
    if f.len() < 3 {
        return None;
    }
    Some(PamRule { kind: f[0].into(), control: f[1].into(), module: f[2].into(), args: f[3..].join(" ") })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PamRule {
    pub kind: String,
    pub control: String,
    pub module: String,
    pub args: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SystemdUnitData {
    pub exec_start: Vec<String>,
    pub exec_start_pre: Vec<String>,
    pub exec_start_post: Vec<String>,
    pub exec_condition: Vec<String>,
    pub user: String,
    pub restart: String,
    pub environment: Vec<String>,
    pub environment_files: Vec<String>,
    pub on_calendar: Vec<String>,
    pub on_boot_sec: String,
    pub on_active_sec: String,
    pub unit: String,
    pub other: BTreeMap<String, Vec<String>>,
}

fn logical_lines(text: &str) -> Vec<String> {
    let mut joined: Vec<String> = Vec::new();
    let mut cur = String::new();
    for raw in text.lines() {
        let t = raw.trim_end_matches('\r').trim();
        if cur.is_empty() && (t.is_empty() || t.starts_with('#') || t.starts_with(';')) {
            continue;
        }
        if t.ends_with('\\') {
            if !cur.is_empty() { cur.push(' '); }
            cur.push_str(t[..t.len() - 1].trim_end());
        } else {
            if !cur.is_empty() { cur.push(' '); }
            cur.push_str(t);
            joined.push(std::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        joined.push(cur);
    }
    joined.into_iter().filter(|l| !l.starts_with('#') && !l.starts_with(';')).collect()
}

impl SystemdUnitData {
    pub fn apply_text(&mut self, text: &str) {
        for line in logical_lines(text) {
            let Some((k, v)) = line.split_once('=') else { continue };
            let key = k.trim();
            let val = v.trim().to_string();
            match key {
                "ExecStart" => {
                    if val.is_empty() { self.exec_start.clear(); } else { self.exec_start.push(val); }
                }
                "ExecStartPre" => {
                    if val.is_empty() { self.exec_start_pre.clear(); } else { self.exec_start_pre.push(val); }
                }
                "ExecStartPost" => {
                    if val.is_empty() { self.exec_start_post.clear(); } else { self.exec_start_post.push(val); }
                }
                "ExecCondition" => {
                    if val.is_empty() { self.exec_condition.clear(); } else { self.exec_condition.push(val); }
                }
                "User" => self.user = val,
                "Restart" => self.restart = val,
                "Environment" => self.environment.push(val),
                "EnvironmentFile" => self.environment_files.push(val),
                "OnCalendar" => self.on_calendar.push(val),
                "OnBootSec" => self.on_boot_sec = val,
                "OnActiveSec" => self.on_active_sec = val,
                "Unit" => self.unit = val,
                other => {
                    self.other.entry(other.to_string()).or_default().push(val);
                }
            }
        }
    }
}

pub fn parse_systemd_unit(main_text: &str, mut dropins: Vec<(String, String)>) -> SystemdUnitData {
    let mut u = SystemdUnitData::default();
    u.apply_text(main_text);
    dropins.sort_by(|a, b| a.0.cmp(&b.0));
    for (_, txt) in dropins {
        u.apply_text(&txt);
    }
    u
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SshdParsed {
    pub scalars: BTreeMap<String, String>,
    pub multivals: BTreeMap<String, Vec<String>>,
    pub match_blocks: Vec<String>,
    pub includes_seen: Vec<String>,
}

pub fn parse_sshd_config_with_includes<F>(main_text: &str, load_include: &F) -> SshdParsed
where
    F: Fn(&str) -> Vec<(String, String)>,
{
    let mut out = SshdParsed::default();
    eval_sshd_text(main_text, load_include, &mut out, 0);
    out
}

const SSHD_MULTI: [&str; 6] = ["port", "listenaddress", "allowusers", "allowgroups", "denyusers", "acceptenv"];

fn eval_sshd_text<F>(text: &str, load_include: &F, out: &mut SshdParsed, depth: usize)
where
    F: Fn(&str) -> Vec<(String, String)>,
{
    if depth > 16 {
        return;
    }
    let mut in_match = false;
    for line in logical_lines(text) {
        let l = line.trim();
        if l.starts_with('#') || l.is_empty() {
            continue;
        }
        let mut sp = l.split_whitespace();
        let Some(kw_raw) = sp.next() else { continue };
        let kw = kw_raw.to_ascii_lowercase();
        let rest = l[kw_raw.len()..].trim().to_string();
        if kw == "match" {
            in_match = true;
            out.match_blocks.push(l.to_string());
            continue;
        }
        if in_match {
            out.match_blocks.push(l.to_string());
            continue;
        }
        if kw == "include" {
            for pat in rest.split_whitespace() {
                out.includes_seen.push(pat.to_string());
                if pat.eq_ignore_ascii_case("none") {
                    continue;
                }
                for (_path, body) in load_include(pat) {
                    eval_sshd_text(&body, load_include, out, depth + 1);
                }
            }
            continue;
        }
        if SSHD_MULTI.contains(&kw.as_str()) {
            if !rest.is_empty() {
                out.multivals.entry(kw).or_default().push(rest);
            }
        } else {
            out.scalars.entry(kw).or_insert(rest);
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SudoParseOut {
    pub rules: Vec<SudoRuleLine>,
    pub directives: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SudoRuleLine {
    pub source: String,
    pub subject: String,
    pub raw: String,
    pub nopasswd: bool,
    pub ignored_filename_by_sudo: bool,
}

fn strip_comment_outside_quotes(s: &str) -> String {
    let mut quote = '\0';
    let b = s.as_bytes();
    for (i, ch) in s.char_indices() {
        let c = ch as u8;
        if quote != '\0' {
            if c == quote as u8 && (i == 0 || b[i - 1] != b'\\') {
                quote = '\0';
            }
        } else if c == b'"' || c == b'\'' {
            quote = ch;
        } else if c == b'#' {
            // # includedir directives start at beginning of line after spaces
            if s[..i].trim().is_empty() {
                break;
            }
            // Comments start with '#' unless escaped
            if i == 0 || b[i - 1] != b'\\' {
                break;
            }
        }
    }
    s.to_string()
}

pub fn parse_sudoers_text(text: &str, source: &str) -> SudoParseOut {
    let mut joined: Vec<String> = Vec::new();
    let mut cur = String::new();
    for raw in text.lines() {
        let l = raw.trim_end_matches('\r');
        if l.trim_end().ends_with('\\') && !l.trim_end().ends_with("\\\\") {
            let cut = l.trim_end().len() - 1;
            cur.push_str(&l[..cut]);
            continue;
        }
        if cur.is_empty() {
            joined.push(l.to_string());
        } else {
            cur.push_str(l.trim_start());
            joined.push(std::mem::take(&mut cur));
        }
    }
    let mut out = SudoParseOut { rules: Vec::new(), directives: Vec::new() };
    for raw in joined {
        let trimmed = raw.trim();
        if trimmed.starts_with("#include") || trimmed.starts_with("@include") {
            out.directives.push(trimmed.to_string());
            continue;
        }
        let clean = strip_comment_outside_quotes(trimmed);
        let l = clean.trim();
        if l.is_empty() || l.starts_with("Defaults") {
            continue;
        }
        if l.split_whitespace().next().map(|s| s.ends_with("_Alias")).unwrap_or(false) {
            continue;
        }
        if !l.contains('=') {
            continue;
        }
        let subject = l.split_whitespace().next().unwrap_or("").to_string();
        let fname = Path::new(source).file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
        out.rules.push(SudoRuleLine {
            source: source.to_string(),
            subject,
            nopasswd: l.to_ascii_uppercase().contains("NOPASSWD"),
            ignored_filename_by_sudo: source.starts_with("/etc/sudoers.d/") && (fname.contains('.') || fname.ends_with('~')),
            raw: l.to_string(),
        });
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileCaps {
    pub revision: u32,
    pub effective: bool,
    pub permitted_mask: u64,
    pub inheritable_mask: u64,
    pub rootid: Option<u32>,
}

pub fn parse_vfs_cap_data(data: &[u8]) -> Option<FileCaps> {
    if data.len() < 12 {
        return None;
    }
    let magic_etc = u32::from_le_bytes(data[0..4].try_into().ok()?);
    let rev = magic_etc & 0xff00_0000;
    let effective = (magic_etc & 0x1) != 0;
    match rev {
        0x0100_0000 => {
            if data.len() < 12 { return None; }
            Some(FileCaps {
                revision: 1,
                effective,
                permitted_mask: u32::from_le_bytes(data[4..8].try_into().ok()?) as u64,
                inheritable_mask: u32::from_le_bytes(data[8..12].try_into().ok()?) as u64,
                rootid: None,
            })
        }
        0x0200_0000 | 0x0300_0000 => {
            if data.len() < 20 { return None; }
            let lo_p = u32::from_le_bytes(data[4..8].try_into().ok()?) as u64;
            let lo_i = u32::from_le_bytes(data[8..12].try_into().ok()?) as u64;
            let hi_p = u32::from_le_bytes(data[12..16].try_into().ok()?) as u64;
            let hi_i = u32::from_le_bytes(data[16..20].try_into().ok()?) as u64;
            let rootid = if rev == 0x0300_0000 && data.len() >= 24 {
                Some(u32::from_le_bytes(data[20..24].try_into().ok()?))
            } else { None };
            Some(FileCaps { revision: rev >> 24, effective, permitted_mask: lo_p | (hi_p << 32), inheritable_mask: lo_i | (hi_i << 32), rootid })
        }
        _ => None,
    }
}

pub fn glob_dir(pattern: &str) -> Vec<PathBuf> {
    // Minimal wildcard expansion for Include patterns: supports trailing * and ? in file names and single * in directory segments
    if !pattern.contains('*') && !pattern.contains('?') {
        let p = PathBuf::from(pattern);
        return if p.is_file() { vec![p] } else { Vec::new() };
    }
    let p = Path::new(pattern);
    let parent = p.parent().unwrap_or(Path::new("/"));
    let fname = p.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir(parent) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if wild_match(&fname, &name) {
                let full = e.path();
                if full.is_file() {
                    out.push(full);
                }
            }
        }
    }
    out.sort();
    out
}

fn wild_match(pat: &str, s: &str) -> bool {
    let (p, b) = (pat.as_bytes(), s.as_bytes());
    let (mut i, mut j, mut star, mut mark) = (0, 0, None, 0);
    while j < b.len() {
        if i < p.len() && (p[i] == b'?' || p[i] == b[j]) {
            i += 1;
            j += 1;
        } else if i < p.len() && p[i] == b'*' {
            star = Some(i);
            mark = j;
            i += 1;
        } else if let Some(st) = star {
            i = st + 1;
            mark += 1;
            j = mark;
        } else {
            return false;
        }
    }
    while i < p.len() && p[i] == b'*' {
        i += 1;
    }
    i == p.len()
}

#[allow(dead_code)]
fn unused_set(_: BTreeSet<String>) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mountinfo_escape_and_parse() {
        let line = "36 25 0:32 / /tmp/a\\040b rw,noatime - tmpfs tmpfs rw,size=1024k\n";
        let m = parse_mountinfo(line);
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].mount_point, "/tmp/a b");
        assert!(is_network_fs("nfs4"));
    }

    #[test]
    fn systemd_dropin_and_reset() {
        let main = "[Service]\nExecStart=/bin/a --x \\\n  --y\nExecStart=/bin/b\nRestart=always\n";
        let drop = vec![
            ("10-a.conf".into(), "[Service]\nExecStart=\nExecStart=/tmp/custom --flag\n".into()),
            ("20-b.conf".into(), "User=root\nExecStart=/tmp/second\n".into()),
        ];
        let u = parse_systemd_unit(main, drop);
        assert_eq!(u.exec_start, vec!["/tmp/custom --flag", "/tmp/second"]);
        assert_eq!(u.user, "root");
        assert_eq!(u.restart, "always");
    }

    #[test]
    fn sshd_first_match_and_include() {
        let main = "Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin yes\nPort 22\nMatch User foo\nPermitRootLogin no\n";
        let inc = |pat: &str| {
            if pat == "/etc/ssh/sshd_config.d/*.conf" {
                vec![("z.conf".into(), "PermitRootLogin no\nPort 2222\n".into())]
            } else { Vec::new() }
        };
        let r = parse_sshd_config_with_includes(main, &inc);
        assert_eq!(r.scalars.get("permitrootlogin").map(|s| s.as_str()), Some("no"));
        assert_eq!(r.multivals.get("port").map(|v| v[0].as_str()), Some("2222"));
        assert_eq!(r.match_blocks.len(), 2);
    }

    #[test]
    fn sudo_caps() {
        let s = "# comment\nroot ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL) NOPASSWD:ALL # ok\nUser_Alias ADM = root\n@includedir /etc/sudoers.d\nlonger \\\n  line = /bin/true\n";
        let p = parse_sudoers_text(s, "/etc/sudoers.d/10-local.conf");
        assert_eq!(p.rules.len(), 3);
        assert!(p.rules[1].nopasswd);
        assert!(p.rules.iter().all(|r| r.ignored_filename_by_sudo));
        assert_eq!(p.directives.len(), 1);

        let mut cap = vec![0x01, 0x00, 0x00, 0x03, 0x80, 0, 0, 0];
        cap.extend_from_slice(&0u32.to_le_bytes());
        cap.extend_from_slice(&0u32.to_le_bytes());
        cap.extend_from_slice(&0u32.to_le_bytes());
        cap.extend_from_slice(&1000u32.to_le_bytes());
        let c = parse_vfs_cap_data(&cap).unwrap();
        assert_eq!(c.revision, 3);
        assert!(c.effective);
        assert_eq!(c.rootid, Some(1000));
    }
}
