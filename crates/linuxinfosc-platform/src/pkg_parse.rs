use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use linuxinfosc_core::{CollectError, Result};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstalledPkg {
    pub name: String,
    pub version: String,
    pub release: Option<String>,
    pub arch: String,
    pub install_time: Option<i64>,
    pub manager: String,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExpectedFile {
    pub path: String,
    pub digest: String,
    pub algo: String,
    pub mode: Option<u32>,
    pub size: Option<i64>,
    pub flags: Option<u32>,
    pub skip_verify: bool,
}

pub fn parse_dpkg_md5sums(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in text.lines() {
        let l = line.trim_end_matches('\r');
        if l.len() < 34 || !l.as_bytes()[32].is_ascii_whitespace() {
            continue;
        }
        let md5 = &l[..32];
        if !md5.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let rel = l[32..].trim_start_matches(' ').trim_end();
        if !rel.is_empty() {
            out.push((format!("/{}", rel.trim_start_matches('/')), md5.to_ascii_lowercase()));
        }
    }
    out
}

pub fn parse_dpkg_status(text: &str) -> Vec<InstalledPkg> {
    let mut out = Vec::new();
    for para in text.split("\n\n") {
        let mut name = None;
        let mut version = String::new();
        let mut arch = String::new();
        let mut status = String::new();
        for line in para.lines() {
            if line.starts_with(' ') {
                continue;
            }
            if let Some((k, v)) = line.split_once(':') {
                match k {
                    "Package" => name = Some(v.trim().to_string()),
                    "Version" => version = v.trim().to_string(),
                    "Architecture" => arch = v.trim().to_string(),
                    "Status" => status = v.trim().to_string(),
                    _ => {}
                }
            }
        }
        if let Some(n) = name {
            out.push(InstalledPkg {
                name: n,
                version,
                release: None,
                arch,
                install_time: None,
                manager: "dpkg".into(),
                status,
            });
        }
    }
    out
}

pub fn parse_pacman_desc_files(desc: &str, files_txt: &str) -> (Option<InstalledPkg>, Vec<(String, Option<String>)>) {
    fn section_map(s: &str) -> BTreeMap<String, Vec<String>> {
        let mut m: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut key: Option<String> = None;
        for line in s.lines() {
            let t = line.trim_end_matches('\r');
            if t.starts_with('%') && t.ends_with('%') && t.len() >= 2 {
                key = Some(t[1..t.len() - 1].to_string());
            } else if !t.trim().is_empty() {
                if let Some(k) = &key {
                    m.entry(k.clone()).or_default().push(t.trim().to_string());
                }
            }
        }
        m
    }
    let dm = section_map(desc);
    let fm = section_map(files_txt);
    let first = |k: &str| dm.get(k).and_then(|v| v.first()).cloned();
    let pkg = first("NAME").map(|n| InstalledPkg {
        name: n,
        version: first("VERSION").unwrap_or_default(),
        release: None,
        arch: first("ARCH").unwrap_or_default(),
        install_time: first("INSTALLDATE").and_then(|s| s.parse::<i64>().ok()),
        manager: "pacman".into(),
        status: "installed".into(),
    });
    let files = fm.get("FILES").cloned().unwrap_or_default();
    let md5s = fm.get("MD5SUM").cloned().unwrap_or_default();
    let sha256s = fm.get("SHA256SUM").cloned().unwrap_or_default();
    let mut out = Vec::new();
    for (i, p) in files.into_iter().enumerate() {
        if p.ends_with('/') {
            continue;
        }
        let abs = if p.starts_with('/') { p } else { format!("/{p}") };
        let digest = if !sha256s.is_empty() {
            sha256s.get(i).map(|s| format!("sha256:{s}"))
        } else {
            md5s.get(i).map(|s| format!("md5:{s}"))
        };
        out.push((abs, digest));
    }
    (pkg, out)
}

fn b64_decode_local(s: &str) -> Option<Vec<u8>> {
    let val = |b: u8| -> Option<u32> {
        match b {
            b'A'..=b'Z' => Some((b - b'A') as u32),
            b'a'..=b'z' => Some((b - b'a' + 26) as u32),
            b'0'..=b'9' => Some((b - b'0' + 52) as u32),
            b'+' | b'-' => Some(62),
            b'/' | b'_' => Some(63),
            _ => None,
        }
    };
    let clean: Vec<u8> = s.bytes().filter(|&b| b != b'=').collect();
    let mut out = Vec::new();
    let mut buf: u32 = 0;
    let mut bits = 0;
    for b in clean {
        buf = (buf << 6) | val(b)?;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    Some(out)
}

pub fn parse_apk_installed(text: &str) -> (Vec<InstalledPkg>, Vec<ExpectedFile>) {
    let mut pkgs = Vec::new();
    let mut files = Vec::new();
    for block in text.split("\n\n") {
        if block.trim().is_empty() {
            continue;
        }
        let mut name = String::new();
        let mut ver = String::new();
        let mut arch = String::new();
        let mut ts = None;
        let mut cur_dir = String::new();
        let mut cur_mode: Option<u32> = None;
        for line in block.lines() {
            if line.len() < 2 || !line.is_char_boundary(2) {
                continue;
            }
            let k = &line[..2];
            let v = &line[2..];
            match k {
                "P:" => name = v.to_string(),
                "V:" => ver = v.to_string(),
                "A:" => arch = v.to_string(),
                "t:" => ts = v.parse::<i64>().ok(),
                "F:" => cur_dir = v.to_string(),
                "M:" => cur_mode = u32::from_str_radix(v.trim(), 8).ok(),
                "R:" => {
                    let rel = format!("{}/{}", cur_dir.trim_end_matches('/'), v);
                    let path = format!("/{}", rel.trim_start_matches('/'));
                    files.push(ExpectedFile { path, digest: String::new(), algo: String::new(), mode: cur_mode, size: None, flags: None, skip_verify: true });
                    cur_mode = None;
                }
                "Z:" => {
                    if let Some(last) = files.last_mut() {
                        let (algo, body) = match v.as_bytes().first() {
                            Some(b'Q') => ("sha1", &v[1..]),
                            Some(b'S') => ("sha256", &v[1..]),
                            _ => ("", v),
                        };
                        if !algo.is_empty() {
                            if let Some(raw) = b64_decode_local(body) {
                                let expected_len = if algo == "sha1" { 20 } else { 32 };
                                if raw.len() == expected_len {
                                    last.digest = linuxinfosc_core::hash::hex_lower(&raw);
                                    last.algo = algo.to_string();
                                    last.skip_verify = false;
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        if !name.is_empty() {
            pkgs.push(InstalledPkg { name, version: ver, release: None, arch, install_time: ts, manager: "apk".into(), status: "installed".into() });
        }
    }
    (pkgs, files)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RpmPackage {
    pub name: String,
    pub epoch: Option<i64>,
    pub version: String,
    pub release: String,
    pub arch: String,
    pub install_time: Option<i64>,
    pub digest_algo_id: i32,
    pub files: Vec<ExpectedFile>,
}

pub const RPM_FILE_CONFIG: u32 = 1 << 0;
pub const RPM_FILE_GHOST: u32 = 1 << 6;

const TAG_NAME: u32 = 1000;
const TAG_VERSION: u32 = 1001;
const TAG_RELEASE: u32 = 1002;
const TAG_EPOCH: u32 = 1003;
const TAG_INSTALLTIME: u32 = 1008;
const TAG_ARCH: u32 = 1022;
const TAG_OLDFILENAMES: u32 = 1027;
const TAG_FILESIZES: u32 = 1028;
const TAG_FILEMODES: u32 = 1030;
const TAG_FILEDIGESTS: u32 = 1035;
const TAG_FILEFLAGS: u32 = 1037;
const TAG_DIRINDEXES: u32 = 1116;
const TAG_BASENAMES: u32 = 1117;
const TAG_DIRNAMES: u32 = 1118;
const TAG_HEADERIMAGE: u32 = 61;
const TAG_HEADERSIGNATURES: u32 = 62;
const TAG_HEADERIMMUTABLE: u32 = 63;
const TAG_FILEDIGESTALGO: u32 = 5011;

fn be_u32(b: &[u8]) -> u32 {
    u32::from_be_bytes(b[0..4].try_into().unwrap())
}

fn be_i32(b: &[u8]) -> i32 {
    i32::from_be_bytes(b[0..4].try_into().unwrap())
}

fn rpm_align(t: u32) -> usize {
    match t {
        3 => 2,
        4 => 4,
        5 => 8,
        _ => 1,
    }
}

fn rpm_str_list(data: &[u8], count: u32) -> Option<Vec<String>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    for _ in 0..count {
        let rest = data.get(pos..)?;
        let end = rest.iter().position(|&b| b == 0)?;
        out.push(String::from_utf8_lossy(&rest[..end]).into_owned());
        pos += end + 1;
    }
    Some(out)
}

pub fn rpm_digest_algo_name(id: i32) -> Option<&'static str> {
    match id {
        1 => Some("md5"),
        2 => Some("sha1"),
        8 => Some("sha256"),
        10 => Some("sha512"),
        _ => None,
    }
}

pub fn parse_rpm_header(raw: &[u8]) -> Result<RpmPackage> {
    let blob: &[u8] = if raw.len() > 16 && raw[0] == 0x8e && raw[1] == 0xad && raw[2] == 0xe8 {
        &raw[8..]
    } else {
        raw
    };
    if blob.len() < 8 {
        return Err(CollectError::new("PACKAGE", "PACKAGE", "rpm header too short"));
    }
    let il = be_u32(&blob[0..4]) as usize;
    let dl = be_u32(&blob[4..8]) as usize;
    if il < 1 || il > 1_000_000 || dl > 128 * 1024 * 1024 {
        return Err(CollectError::new("PACKAGE", "PACKAGE", "rpm header unreasonable lengths"));
    }
    let data_start = 8usize.checked_add(il.checked_mul(16).ok_or_else(|| CollectError::new("PACKAGE", "PACKAGE", "il overflow"))?)
        .ok_or_else(|| CollectError::new("PACKAGE", "PACKAGE", "data_start overflow"))?;
    let data_end = data_start.checked_add(dl).ok_or_else(|| CollectError::new("PACKAGE", "PACKAGE", "dl overflow"))?;
    if data_end > blob.len() {
        return Err(CollectError::new("PACKAGE", "PACKAGE", "rpm header truncated"));
    }

    let mut entries: BTreeMap<u32, (u32, u32, &[u8])> = BTreeMap::new();
    for i in 0..il {
        let p = 8 + i * 16;
        if p + 16 > data_start {
            break;
        }
        let tag = be_u32(&blob[p..p + 4]);
        let typ = be_u32(&blob[p + 4..p + 8]);
        let off = be_u32(&blob[p + 8..p + 12]) as usize;
        let cnt = be_u32(&blob[p + 12..p + 16]);
        if tag < 100 && matches!(tag, TAG_HEADERIMAGE | TAG_HEADERSIGNATURES | TAG_HEADERIMMUTABLE) {
            continue;
        }
        if entries.contains_key(&tag) || !(1..=9).contains(&typ) {
            continue;
        }
        if off >= dl {
            continue;
        }
        let start = data_start + off;
        let align = rpm_align(typ);
        if align > 1 && off % align != 0 {
            continue;
        }
        let len = match typ {
            6 => rpm_str_list(&blob[start..data_end], 1).and_then(|v| v.first().map(|s| s.len() + 1)),
            8 | 9 => rpm_str_list(&blob[start..data_end], cnt).map(|v| v.iter().map(|s| s.len() + 1).sum()),
            3 => Some(cnt as usize * 2),
            4 => Some(cnt as usize * 4),
            5 => Some(cnt as usize * 8),
            1 | 2 | 7 => Some(cnt as usize),
            _ => None,
        };
        let Some(len) = len else { continue };
        let Some(end) = start.checked_add(len) else { continue };
        if end > data_end {
            continue;
        }
        entries.insert(tag, (typ, cnt, &blob[start..end]));
    }

    let get_str = |tag: u32| -> String {
        entries.get(&tag).map(|(_, _, d)| {
            let end = d.iter().position(|&b| b == 0).unwrap_or(d.len());
            String::from_utf8_lossy(&d[..end]).into_owned()
        }).unwrap_or_default()
    };
    let get_i32 = |tag: u32| -> Option<i32> {
        entries.get(&tag).and_then(|(t, _, d)| {
            if *t == 4 && d.len() >= 4 { Some(be_i32(d)) } else { None }
        })
    };
    let get_str_vec = |tag: u32| -> Vec<String> {
        entries.get(&tag).and_then(|(_, c, d)| rpm_str_list(d, *c)).unwrap_or_default()
    };
    let get_i32_vec = |tag: u32| -> Vec<i32> {
        entries.get(&tag).and_then(|(t, c, d)| {
            if *t != 4 || d.len() < (*c as usize) * 4 { return None; }
            Some((0..*c as usize).map(|i| be_i32(&d[i * 4..i * 4 + 4])).collect())
        }).unwrap_or_default()
    };
    let get_u16_vec = |tag: u32| -> Vec<u32> {
        entries.get(&tag).and_then(|(t, c, d)| {
            if *t != 3 || d.len() < (*c as usize) * 2 { return None; }
            Some((0..*c as usize).map(|i| u16::from_be_bytes([d[i * 2], d[i * 2 + 1]]) as u32).collect())
        }).unwrap_or_default()
    };

    let algo_id = get_i32(TAG_FILEDIGESTALGO).unwrap_or(1);
    let algo_name = rpm_digest_algo_name(algo_id).unwrap_or("");
    let digests = get_str_vec(TAG_FILEDIGESTS);
    let flags = get_i32_vec(TAG_FILEFLAGS);
    let modes = get_u16_vec(TAG_FILEMODES);
    let sizes = get_i32_vec(TAG_FILESIZES);

    let paths: Vec<String> = if !entries.contains_key(&TAG_BASENAMES) && entries.contains_key(&TAG_OLDFILENAMES) {
        get_str_vec(TAG_OLDFILENAMES)
    } else {
        let bases = get_str_vec(TAG_BASENAMES);
        let dirs = get_str_vec(TAG_DIRNAMES);
        let didx = get_i32_vec(TAG_DIRINDEXES);
        let mut out = Vec::with_capacity(bases.len());
        for (i, b) in bases.iter().enumerate() {
            let idx = didx.get(i).copied().unwrap_or(-1);
            if idx < 0 || idx as usize >= dirs.len() {
                break;
            }
            let d = dirs[idx as usize].trim_end_matches('/');
            out.push(format!("{d}/{}", b.trim_start_matches('/')));
        }
        out
    };

    let mut files = Vec::with_capacity(paths.len());
    for (i, p) in paths.into_iter().enumerate() {
        let fl = flags.get(i).copied().unwrap_or(0) as u32;
        let digest = digests.get(i).cloned().unwrap_or_default();
        let skip = (fl & (RPM_FILE_CONFIG | RPM_FILE_GHOST)) != 0 || digest.is_empty() || algo_name.is_empty();
        files.push(ExpectedFile {
            path: p,
            digest,
            algo: algo_name.to_string(),
            mode: modes.get(i).copied(),
            size: sizes.get(i).map(|x| *x as i64),
            flags: Some(fl),
            skip_verify: skip,
        });
    }

    Ok(RpmPackage {
        name: get_str(TAG_NAME),
        epoch: get_i32(TAG_EPOCH).map(|x| x as i64),
        version: get_str(TAG_VERSION),
        release: get_str(TAG_RELEASE),
        arch: get_str(TAG_ARCH),
        install_time: get_i32(TAG_INSTALLTIME).map(|x| x as i64),
        digest_algo_id: algo_id,
        files,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dpkg_and_apk() {
        let m = parse_dpkg_md5sums("0123456789abcdef0123456789abcdef  usr/bin/ls\nbadline\n");
        assert_eq!(m[0].0, "/usr/bin/ls");
        let st = "Package: bash\nStatus: install ok installed\nVersion: 5.2\nArchitecture: amd64\n\nPackage: old\nStatus: deinstall ok config-files\nVersion: 1\n";
        let pk = parse_dpkg_status(st);
        assert_eq!(pk.len(), 2);
        assert_eq!(pk[0].name, "bash");

        let apk = "P:musl\nV:1.2.4-r9\nA:x86_64\nt:1700000000\nF:lib\nR:libc.musl-x86_64.so.1\nM:755\nZ:QAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==\n";
        let (pk2, fl2) = parse_apk_installed(apk);
        assert_eq!(pk2[0].name, "musl");
        assert_eq!(fl2[0].path, "/lib/libc.musl-x86_64.so.1");
    }

    #[test]
    fn rpm_header_synthetic() {
        // Build a minimal RPM header blob with 2 tags: NAME(string) and FILEDIGESTALGO(int32)
        let name_bytes = b"bash\0";
        // align int32 at offset 8: name at 0..5, pad 5..8 = 3 zeros
        let mut data = Vec::new();
        data.extend_from_slice(name_bytes);
        data.extend_from_slice(&[0u8; 3]);
        data.extend_from_slice(&8u32.to_be_bytes());
        let entries: Vec<[u32; 4]> = vec![
            [61, 7, 0, 16], // region tag
            [1000, 6, 0, 1],
            [5011, 4, 8, 1],
        ];
        let il = entries.len() as u32 + 1; // include trailer index entry? Keep simple non-region path by avoiding tag 61:
        let _ = il;
        let mut entries2: Vec<[u32; 4]> = vec![
            [1000, 6, 0, 1],
            [5011, 4, 8, 1],
        ];
        let mut b = Vec::new();
        b.extend_from_slice(&(entries2.len() as u32).to_be_bytes());
        b.extend_from_slice(&(data.len() as u32).to_be_bytes());
        for e in entries2.drain(..) {
            for v in e { b.extend_from_slice(&v.to_be_bytes()); }
        }
        b.extend_from_slice(&data);
        let p = parse_rpm_header(&b).unwrap();
        assert_eq!(p.name, "bash");
        assert_eq!(p.digest_algo_id, 8);
    }
}
