use std::collections::{BTreeMap, HashMap};
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use flate2::Compression;
use linuxinfosc_core::hash::{sha256_file, Crc32};
use linuxinfosc_core::path::safe_join_under;
use linuxinfosc_core::time::{now_unix_secs, rfc3339_utc};
use linuxinfosc_core::{CollectError, Result};
use linuxinfosc_report::{write_json_pretty, ArtifactRecord, ArtifactStatus};
use serde::{Deserialize, Serialize};

const SIG_LOCAL: u32 = 0x0403_4b50;
const SIG_CENTRAL: u32 = 0x0201_4b50;
const SIG_EOCD: u32 = 0x0605_4b50;
const SIG_ZIP64_EOCD: u32 = 0x0606_4b50;
const SIG_ZIP64_LOCATOR: u32 = 0x0706_4b50;
const SIG_DD: u32 = 0x0807_4b50;

const FLAG_UTF8: u16 = 1 << 11;
const FLAG_DD: u16 = 1 << 3;
const METHOD_STORE: u16 = 0;
const METHOD_DEFLATE: u16 = 8;

fn dos_datetime(epoch_secs: i64) -> (u16, u16) {
    let days = epoch_secs.div_euclid(86400);
    let (y, m, d) = civil_from_days(dos_days(days));
    let rem = epoch_secs.rem_euclid(86400);
    let time = (((rem / 3600) as u16) << 11) | ((((rem % 3600) / 60) as u16) << 5) | (((rem % 60) / 2) as u16);
    let year = if y < 1980 { 1980 } else { y.min(2107) as u32 };
    let date = (((year - 1980) as u16) << 9) | ((m as u16) << 5) | (d as u16);
    (time, date)
}

fn dos_days(days_since_unix: i64) -> i64 {
    days_since_unix
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m as u32, d as u32)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustodyFileEntry {
    pub artifact_id: String,
    pub path: String,
    pub source_path: Option<String>,
    pub size: u64,
    pub compressed_size: u64,
    pub sha256: Option<String>,
    pub crc32: u32,
    pub method: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClosureInfo {
    pub expected: u64,
    pub actual: u64,
    pub missing: Vec<String>,
    pub extra: Vec<String>,
    pub duplicate: Vec<String>,
    pub verified: bool,
    pub verified_utc: String,
    pub verifier_version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustodyInfo {
    pub schema_version: String,
    pub run_id: String,
    pub tool_version: String,
    pub profile: String,
    pub host: String,
    pub created_utc: String,
    pub archive_name: String,
    pub archive_sha256: Option<String>,
    pub archive_size: u64,
    pub zip64: bool,
    pub entries: Vec<CustodyFileEntry>,
    pub closure: ClosureInfo,
    pub manifest_root_sha256: Option<String>,
    pub evidence_root_sha256: Option<String>,
    pub warnings: Vec<String>,
}

struct CentralEntry {
    name: String,
    method: u16,
    crc32: u32,
    comp_size: u64,
    uncomp_size: u64,
    local_offset: u64,
    mtime: i64,
}

pub fn default_custody_sidecar(zip_path: &Path) -> PathBuf {
    let mut s = zip_path.as_os_str().to_owned();
    if zip_path.extension().map(|e| e == "zip").unwrap_or(false) {
        let stem = zip_path.file_stem().unwrap_or_default().to_os_string();
        return zip_path.with_file_name(format!("{}.custody.json", stem.to_string_lossy()));
    }
    s.push(".custody.json");
    PathBuf::from(s)
}

fn should_store(rel: &str) -> bool {
    let low = rel.to_ascii_lowercase();
    const EXTS: [&str; 14] = [".gz", ".xz", ".zst", ".zip", ".jpg", ".jpeg", ".png", ".gif", ".webp", ".mp4", ".mp3", ".evtx", ".etl", ".7z"];
    EXTS.iter().any(|e| low.ends_with(e))
}

pub fn pack_evidence(
    evidence_dir: &Path,
    zip_path: &Path,
    records: &mut Vec<ArtifactRecord>,
    run_id: &str,
    tool_version: &str,
    profile: &str,
    host: &str,
) -> Result<CustodyInfo> {
    let tmp_zip = PathBuf::from(format!("{}.partial", zip_path.display()));
    let f = OpenOptions::new().create(true).truncate(true).read(true).write(true).open(&tmp_zip)?;
    let mut w = BufWriter::with_capacity(256 * 1024, f);

    let mut centrals: Vec<CentralEntry> = Vec::new();
    let mut custody_entries: Vec<CustodyFileEntry> = Vec::new();

    for rec in records.iter_mut() {
        rec.in_archive = false;
        rec.zip_entry = None;
        if !rec.is_evidence_payload() {
            continue;
        }
        let rel = &rec.path;
        let full = safe_join_under(evidence_dir, rel)
            .ok_or_else(|| CollectError::new("ARCHIVE_ERROR", "ARCHIVE", format!("unsafe rel path: {rel}")))?;
        if !full.is_file() {
            continue;
        }
        let name_bytes = rel.as_bytes().to_vec();
        let (dos_time, dos_date) = dos_datetime(rec.source_mtime_ns.map(|ns| ns / 1_000_000_000).unwrap_or_else(now_unix_secs));
        let local_offset = w.stream_position()?;
        let method = if should_store(rel) { METHOD_STORE } else { METHOD_DEFLATE };

        w.write_all(&SIG_LOCAL.to_le_bytes())?;
        w.write_all(&45u16.to_le_bytes())?;
        w.write_all(&(FLAG_UTF8 | FLAG_DD).to_le_bytes())?;
        w.write_all(&method.to_le_bytes())?;
        w.write_all(&dos_time.to_le_bytes())?;
        w.write_all(&dos_date.to_le_bytes())?;
        w.write_all(&0u32.to_le_bytes())?;
        w.write_all(&0xffff_ffffu32.to_le_bytes())?;
        w.write_all(&0xffff_ffffu32.to_le_bytes())?;
        w.write_all(&(name_bytes.len() as u16).to_le_bytes())?;
        w.write_all(&20u16.to_le_bytes())?;
        w.write_all(&name_bytes)?;
        w.write_all(&0x0001u16.to_le_bytes())?;
        w.write_all(&16u16.to_le_bytes())?;
        w.write_all(&0u64.to_le_bytes())?;
        w.write_all(&0u64.to_le_bytes())?;

        let mut crc = Crc32::new();
        let mut uncomp: u64 = 0;
        let comp: u64;

        if method == METHOD_STORE {
            let mut input = File::open(&full)?;
            let mut buf = [0u8; 65536];
            loop {
                let n = input.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                crc.update(&buf[..n]);
                uncomp += n as u64;
                w.write_all(&buf[..n])?;
            }
            comp = uncomp;
        } else {
            let mut counting = WriteCounter::new(&mut w);
            {
                let mut enc = DeflateEncoder::new(&mut counting, Compression::new(6));
                let mut input = File::open(&full)?;
                let mut buf = [0u8; 65536];
                loop {
                    let n = input.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    crc.update(&buf[..n]);
                    uncomp += n as u64;
                    enc.write_all(&buf[..n])?;
                }
                enc.finish()?;
            }
            comp = counting.written;
        }

        let crc_val = crc.finalize();
        w.write_all(&SIG_DD.to_le_bytes())?;
        w.write_all(&crc_val.to_le_bytes())?;
        w.write_all(&comp.to_le_bytes())?;
        w.write_all(&uncomp.to_le_bytes())?;

        let end_pos = w.stream_position()?;
        let f_inner = w.get_mut();
        f_inner.seek(SeekFrom::Start(local_offset + 14))?;
        f_inner.write_all(&crc_val.to_le_bytes())?;
        f_inner.write_all(&0xffff_ffffu32.to_le_bytes())?;
        f_inner.write_all(&0xffff_ffffu32.to_le_bytes())?;
        f_inner.seek(SeekFrom::Start(local_offset + 30 + name_bytes.len() as u64 + 4))?;
        f_inner.write_all(&uncomp.to_le_bytes())?;
        f_inner.write_all(&comp.to_le_bytes())?;
        f_inner.seek(SeekFrom::Start(end_pos))?;

        centrals.push(CentralEntry {
            name: rel.clone(),
            method,
            crc32: crc_val,
            comp_size: comp,
            uncomp_size: uncomp,
            local_offset,
            mtime: rec.source_mtime_ns.map(|ns| ns / 1_000_000_000).unwrap_or_else(now_unix_secs),
        });
        custody_entries.push(CustodyFileEntry {
            artifact_id: rec.artifact_id.clone(),
            path: rel.clone(),
            source_path: rec.source_path.clone(),
            size: uncomp,
            compressed_size: comp,
            sha256: rec.sha256.clone(),
            crc32: crc_val,
            method,
        });
        rec.in_archive = true;
        rec.zip_entry = Some(rel.clone());
    }

    let cd_offset = w.stream_position()?;
    for c in &centrals {
        let nb = c.name.as_bytes();
        let (dt, dd) = dos_datetime(c.mtime);
        w.write_all(&SIG_CENTRAL.to_le_bytes())?;
        w.write_all(&45u16.to_le_bytes())?;
        w.write_all(&45u16.to_le_bytes())?;
        w.write_all(&(FLAG_UTF8 | FLAG_DD).to_le_bytes())?;
        w.write_all(&c.method.to_le_bytes())?;
        w.write_all(&dt.to_le_bytes())?;
        w.write_all(&dd.to_le_bytes())?;
        w.write_all(&c.crc32.to_le_bytes())?;
        w.write_all(&0xffff_ffffu32.to_le_bytes())?;
        w.write_all(&0xffff_ffffu32.to_le_bytes())?;
        w.write_all(&(nb.len() as u16).to_le_bytes())?;
        w.write_all(&28u16.to_le_bytes())?;
        w.write_all(&0u16.to_le_bytes())?;
        w.write_all(&0u16.to_le_bytes())?;
        w.write_all(&0u16.to_le_bytes())?;
        w.write_all(&0u32.to_le_bytes())?;
        w.write_all(&0xffff_ffffu32.to_le_bytes())?;
        w.write_all(nb)?;
        w.write_all(&0x0001u16.to_le_bytes())?;
        w.write_all(&24u16.to_le_bytes())?;
        w.write_all(&c.uncomp_size.to_le_bytes())?;
        w.write_all(&c.comp_size.to_le_bytes())?;
        w.write_all(&c.local_offset.to_le_bytes())?;
    }
    let cd_size = w.stream_position()? - cd_offset;

    let zip64_offset = w.stream_position()?;
    w.write_all(&SIG_ZIP64_EOCD.to_le_bytes())?;
    w.write_all(&44u64.to_le_bytes())?;
    w.write_all(&45u16.to_le_bytes())?;
    w.write_all(&45u16.to_le_bytes())?;
    w.write_all(&0u32.to_le_bytes())?;
    w.write_all(&0u32.to_le_bytes())?;
    w.write_all(&(centrals.len() as u64).to_le_bytes())?;
    w.write_all(&(centrals.len() as u64).to_le_bytes())?;
    w.write_all(&cd_size.to_le_bytes())?;
    w.write_all(&cd_offset.to_le_bytes())?;

    w.write_all(&SIG_ZIP64_LOCATOR.to_le_bytes())?;
    w.write_all(&0u32.to_le_bytes())?;
    w.write_all(&zip64_offset.to_le_bytes())?;
    w.write_all(&1u32.to_le_bytes())?;

    w.write_all(&SIG_EOCD.to_le_bytes())?;
    w.write_all(&0u16.to_le_bytes())?;
    w.write_all(&0u16.to_le_bytes())?;
    w.write_all(&0xffffu16.to_le_bytes())?;
    w.write_all(&0xffffu16.to_le_bytes())?;
    w.write_all(&0xffff_ffffu32.to_le_bytes())?;
    w.write_all(&0xffff_ffffu32.to_le_bytes())?;
    w.write_all(&0u16.to_le_bytes())?;
    w.flush()?;
    w.get_ref().sync_all()?;
    drop(w);

    std::fs::rename(&tmp_zip, zip_path)?;

    let mut info = CustodyInfo {
        schema_version: "1.0".into(),
        run_id: run_id.to_string(),
        tool_version: tool_version.to_string(),
        profile: profile.to_string(),
        host: host.to_string(),
        created_utc: rfc3339_utc(now_unix_secs()),
        archive_name: zip_path.file_name().unwrap_or_default().to_string_lossy().into_owned(),
        archive_sha256: None,
        archive_size: std::fs::metadata(zip_path)?.len(),
        zip64: true,
        entries: custody_entries,
        closure: ClosureInfo {
            expected: 0,
            actual: 0,
            missing: Vec::new(),
            extra: Vec::new(),
            duplicate: Vec::new(),
            verified: false,
            verified_utc: rfc3339_utc(now_unix_secs()),
            verifier_version: tool_version.to_string(),
        },
        manifest_root_sha256: None,
        evidence_root_sha256: None,
        warnings: Vec::new(),
    };

    let sidecar = default_custody_sidecar(zip_path);
    write_json_pretty(&sidecar, &info)?;
    let fast = verify_zip(zip_path, false, None, None)?;
    info.closure = fast.closure;
    info.archive_sha256 = fast.archive_sha256.clone();
    write_json_pretty(&sidecar, &info)?;
    write_json_pretty(&evidence_dir.join("custody.json"), &info)?;

    Ok(info)
}

struct WriteCounter<'a, W: Write> {
    inner: &'a mut W,
    written: u64,
}

impl<'a, W: Write> WriteCounter<'a, W> {
    fn new(inner: &'a mut W) -> Self {
        Self { inner, written: 0 }
    }
}

impl<'a, W: Write> Write for WriteCounter<'a, W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.written += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

#[derive(Debug, Clone, Copy)]
struct ParsedEntry {
    method: u16,
    flags: u16,
    crc32: u32,
    comp_size: u64,
    uncomp_size: u64,
    local_offset: u64,
}

#[derive(Debug)]
pub struct VerifyReport {
    pub verified: bool,
    pub deep: bool,
    pub archive_sha256: Option<String>,
    pub closure: ClosureInfo,
    pub problems: Vec<String>,
}

pub fn verify_zip(
    zip_path: &Path,
    deep: bool,
    trusted_manifest_root: Option<&str>,
    expected_archive_sha256: Option<&str>,
) -> Result<VerifyReport> {
    let mut problems = Vec::new();
    let mut f = File::open(zip_path)?;
    let file_len = f.metadata()?.len();
    if file_len < 22 {
        return Err(CollectError::new("ARCHIVE_ERROR", "ARCHIVE", "file too small for zip"));
    }

    let eocd_pos = find_eocd(&mut f, file_len)?;
    f.seek(SeekFrom::Start(eocd_pos))?;
    let mut eocd = [0u8; 22];
    f.read_exact(&mut eocd)?;
    let disk_entries16 = u16::from_le_bytes([eocd[10], eocd[11]]);
    let cd_offset16 = u32::from_le_bytes(eocd[16..20].try_into().unwrap());

    let mut zip64_pos = None;
    if eocd_pos >= 20 {
        f.seek(SeekFrom::Start(eocd_pos - 20))?;
        let mut loc = [0u8; 20];
        f.read_exact(&mut loc)?;
        if u32::from_le_bytes(loc[0..4].try_into().unwrap()) == SIG_ZIP64_LOCATOR {
            zip64_pos = Some(u64::from_le_bytes(loc[8..16].try_into().unwrap()));
        }
    }
    let (total_entries, cd_offset, _cd_size) = if let Some(zp) = zip64_pos {
        f.seek(SeekFrom::Start(zp))?;
        let mut hdr = [0u8; 56];
        f.read_exact(&mut hdr)?;
        if u32::from_le_bytes(hdr[0..4].try_into().unwrap()) != SIG_ZIP64_EOCD {
            problems.push("bad zip64 eocd signature".into());
        }
        (
            u64::from_le_bytes(hdr[32..40].try_into().unwrap()),
            u64::from_le_bytes(hdr[48..56].try_into().unwrap()),
            u64::from_le_bytes(hdr[40..48].try_into().unwrap()),
        )
    } else {
        if disk_entries16 == 0xffff || cd_offset16 == 0xffff_ffff {
            problems.push("zip64 sentinel values present without zip64 EOCD locator".into());
        }
        (disk_entries16 as u64, cd_offset16 as u64, 0u64)
    };

    f.seek(SeekFrom::Start(cd_offset))?;
    let mut central_map: BTreeMap<String, ParsedEntry> = BTreeMap::new();
    let mut duplicate = Vec::new();
    for _ in 0..total_entries {
        let mut fixed = [0u8; 46];
        f.read_exact(&mut fixed)?;
        if u32::from_le_bytes(fixed[0..4].try_into().unwrap()) != SIG_CENTRAL {
            return Err(CollectError::new("ARCHIVE_ERROR", "ARCHIVE", "central directory signature mismatch"));
        }
        let flags = u16::from_le_bytes(fixed[8..10].try_into().unwrap());
        let method = u16::from_le_bytes(fixed[10..12].try_into().unwrap());
        let crc32 = u32::from_le_bytes(fixed[16..20].try_into().unwrap());
        let csize32 = u32::from_le_bytes(fixed[20..24].try_into().unwrap());
        let usize32 = u24_or_u32(&fixed[24..28]);
        let nlen = u16::from_le_bytes(fixed[28..30].try_into().unwrap()) as usize;
        let elen = u16::from_le_bytes(fixed[30..32].try_into().unwrap()) as usize;
        let clen = u16::from_le_bytes(fixed[32..34].try_into().unwrap()) as usize;
        let lho32 = u32::from_le_bytes(fixed[42..46].try_into().unwrap());
        let mut name_b = vec![0u8; nlen];
        f.read_exact(&mut name_b)?;
        let mut extra = vec![0u8; elen];
        f.read_exact(&mut extra)?;
        let mut comment = vec![0u8; clen];
        f.read_exact(&mut comment)?;

        let (mut uncomp, mut comp, mut lho) = (usize32 as u64, csize32 as u64, lho32 as u64);
        if usize32 == 0xffff_ffff || csize32 == 0xffff_ffff || lho32 == 0xffff_ffff {
            let mut p = 0;
            while p + 4 <= extra.len() {
                let tag = u16::from_le_bytes(extra[p..p + 2].try_into().unwrap());
                let sz = u16::from_le_bytes(extra[p + 2..p + 4].try_into().unwrap()) as usize;
                if p + 4 + sz > extra.len() {
                    break;
                }
                if tag == 0x0001 {
                    let mut q = p + 4;
                    let end = q + sz;
                    if usize32 == 0xffff_ffff && q + 8 <= end {
                        uncomp = u64::from_le_bytes(extra[q..q + 8].try_into().unwrap());
                        q += 8;
                    }
                    if csize32 == 0xffff_ffff && q + 8 <= end {
                        comp = u64::from_le_bytes(extra[q..q + 8].try_into().unwrap());
                        q += 8;
                    }
                    if lho32 == 0xffff_ffff && q + 8 <= end {
                        lho = u64::from_le_bytes(extra[q..q + 8].try_into().unwrap());
                    }
                    break;
                }
                p += 4 + sz;
            }
        }
        let name = String::from_utf8_lossy(&name_b).into_owned();
        let pe = ParsedEntry { method, flags, crc32, comp_size: comp, uncomp_size: uncomp, local_offset: lho };
        if central_map.insert(name.clone(), pe).is_some() {
            duplicate.push(name);
        }
    }

    let mut missing = Vec::new();
    let mut extra_entries = Vec::new();
    let mut manifest_paths = Vec::new();

    let sidecar_path = find_custody_sidecar(zip_path);
    let custody_opt: Option<CustodyInfo> = match &sidecar_path {
        Some(p) => {
            let txt = std::fs::read_to_string(p)?;
            match serde_json::from_str::<CustodyInfo>(&txt) {
                Ok(c) => Some(c),
                Err(e) => {
                    problems.push(format!("custody json parse failed: {e}"));
                    None
                }
            }
        }
        None => {
            problems.push("custody.json sidecar not found next to archive".into());
            None
        }
    };

    let (expected_paths, expected_hashes): (Vec<String>, HashMap<String, Option<String>>) = match &custody_opt {
        Some(c) => {
            if let Some(exp_sha) = expected_archive_sha256.or(c.archive_sha256.as_deref()) {
                let actual_sha = sha256_file(zip_path)?;
                if !exp_sha.eq_ignore_ascii_case(&actual_sha) {
                    problems.push(format!("archive SHA-256 mismatch: expected {exp_sha}, got {actual_sha}"));
                }
            }
            let paths: Vec<String> = c.entries.iter().map(|e| e.path.clone()).collect();
            let hashes: HashMap<String, Option<String>> = c.entries.iter().map(|e| (e.path.clone(), e.sha256.clone())).collect();
            (paths, hashes)
        }
        None => {
            (central_map.keys().filter(|k| k.as_str() != "custody.json").cloned().collect(), HashMap::new())
        }
    };

    let expected_set: std::collections::BTreeSet<String> = expected_paths.iter().cloned().collect();
    let actual_set: std::collections::BTreeSet<String> = central_map.keys().cloned().collect();
    for p in expected_set.difference(&actual_set) {
        missing.push(p.clone());
    }
    for p in actual_set.difference(&expected_set) {
        extra_entries.push(p.clone());
    }

    for (name, pe) in &central_map {
        if name == "custody.json" {
            continue;
        }
        if let Err(e) = verify_entry(&mut f, name, pe, &expected_hashes, deep) {
            problems.push(format!("{name}: {e}"));
        }
        manifest_paths.push(name.clone());
    }

    if let Some(mr) = trusted_manifest_root {
        let mut found_ok = false;
        if let Some((name, pe)) = central_map.get_key_value("manifest_root.json") {
            if let Ok(bytes) = read_entry_bytes(&mut f, name, pe, 16 * 1024 * 1024) {
                if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&bytes) {
                    if let Some(root) = v.get("evidence_root_sha256").and_then(|x| x.as_str()) {
                        if root == mr {
                            found_ok = true;
                        }
                    }
                }
            }
        }
        if !found_ok {
            problems.push("manifest_root.json missing or evidence_root_sha256 mismatch".into());
        }
    }

    let closure_ok = missing.is_empty()
        && extra_entries.is_empty()
        && duplicate.is_empty()
        && problems.is_empty();
    let verified = closure_ok;

    Ok(VerifyReport {
        verified,
        deep,
        archive_sha256: Some(sha256_file(zip_path)?),
        closure: ClosureInfo {
            expected: expected_paths.len() as u64,
            actual: manifest_paths.len() as u64,
            missing,
            extra: extra_entries,
            duplicate,
            verified: closure_ok,
            verified_utc: rfc3339_utc(now_unix_secs()),
            verifier_version: format!("linuxinfosc-{}", env!("CARGO_PKG_VERSION")),
        },
        problems,
    })
}

fn u24_or_u32(b: &[u8]) -> u32 {
    u32::from_le_bytes(b.try_into().unwrap())
}

fn find_eocd(f: &mut File, file_len: u64) -> Result<u64> {
    let back = file_len.min(66_000);
    f.seek(SeekFrom::Start(file_len - back))?;
    let mut tail = vec![0u8; back as usize];
    f.read_exact(&mut tail)?;
    let mut i = tail.len().saturating_sub(22);
    loop {
        if tail[i..].starts_with(&SIG_EOCD.to_le_bytes()) {
            let comment_len = u16::from_le_bytes([tail[i + 20], tail[i + 21]]) as usize;
            if i + 22 + comment_len == tail.len() {
                return Ok(file_len - back + i as u64);
            }
        }
        if i == 0 {
            break;
        }
        i -= 1;
    }
    Err(CollectError::new("ARCHIVE_ERROR", "ARCHIVE", "EOCD not found"))
}

fn find_custody_sidecar(zip_path: &Path) -> Option<PathBuf> {
    let p1 = default_custody_sidecar(zip_path);
    if p1.is_file() {
        return Some(p1);
    }
    let p2 = PathBuf::from(format!("{}.custody.json", zip_path.display()));
    if p2.is_file() {
        return Some(p2);
    }
    None
}

fn read_local_data_start(f: &mut File, e: &ParsedEntry) -> Result<u64> {
    f.seek(SeekFrom::Start(e.local_offset))?;
    let mut h = [0u8; 30];
    f.read_exact(&mut h)?;
    if u32::from_le_bytes(h[0..4].try_into().unwrap()) != SIG_LOCAL {
        return Err(CollectError::new("ARCHIVE_ERROR", "ARCHIVE", "local header signature mismatch"));
    }
    let nlen = u16::from_le_bytes(h[26..28].try_into().unwrap()) as u64;
    let elen = u16::from_le_bytes(h[28..30].try_into().unwrap()) as u64;
    Ok(e.local_offset + 30 + nlen + elen)
}

fn verify_entry(
    f: &mut File,
    name: &str,
    e: &ParsedEntry,
    expected_hashes: &HashMap<String, Option<String>>,
    deep: bool,
) -> Result<()> {
    f.seek(SeekFrom::Start(e.local_offset))?;
    let mut lh = [0u8; 30];
    f.read_exact(&mut lh)?;
    if u32::from_le_bytes(lh[0..4].try_into().unwrap()) != SIG_LOCAL {
        return Err(CollectError::new("ARCHIVE_ERROR", "ARCHIVE", "local header signature mismatch"));
    }
    let local_method = u16::from_le_bytes(lh[8..10].try_into().unwrap());
    let local_crc = u32::from_le_bytes(lh[14..18].try_into().unwrap());
    let nlen = u16::from_le_bytes(lh[26..28].try_into().unwrap()) as usize;
    let elen = u16::from_le_bytes(lh[28..30].try_into().unwrap()) as usize;
    let mut lname = vec![0u8; nlen];
    f.read_exact(&mut lname)?;
    let mut lextra = vec![0u8; elen];
    f.read_exact(&mut lextra)?;
    if lname != name.as_bytes() {
        return Err(CollectError::new("ARCHIVE_ERROR", "ARCHIVE", "local header filename differs from central directory"));
    }
    if local_method != e.method {
        return Err(CollectError::new("ARCHIVE_ERROR", "ARCHIVE", "local method differs from central directory"));
    }
    if local_crc != 0 && local_crc != e.crc32 {
        return Err(CollectError::new("ARCHIVE_ERROR", "ARCHIVE", "local header CRC differs from central directory"));
    }

    let start = e.local_offset + 30 + nlen as u64 + elen as u64;
    f.seek(SeekFrom::Start(start))?;
    if deep {
        let mut limited = (&mut *f).take(e.comp_size);
        let mut crc = Crc32::new();
        let mut sha = linuxinfosc_core::hash::HashKind::sha256();
        let mut total_out = 0u64;
        let mut buf = [0u8; 65536];
        if e.method == METHOD_STORE {
            while total_out < e.uncomp_size {
                let want = ((e.uncomp_size - total_out).min(65536)) as usize;
                let n = limited.read(&mut buf[..want])?;
                if n == 0 {
                    return Err(CollectError::new("ARCHIVE_ERROR", "ARCHIVE", "unexpected EOF in store entry"));
                }
                crc.update(&buf[..n]);
                sha.update(&buf[..n]);
                total_out += n as u64;
            }
        } else if e.method == METHOD_DEFLATE {
            let mut dec = DeflateDecoder::new(&mut limited);
            loop {
                let n = dec.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                crc.update(&buf[..n]);
                sha.update(&buf[..n]);
                total_out += n as u64;
            }
        } else {
            return Err(CollectError::new("ARCHIVE_ERROR", "ARCHIVE", format!("unsupported method {}", e.method)));
        }
        if total_out != e.uncomp_size {
            return Err(CollectError::new("ARCHIVE_ERROR", "ARCHIVE", format!("uncompressed size mismatch: {} vs {}", total_out, e.uncomp_size)));
        }
        if crc.finalize() != e.crc32 {
            return Err(CollectError::new("ARCHIVE_ERROR", "ARCHIVE", "CRC32 mismatch in deep verify"));
        }
        let actual_sha = sha.finalize_hex();
        if let Some(Some(exp)) = expected_hashes.get(name) {
            if !exp.eq_ignore_ascii_case(&actual_sha) {
                return Err(CollectError::new("ARCHIVE_ERROR", "ARCHIVE", format!("SHA256 mismatch: expected {exp}, got {actual_sha}")));
            }
        }
    } else {
        if e.flags & FLAG_DD != 0 {
            let mut buf = [0u8; 65536];
            let mut left = e.comp_size;
            while left > 0 {
                let want = left.min(buf.len() as u64) as usize;
                let n = f.read(&mut buf[..want])?;
                if n == 0 {
                    return Err(CollectError::new("ARCHIVE_ERROR", "ARCHIVE", "entry data truncated"));
                }
                left -= n as u64;
            }
            let mut dd = [0u8; 24];
            f.read_exact(&mut dd)?;
            if u32::from_le_bytes(dd[0..4].try_into().unwrap()) == SIG_DD {
                let dd_crc = u32::from_le_bytes(dd[4..8].try_into().unwrap());
                if dd_crc != e.crc32 {
                    return Err(CollectError::new("ARCHIVE_ERROR", "ARCHIVE", "data descriptor CRC differs from central directory"));
                }
            }
        }
    }
    Ok(())
}

fn read_entry_bytes(f: &mut File, _name: &str, e: &ParsedEntry, max: u64) -> Result<Vec<u8>> {
    let start = read_local_data_start(f, e)?;
    if e.uncomp_size > max {
        return Err(CollectError::new("SIZE_CAP", "ARCHIVE", "entry exceeds read cap"));
    }
    f.seek(SeekFrom::Start(start))?;
    let mut out = Vec::with_capacity(e.uncomp_size as usize);
    match e.method {
        METHOD_STORE => {
            let mut limited = f.take(e.comp_size);
            limited.read_to_end(&mut out)?;
        }
        METHOD_DEFLATE => {
            let dec = DeflateDecoder::new(f.take(e.comp_size));
            dec.take(max).read_to_end(&mut out)?;
        }
        _ => return Err(CollectError::new("ARCHIVE_ERROR", "ARCHIVE", "unsupported method")),
    }
    Ok(out)
}

#[allow(dead_code)]
fn unused_status_ref(_s: ArtifactStatus) {}

#[cfg(test)]
mod tests {
    use super::*;
    use linuxinfosc_core::hash::sha256_hex;
    use linuxinfosc_report::ArtifactStatus;

    #[test]
    fn zip_roundtrip_and_deep_verify_and_corruption() {
        let base = std::env::temp_dir().join(format!("lisc-zip-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let evd = base.join("evd");
        std::fs::create_dir_all(evd.join("sub")).unwrap();
        std::fs::write(evd.join("a.txt"), b"hello world\n".repeat(500)).unwrap();
        std::fs::write(evd.join("sub").join("b.bin"), (0..100000u32).map(|i| (i % 251) as u8).collect::<Vec<u8>>()).unwrap();

        let mut records = Vec::new();
        for rel in ["a.txt", "sub/b.bin"] {
            let mut r = ArtifactRecord::status_only("test", ArtifactStatus::Collected, None, None);
            r.path = rel.to_string();
            r.source_path = Some(format!("/{rel}"));
            r.sha256 = Some(sha256_hex(&std::fs::read(evd.join(rel)).unwrap()));
            r.hash_status = "computed".into();
            r.source_mtime_ns = Some(1_700_000_000 * 1_000_000_000);
            records.push(r);
        }
        let zip_path = base.join("Forensic_test.zip");
        let custody = pack_evidence(&evd, &zip_path, &mut records, "run1", "0.1.0", "strict", "host").unwrap();
        assert!(custody.closure.verified, "closure must verify: {:?}", custody.closure);
        assert!(records.iter().all(|r| r.in_archive));

        let v1 = verify_zip(&zip_path, false, None, None).unwrap();
        assert!(v1.verified, "fast verify: {:?} custody={:?}", v1.problems, custody.closure);
        let v2 = verify_zip(&zip_path, true, None, None).unwrap();
        assert!(v2.verified, "deep verify: {:?}", v2.problems);

        let data = std::fs::read(&zip_path).unwrap();
        let sidecar = default_custody_sidecar(&zip_path);
        std::fs::copy(&sidecar, base.join("saved_custody.json")).unwrap();
        let mut corrupted = data.clone();
        let mid = 200usize.min(data.len() - 1);
        corrupted[mid] ^= 0xff;
        let bad_zip = base.join("bad.zip");
        std::fs::write(&bad_zip, &corrupted).unwrap();
        std::fs::copy(&sidecar, default_custody_sidecar(&bad_zip)).unwrap();
        let vb = verify_zip(&bad_zip, true, None, None).unwrap();
        assert!(!vb.verified, "corrupted archive must fail verification");

        let _ = std::fs::remove_dir_all(&base);
    }
}
