use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use linuxinfosc_core::hash::{sha256_file, sha256_hex};
use linuxinfosc_core::time::{format_tz_offset, now_unix_secs, rfc3339_utc, rfc3339_utc_ns, win_collection_started_fmt, local_fmt};
use linuxinfosc_core::{CollectError, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactStatus {
    Collected,
    Partial,
    Skipped,
    Failed,
    NotApplicable,
    InventoryOnly,
}

impl ArtifactStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Collected => "collected",
            Self::Partial => "partial",
            Self::Skipped => "skipped",
            Self::Failed => "failed",
            Self::NotApplicable => "not_applicable",
            Self::InventoryOnly => "inventory_only",
        }
    }

    pub fn is_evidence(&self) -> bool {
        matches!(self, Self::Collected | Self::Partial)
    }
}

impl ArtifactRecord {
    pub fn is_evidence_payload(&self) -> bool {
        self.status.is_evidence() && !self.path.is_empty() && self.collector != "package"
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactRecord {
    pub artifact_id: String,
    pub collector: String,
    pub path: String,
    pub source_path: Option<String>,
    pub status: ArtifactStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skip_reason: Option<String>,
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    pub hash_status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_mtime_ns: Option<i64>,
    pub source_changed: bool,
    pub in_archive: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zip_entry: Option<String>,
    pub contains_secrets: bool,
    pub contains_pii: bool,
    pub untrusted_tool_source: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

impl ArtifactRecord {
    pub fn status_only(collector: &str, status: ArtifactStatus, skip_reason: Option<&str>, note: Option<&str>) -> Self {
        Self {
            artifact_id: format!("status-{collector}"),
            collector: collector.to_string(),
            path: String::new(),
            source_path: None,
            status,
            skip_reason: skip_reason.map(|s| s.to_string()),
            size: 0,
            source_size: None,
            sha256: None,
            hash_status: "not_computed".to_string(),
            source_mtime_ns: None,
            source_changed: false,
            in_archive: false,
            zip_entry: None,
            contains_secrets: false,
            contains_pii: false,
            untrusted_tool_source: false,
            note: note.map(|s| s.to_string()),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErrorRecord {
    pub timestamp: String,
    pub severity: String,
    pub action: String,
    pub collector: String,
    pub category: String,
    pub reason_code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errno: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub syscall: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_path: Option<String>,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dedupe_key: Option<String>,
    pub count: u64,
    pub duration_ms: u64,
}

pub struct ErrorBus {
    inner: Mutex<Vec<ErrorRecord>>,
}

impl Default for ErrorBus {
    fn default() -> Self {
        Self::new()
    }
}

impl ErrorBus {
    pub fn new() -> Self {
        Self { inner: Mutex::new(Vec::new()) }
    }

    pub fn push(&self, mut rec: ErrorRecord) {
        let mut list = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(key) = &rec.dedupe_key {
            if let Some(existing) = list.iter_mut().rev().find(|r| r.dedupe_key.as_ref() == Some(key)) {
                existing.count += 1;
                return;
            }
        }
        rec.count = rec.count.max(1);
        list.push(rec);
    }

    pub fn snapshot(&self) -> Vec<ErrorRecord> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn write_file(&self, path: &Path) -> Result<()> {
        let list = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = path.with_extension("jsonl.tmp");
        let mut w = BufWriter::new(File::create(&tmp)?);
        for r in list.iter() {
            serde_json::to_writer(&mut w, r)?;
            w.write_all(b"\n")?;
        }
        w.flush()?;
        drop(w);
        std::fs::rename(&tmp, path)?;
        Ok(())
    }
}

pub struct ManifestWriter {
    path: PathBuf,
    inner: Mutex<BufWriter<File>>,
}

impl ManifestWriter {
    pub fn create(dir: &Path) -> Result<Self> {
        let path = dir.join("manifest.jsonl");
        let f = File::create(&path)?;
        Ok(Self { path, inner: Mutex::new(BufWriter::with_capacity(64 * 1024, f)) })
    }

    pub fn append(&self, rec: &ArtifactRecord) -> Result<()> {
        let mut w = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        serde_json::to_writer(&mut *w, rec)?;
        w.write_all(b"\n")?;
        w.flush()?;
        Ok(())
    }

    pub fn finish(&self) -> Result<()> {
        let mut w = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        w.flush()?;
        Ok(())
    }

    pub fn rewrite_all(&self, records: &[ArtifactRecord]) -> Result<()> {
        self.finish()?;
        let tmp = self.path.with_extension("jsonl.rewrite");
        {
            let mut w = BufWriter::new(File::create(&tmp)?);
            for r in records {
                serde_json::to_writer(&mut w, r)?;
                w.write_all(b"\n")?;
            }
            w.flush()?;
            w.get_ref().sync_all()?;
        }
        std::fs::rename(&tmp, &self.path)?;
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CollectorSummary {
    pub status: String,
    pub collected: u64,
    pub partial: u64,
    pub skipped: u64,
    pub failed: u64,
    pub not_applicable: u64,
    pub error_count: u64,
    pub duration_ms: u64,
    pub timed_out: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RunCounts {
    pub collected: u64,
    pub partial: u64,
    pub skipped: u64,
    pub failed: u64,
    pub not_applicable: u64,
    pub inventory_only: u64,
}

impl RunCounts {
    pub fn from_records(records: &[ArtifactRecord]) -> Self {
        let mut c = Self::default();
        for r in records {
            match r.status {
                ArtifactStatus::Collected => c.collected += 1,
                ArtifactStatus::Partial => c.partial += 1,
                ArtifactStatus::Skipped => c.skipped += 1,
                ArtifactStatus::Failed => c.failed += 1,
                ArtifactStatus::NotApplicable => c.not_applicable += 1,
                ArtifactStatus::InventoryOnly => c.inventory_only += 1,
            }
        }
        c
    }

    pub fn has_failures_or_skips(&self) -> bool {
        self.failed > 0 || self.skipped > 0
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchiveSummary {
    pub enabled: bool,
    pub path: Option<String>,
    pub custody_path: Option<String>,
    pub verified: bool,
    pub skipped_reason: Option<String>,
    pub sha256: Option<String>,
    pub size: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SummaryJson {
    pub schema_version: String,
    pub tool: String,
    pub tool_version: String,
    pub run_id: String,
    pub profile: String,
    pub host: String,
    pub ip: String,
    pub pid: u32,
    pub uid: u32,
    pub gid: u32,
    pub hostname: String,
    pub started_utc: String,
    pub ended_utc: String,
    pub started_local: String,
    pub timezone: String,
    pub tz_offset: String,
    pub elapsed_ms: u64,
    pub boot_id: Option<String>,
    pub is_container: bool,
    pub root_or_privileged: bool,
    pub os_release: String,
    pub kernel_release: String,
    pub arch: String,
    pub exit_code: i32,
    pub exit_reason: Option<String>,
    pub aborted: bool,
    pub disk_low_stopped: bool,
    pub counts: RunCounts,
    pub collectors: BTreeMap<String, CollectorSummary>,
    pub hash_mode: String,
    pub integrity: SummaryIntegrity,
    pub archive: ArchiveSummary,
    pub top_errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SummaryIntegrity {
    pub manifest_sha256: Option<String>,
    pub errors_sha256: Option<String>,
    pub collection_log_sha256: Option<String>,
    pub evidence_root_sha256: Option<String>,
}

pub struct CollectionLog {
    inner: Mutex<BufWriter<File>>,
}

impl CollectionLog {
    pub fn create(dir: &Path) -> Result<Self> {
        let f = OpenOptions::new().create(true).append(true).open(dir.join("collection.log"))?;
        Ok(Self { inner: Mutex::new(BufWriter::with_capacity(64 * 1024, f)) })
    }

    pub fn line(&self, msg: &str) {
        let mut w = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let ts = rfc3339_utc(now_unix_secs());
        let _ = writeln!(w, "{ts} {msg}");
        let _ = w.flush();
    }

    pub fn flush(&self) {
        let mut w = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let _ = w.flush();
    }
}

pub struct FootprintLog {
    inner: Mutex<BufWriter<File>>,
}

impl FootprintLog {
    pub fn create(dir: &Path, ver: &str, host: &str, ip: &str) -> Result<Self> {
        let f = File::create(dir.join("_COLLECT_FOOTPRINT.txt"))?;
        let mut w = BufWriter::new(f);
        writeln!(w, "LinuxInfoSC Collector Footprint v{ver} - 采集端执行命令/原生动作自报告")?;
        writeln!(w, "Format: YYYY-MM-DD HH:MM:SS [TAB] CommandLine")?;
        writeln!(w, "Host={host} IP={ip}")?;
        w.flush()?;
        Ok(Self { inner: Mutex::new(w) })
    }

    pub fn native(&self, action: &str, offset_secs: i64) {
        let mut w = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let ts = local_fmt(now_unix_secs(), offset_secs);
        let _ = writeln!(w, "{ts}\t[NATIVE] {action}");
        let _ = w.flush();
    }

    pub fn command(&self, cmdline: &str, offset_secs: i64) {
        let mut w = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let ts = local_fmt(now_unix_secs(), offset_secs);
        let _ = writeln!(w, "{ts}\t{cmdline}");
        let _ = w.flush();
    }

    pub fn flush(&self) {
        let mut w = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let _ = w.flush();
    }
}

#[derive(Debug, Clone)]
pub struct RunMeta {
    pub host: String,
    pub ip: String,
    pub hostname: String,
    pub started_epoch: i64,
    pub ended_epoch: i64,
    pub started_utc: String,
    pub timezone: String,
    pub tz_offset_sec: i64,
    pub uid: u32,
    pub gid: u32,
    pub caps_eff: String,
    pub selinux_mode: String,
    pub is_container: bool,
    pub boot_id: Option<String>,
    pub non_root: bool,
}

pub fn compute_evidence_root(records: &[ArtifactRecord]) -> String {
    let mut lines: Vec<String> = records
        .iter()
        .filter_map(|r| {
            if r.is_evidence_payload() {
                r.sha256.as_ref().map(|h| format!("{h}  {}\n", r.path))
            } else {
                None
            }
        })
        .collect();
    lines.sort();
    sha256_hex(lines.concat().as_bytes())
}

pub fn write_summary_and_integrity(dir: &Path, summary: &mut SummaryJson, records: &[ArtifactRecord]) -> Result<()> {
    let mf_path = dir.join("manifest.jsonl");
    if mf_path.exists() {
        summary.integrity.manifest_sha256 = sha256_file(&mf_path).ok();
    }
    let err_path = dir.join("errors.jsonl");
    if err_path.exists() {
        summary.integrity.errors_sha256 = sha256_file(&err_path).ok();
    }
    CollectionLog::create(dir)?.flush();
    let log_path = dir.join("collection.log");
    if log_path.exists() {
        summary.integrity.collection_log_sha256 = sha256_file(&log_path).ok();
    }
    summary.integrity.evidence_root_sha256 = Some(compute_evidence_root(records));

    let tmp = dir.join("summary.json.tmp");
    {
        let f = File::create(&tmp)?;
        let mut w = BufWriter::new(f);
        serde_json::to_writer_pretty(&mut w, summary)?;
        w.write_all(b"\n")?;
        w.flush()?;
        w.get_ref().sync_all()?;
    }
    std::fs::rename(&tmp, dir.join("summary.json"))?;
    std::fs::write(dir.join("summary.txt"), render_summary_txt(summary))?;

    let root_info = serde_json::json!({
        "manifest_sha256": summary.integrity.manifest_sha256,
        "errors_sha256": summary.integrity.errors_sha256,
        "collection_log_sha256": summary.integrity.collection_log_sha256,
        "evidence_root_sha256": summary.integrity.evidence_root_sha256,
    });
    std::fs::write(dir.join("manifest_root.json"), serde_json::to_vec_pretty(&root_info)?)?;
    Ok(())
}

fn render_summary_txt(s: &SummaryJson) -> String {
    let mut out = String::new();
    out.push_str(&format!("LinuxInfoSC Summary v{}\n", s.tool_version));
    out.push_str(&format!("RunId={}\nProfile={}\nHost={}\nIP={}\n", s.run_id, s.profile, s.host, s.ip));
    out.push_str(&format!("StartedUTC={}\nEndedUTC={}\nTimezone={} ({})\n", s.started_utc, s.ended_utc, s.timezone, s.tz_offset));
    out.push_str(&format!("ExitCode={}\nExitReason={}\n", s.exit_code, s.exit_reason.as_deref().unwrap_or("")));
    out.push_str(&format!(
        "Collected={} Partial={} Skipped={} Failed={} NotApplicable={} InventoryOnly={}\n",
        s.counts.collected, s.counts.partial, s.counts.skipped, s.counts.failed, s.counts.not_applicable, s.counts.inventory_only
    ));
    out.push_str(&format!("HashMode={}\nEvidenceRootSHA256={}\n", s.hash_mode, s.integrity.evidence_root_sha256.as_deref().unwrap_or("")));
    out.push_str(&format!(
        "ArchiveEnabled={} ArchiveVerified={} ArchivePath={}\n",
        s.archive.enabled,
        s.archive.verified,
        s.archive.path.as_deref().unwrap_or("")
    ));
    out.push_str("Collectors:\n");
    for (id, c) in &s.collectors {
        out.push_str(&format!(
            "  {id}: status={} collected={} partial={} skipped={} failed={} na={} errors={} ms={} timed_out={}\n",
            c.status, c.collected, c.partial, c.skipped, c.failed, c.not_applicable, c.error_count, c.duration_ms, c.timed_out
        ));
    }
    out
}

pub fn write_compat_files(
    dir: &Path,
    meta: &RunMeta,
    records: &[ArtifactRecord],
    errors: &[ErrorRecord],
    symlinks: &[(String, String)],
    hash_strict: bool,
) -> Result<()> {
    write_hash_manifest(dir, meta, records, hash_strict)?;
    write_collection_time(dir, meta)?;
    write_compat_errors(dir, meta, errors)?;
    write_symlinks_file(dir, symlinks, records)?;
    Ok(())
}

fn write_hash_manifest(dir: &Path, meta: &RunMeta, records: &[ArtifactRecord], hash_strict: bool) -> Result<()> {
    let path = dir.join("_HASH_MANIFEST.txt");
    let base = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    {
        let f = File::create(&path)?;
        let mut w = BufWriter::new(f);
        writeln!(w, "LinuxInfoSC Forensic Collection - SHA256 Manifest")?;
        writeln!(w, "Host={} IP={} Generated={}", meta.host, meta.ip, local_fmt(meta.ended_epoch, meta.tz_offset_sec))?;
        let mode = if hash_strict { "HASH_ALL" } else { "HASH_COMPUTED_ONLY" };
        writeln!(w, "Mode={mode}")?;
        let unhashed = records
            .iter()
            .filter(|r| r.status.is_evidence() && !r.path.is_empty() && r.sha256.is_none())
            .count();
        writeln!(w, "UnhashedArtifactCount={unhashed} (deferred or non-evidence not listed)")?;
        writeln!(w, "# Root hash = SHA256 of all bytes in this file BEFORE the separator line preceding MANIFEST_ROOT_SHA256")?;
        writeln!(w, "================================================")?;
        for r in records {
            if !r.is_evidence_payload() {
                continue;
            }
            if let Some(h) = &r.sha256 {
                let p = base.join(Path::new(&r.path));
                let abs = p.to_string_lossy().replace('/', "\\");
                let abs_str = p.to_string_lossy().to_string();
                let chosen = if cfg!(target_os = "windows") { abs } else { abs_str };
                writeln!(w, "{h}  {chosen}")?;
            }
        }
        w.flush()?;
    }
    let root = sha256_file(&path)?;
    let mut f = OpenOptions::new().append(true).open(&path)?;
    writeln!(f, "================================================")?;
    writeln!(f, "MANIFEST_ROOT_SHA256={root}")?;
    f.flush()?;
    Ok(())
}

fn write_collection_time(dir: &Path, meta: &RunMeta) -> Result<()> {
    let mut s = String::new();
    s.push_str(&format!("LinuxInfoSC Collection Started: {}\n", win_collection_started_fmt(meta.started_epoch, meta.tz_offset_sec)));
    s.push_str(&format!("Collection Ended: {}\n", win_collection_started_fmt(meta.ended_epoch, meta.tz_offset_sec)));
    s.push_str(&format!("Timezone={}\n", meta.timezone));
    s.push_str(&format!("TzOffset={}\n", format_tz_offset(meta.tz_offset_sec)));
    s.push_str(&format!("Host={} IP={} UID={} GID={}\n", meta.hostname, meta.ip, meta.uid, meta.gid));
    s.push_str(&format!("CapsEff={} SELinux={}\n", meta.caps_eff, meta.selinux_mode));
    s.push_str(&format!("BootID={}\n", meta.boot_id.as_deref().unwrap_or("")));
    s.push_str(&format!("ContainerContext={}\n", meta.is_container));
    if meta.non_root {
        s.push_str("非 root 采集,覆盖受限(详见 _COLLECT_ERRORS.log 与 errors.jsonl 中 MISS/FAIL 记录)\n");
    }
    std::fs::write(dir.join("_COLLECTION_TIME.txt"), s)?;
    Ok(())
}

fn write_compat_errors(dir: &Path, meta: &RunMeta, errors: &[ErrorRecord]) -> Result<()> {
    let mut s = String::new();
    s.push_str("LinuxInfoSC Forensic Collection - Failed Commands Log\n");
    s.push_str(&format!("Host={} IP={} Generated={}\n", meta.host, meta.ip, local_fmt(meta.ended_epoch, meta.tz_offset_sec)));
    s.push_str("============================================================\n");
    for e in errors {
        let dt = e.timestamp.get(0..19).unwrap_or(&e.timestamp).replace('T', " ");
        let line = match e.action.as_str() {
            "failed" => format!("[{dt}] FAIL (exit={}) {}: {}\n", e.errno.unwrap_or(-1), e.collector, e.message),
            "miss" => format!("[{dt}] MISS {}: {}\n", e.collector, e.message),
            _ => format!("[{dt}] NOTE {}: {}\n", e.collector, e.message),
        };
        s.push_str(&line);
    }
    std::fs::write(dir.join("_COLLECT_ERRORS.log"), s)?;
    Ok(())
}

fn write_symlinks_file(dir: &Path, symlinks: &[(String, String)], records: &[ArtifactRecord]) -> Result<()> {
    let mut merged: Vec<(String, String)> = symlinks.to_vec();
    merged.sort();
    merged.dedup();
    let mut s = String::new();
    s.push_str(&format!("# 符号链接(type l)清单 link -> target (共 {} 条; 链接关系同时见 inventory index)\n", merged.len()));
    for (l, t) in &merged {
        s.push_str(&format!("{l} -> {t}\n"));
    }
    let _ = records;
    std::fs::write(dir.join("_SYMLINKS.txt"), s)?;
    Ok(())
}

pub fn write_readable_views(dir: &Path, sections: &[(String, String)]) -> Result<()> {
    let rd = dir.join("readable");
    std::fs::create_dir_all(&rd)?;
    for (name, body) in sections {
        let clean = linuxinfosc_core::path::sanitize_name(name, 80);
        std::fs::write(rd.join(clean), body)?;
    }
    Ok(())
}

pub fn json_error(reason: &str, category: &str, action: &str, severity: &str, collector: &str, msg: String) -> ErrorRecord {
    ErrorRecord {
        timestamp: rfc3339_utc_ns(linuxinfosc_core::time::now_unix_ns()),
        severity: severity.to_string(),
        action: action.to_string(),
        collector: collector.to_string(),
        category: category.to_string(),
        reason_code: reason.to_string(),
        errno: None,
        syscall: None,
        source_path: None,
        message: msg,
        dedupe_key: None,
        count: 1,
        duration_ms: 0,
    }
}

pub fn write_json_pretty<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let tmp = path.with_extension("tmp");
    {
        let f = File::create(&tmp).map_err(|e| CollectError::io("create json", &e))?;
        let mut w = BufWriter::new(f);
        serde_json::to_writer_pretty(&mut w, value)?;
        w.write_all(b"\n")?;
        w.flush()?;
    }
    std::fs::rename(&tmp, path).map_err(|e| CollectError::io("rename json", &e))?;
    Ok(())
}

pub fn read_jsonl<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<Vec<T>> {
    let data = std::fs::read_to_string(path)?;
    let mut out = Vec::new();
    for (i, line) in data.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let v: T = serde_json::from_str(line)
            .map_err(|e| CollectError::new("SCHEMA", "SCHEMA", format!("{} line {}: {e}", path.display(), i + 1)))?;
        out.push(v);
    }
    Ok(out)
}

pub fn status_counts_summary(id: &str, records: &[ArtifactRecord], errors: usize, duration_ms: u64, timed_out: bool) -> CollectorSummary {
    let own: Vec<&ArtifactRecord> = records.iter().filter(|r| r.collector == id).collect();
    let mut s = CollectorSummary {
        status: "AVAILABLE".to_string(),
        collected: 0,
        partial: 0,
        skipped: 0,
        failed: 0,
        not_applicable: 0,
        error_count: errors as u64,
        duration_ms,
        timed_out,
    };
    for r in own {
        match r.status {
            ArtifactStatus::Collected => s.collected += 1,
            ArtifactStatus::Partial => s.partial += 1,
            ArtifactStatus::Skipped => s.skipped += 1,
            ArtifactStatus::Failed => s.failed += 1,
            ArtifactStatus::NotApplicable => s.not_applicable += 1,
            ArtifactStatus::InventoryOnly => {}
        }
    }
    if s.failed > 0 || timed_out {
        s.status = "DEGRADED".to_string();
    } else if s.collected == 0 && s.partial == 0 && s.not_applicable > 0 {
        s.status = "NOT_APPLICABLE".to_string();
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compat_root_hash_and_fail_count() {
        let base = std::env::temp_dir().join(format!("lisc-report-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        std::fs::write(base.join("a.txt"), b"hello").unwrap();

        let meta = RunMeta {
            host: "h".into(), ip: "1.2.3.4".into(), hostname: "h".into(),
            started_epoch: 0, ended_epoch: 60, started_utc: rfc3339_utc(0),
            timezone: "UTC".into(), tz_offset_sec: 0, uid: 0, gid: 0,
            caps_eff: "0".into(), selinux_mode: "disabled".into(), is_container: false,
            boot_id: None, non_root: true,
        };
        let mut rec = ArtifactRecord::status_only("c.test", ArtifactStatus::Collected, None, None);
        rec.path = "a.txt".into();
        rec.sha256 = Some(sha256_hex(b"hello"));
        rec.hash_status = "computed".into();
        let errs = vec![json_error("FILESYSTEM", "FILESYSTEM", "failed", "error", "c.test", "boom".into())];
        write_compat_files(&base, &meta, &[rec], &errs, &[], true).unwrap();

        let content = std::fs::read_to_string(base.join("_HASH_MANIFEST.txt")).unwrap();
        let sep = content.rfind("================================================").unwrap();
        let root_line = content[sep..].lines().nth(1).unwrap();
        assert_eq!(root_line, format!("MANIFEST_ROOT_SHA256={}", sha256_hex(content[..sep].as_bytes())));

        let err_txt = std::fs::read_to_string(base.join("_COLLECT_ERRORS.log")).unwrap();
        assert_eq!(err_txt.matches("] FAIL ").count(), 1);
        let time_txt = std::fs::read_to_string(base.join("_COLLECTION_TIME.txt")).unwrap();
        assert!(time_txt.contains("非 root 采集,覆盖受限"));

        let _ = std::fs::remove_dir_all(&base);
    }
}
