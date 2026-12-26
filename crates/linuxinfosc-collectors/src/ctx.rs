use std::collections::BTreeSet;
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use linuxinfosc_core::hash::{sha256_hex, HashKind};
use linuxinfosc_core::spec::{RunOpts, SensitivePolicy};
use linuxinfosc_core::time::now_unix_ns;
use linuxinfosc_core::{CancelToken, CollectError, Result};
use linuxinfosc_report::{json_error, ArtifactRecord, ArtifactStatus, ErrorRecord};
use serde::Serialize;

pub struct HashingWriter<'a> {
    pub w: &'a mut dyn Write,
    pub hasher: HashKind,
    pub written: u64,
}

impl<'a> Write for HashingWriter<'a> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.w.write(buf)?;
        self.hasher.update(&buf[..n]);
        self.written += n as u64;
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.w.flush()
    }
}

pub struct CollectorContext {
    pub id: String,
    pub opts: RunOpts,
    pub evidence_dir: PathBuf,
    pub records: Vec<ArtifactRecord>,
    pub errors: Vec<ErrorRecord>,
    pub symlinks: Vec<(String, String)>,
    pub readable: Vec<(String, String)>,
    pub cancel: CancelToken,
    pub stream_path: Option<PathBuf>,
    pub stream_file: Option<BufWriter<File>>,
    pub shared_log_bytes: Arc<AtomicU64>,
    pub shared_general_bytes: Arc<AtomicU64>,
    pub written_hashes: std::collections::BTreeMap<String, String>,
}

pub struct CopyStats {
    pub copied: u64,
    pub bytes: u64,
    pub failed: u64,
    pub budget_skipped: u64,
    pub missing_paths: u64,
}

impl CopyStats {
    pub fn new() -> Self {
        Self { copied: 0, bytes: 0, failed: 0, budget_skipped: 0, missing_paths: 0 }
    }
}

impl CollectorContext {
    pub fn new(id: &str, opts: RunOpts, evidence_dir: PathBuf, cancel: CancelToken) -> Self {
        Self {
            id: id.to_string(),
            opts,
            evidence_dir,
            records: Vec::new(),
            errors: Vec::new(),
            symlinks: Vec::new(),
            readable: Vec::new(),
            cancel,
            stream_path: None,
            stream_file: None,
            shared_log_bytes: Arc::new(AtomicU64::new(0)),
            shared_general_bytes: Arc::new(AtomicU64::new(0)),
            written_hashes: std::collections::BTreeMap::new(),
        }
    }

    pub fn enable_stream_sink(&mut self, path: PathBuf) -> std::io::Result<()> {
        let f = OpenOptions::new().create(true).append(true).open(&path)?;
        self.stream_file = Some(BufWriter::new(f));
        self.stream_path = Some(path);
        Ok(())
    }

    pub fn flush_stream(&mut self) {
        if let Some(w) = &mut self.stream_file {
            let _ = w.flush();
        }
    }

    pub fn push_record(&mut self, rec: ArtifactRecord) {
        if let Some(w) = &mut self.stream_file {
            if serde_json::to_writer(&mut *w, &rec).is_ok() {
                let _ = w.write_all(b"\n");
                let _ = w.flush();
            }
        }
        self.records.push(rec);
    }

    pub fn has_evidence_files(&self) -> bool {
        self.records.iter().any(|r| r.is_evidence_payload())
    }

    pub fn emit_job_status(&mut self, status: ArtifactStatus, reason: Option<&str>, note: Option<&str>) {
        self.push_record(ArtifactRecord::status_only(&self.id.clone(), status, reason, note));
    }

    pub fn log_err(&mut self, reason: &str, category: &str, action: &str, severity: &str, msg: String, source: Option<&str>) {
        let mut e = json_error(reason, category, action, severity, &self.id, msg);
        e.source_path = source.map(|s| s.to_string());
        if action == "miss" || action == "failed" {
            e.dedupe_key = None;
        }
        self.errors.push(e);
    }

    pub fn read_regular_text(&self, path: &Path, max: u64) -> std::io::Result<String> {
        #[cfg(target_os = "linux")]
        if let Some(root) = &self.opts.offline_root {
            let logical = self.logical_of(path);
            let (f, _, _) = linuxinfosc_platform::rootfs::open_root_contained(root, Path::new(&logical), false)?;
            let mut s = Vec::new();
            f.take(max).read_to_end(&mut s)?;
            return Ok(String::from_utf8_lossy(&s).into_owned());
        }
        #[cfg(target_os = "linux")]
        {
            if std::fs::symlink_metadata(path).map(|m| m.file_type().is_symlink()).unwrap_or(false) {
                if let Ok(real) = std::fs::canonicalize(path) {
                    return read_regular_text(&real, max);
                }
            }
        }
        read_regular_text(path, max)
    }

    pub fn miss(&mut self, msg: impl Into<String>, source: Option<&str>) {
        self.log_err("FILE_ABSENT", "FILESYSTEM", "miss", "info", msg.into(), source);
    }

    pub fn degrade(&mut self, msg: impl Into<String>, category: &str, source: Option<&str>) {
        let reason = match category {
            "PRIVILEGE" => "PRIVILEGE",
            "NETLINK" => "NETLINK",
            "AUDIT" => "AUDIT",
            "BPF" => "BPF",
            "CONFIG" => "CONFIG",
            _ => "CAP_MISSING",
        };
        self.log_err(reason, category, "degraded", "warn", msg.into(), source);
    }

    pub fn fail_io(&mut self, context: &str, src: &Path, e: std::io::Error) {
        let errno = e.raw_os_error();
        let is_lsm = cfg!(target_os = "linux") && matches!(errno, Some(13) | Some(1)) && {
            #[cfg(target_os = "linux")]
            {
                std::fs::read_to_string("/sys/fs/selinux/enforce").map(|s| s.trim() == "1").unwrap_or(false)
            }
            #[cfg(not(target_os = "linux"))]
            {
                false
            }
        };
        let reason = match errno {
            Some(libc_eacces) if libc_eacces == 13 || errno == Some(1) => if is_lsm { "LSM_DENIED" } else { "PRIVILEGE" },
            Some(28) => "DISK_FULL",
            _ => "FILESYSTEM",
        };
        let action = if matches!(errno, Some(13) | Some(1)) { "miss" } else { "failed" };
        let sev = if action == "failed" { "error" } else { "warn" };
        let mut rec = json_error(reason, "FILESYSTEM", action, sev, &self.id, format!("{context}: {e}"));
        rec.errno = errno;
        rec.source_path = Some(src.to_string_lossy().into_owned());
        self.errors.push(rec);
    }

    pub fn resolve_src(&self, logical: &str) -> PathBuf {
        match &self.opts.offline_root {
            Some(root) => root.join(logical.trim_start_matches('/')),
            None => PathBuf::from(logical),
        }
    }

    pub fn logical_of(&self, resolved: &Path) -> String {
        if let Some(root) = &self.opts.offline_root {
            if let Ok(stripped) = resolved.strip_prefix(root) {
                let s = format!("/{}", stripped.to_string_lossy());
                return s.replace('\\', "/");
            }
        }
        resolved.to_string_lossy().replace('\\', "/")
    }

    pub fn sensitive_full(&self) -> bool {
        self.opts.sensitive == SensitivePolicy::Full
    }

    pub fn write_streaming<F>(
        &mut self,
        dest_rel: &str,
        source_path: Option<&str>,
        allow_empty: bool,
        secrets: bool,
        pii: bool,
        writer_fn: F,
    ) -> Result<u64>
    where
        F: FnOnce(&mut HashingWriter) -> Result<()>,
    {
        let full_dest = self.evidence_dir.join(dest_rel);
        if let Some(parent) = full_dest.parent() {
            create_private_dirs(parent).map_err(|e| CollectError::io("create artifact parent", &e))?;
        }
        let partial = PathBuf::from(format!("{}.partial", full_dest.display()));
        let file = create_private_file(&partial).map_err(|e| CollectError::io("create partial artifact", &e))?;
        let mut bw = std::io::BufWriter::with_capacity(256 * 1024, file);
        let mut hw = HashingWriter { w: &mut bw, hasher: HashKind::sha256(), written: 0 };
        if let Err(e) = writer_fn(&mut hw) {
            drop(hw);
            let _ = std::fs::remove_file(&partial);
            return Err(e);
        }
        let total = hw.written;
        let digest = hw.hasher.finalize_hex();
        hw.w.flush()?;
        bw.flush()?;
        bw.get_ref().sync_all()?;
        drop(bw);

        let mtime_ns = if let Some(sp) = source_path {
            let sp_resolved = self.resolve_src(sp);
            std::fs::metadata(&sp_resolved).ok().and_then(|m| m.modified().ok())
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_nanos() as i64)
        } else { None };

        if total == 0 && !allow_empty {
            let _ = std::fs::remove_file(&partial);
            let mut r = ArtifactRecord::status_only(&self.id.clone(), ArtifactStatus::Failed, Some("EMPTY_OUTPUT"), Some(&format!("expected non-empty artifact {dest_rel} was 0 bytes")));
            r.source_path = source_path.map(|s| s.to_string());
            self.push_record(r);
            return Ok(0);
        }

        let mut dest_rel_final = dest_rel.to_string();
        if let Some(prev_sha) = self.written_hashes.get(dest_rel) {
            if prev_sha != &digest {
                let p = std::path::Path::new(dest_rel);
                let stem = p.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "file".into());
                let ext = p.extension().map(|s| format!(".{}", s.to_string_lossy())).unwrap_or_default();
                let parent = p.parent().map(|x| x.to_string_lossy().into_owned()).unwrap_or_default();
                dest_rel_final = if parent.is_empty() || parent == "." {
                    format!("{stem}-{}{ext}", &digest[..8])
                } else {
                    format!("{parent}/{stem}-{}{ext}", &digest[..8])
                };
            }
        }
        let final_full = self.evidence_dir.join(&dest_rel_final);
        if let Some(par) = final_full.parent() { let _ = create_private_dirs(par); }
        std::fs::rename(&partial, &final_full).map_err(|e| CollectError::io("rename partial artifact", &e))?;
        self.written_hashes.insert(dest_rel_final.clone(), digest.clone());
        let dest_rel = dest_rel_final.as_str();
        let mut rec = ArtifactRecord {
            artifact_id: format!("{}-{}", self.id, total_next_id()),
            collector: self.id.clone(),
            path: dest_rel.replace('\\', "/"),
            source_path: source_path.map(|s| s.to_string()),
            status: ArtifactStatus::Collected,
            skip_reason: None,
            size: total,
            source_size: None,
            sha256: Some(digest),
            hash_status: "computed".to_string(),
            source_mtime_ns: mtime_ns.or(Some(now_unix_ns())),
            source_changed: false,
            in_archive: false,
            zip_entry: None,
            contains_secrets: secrets,
            contains_pii: pii,
            untrusted_tool_source: false,
            note: None,
        };
        rec.hash_status = "computed".into();
        self.push_record(rec);
        Ok(total)
    }

    pub fn write_bytes(&mut self, dest_rel: &str, data: &[u8], source_path: Option<&str>, allow_empty: bool, secrets: bool) -> Result<u64> {
        self.write_streaming(dest_rel, source_path, allow_empty, secrets, false, |w| {
            w.write_all(data)?;
            Ok(())
        })
    }

    pub fn write_jsonl<T: Serialize>(&mut self, dest_rel: &str, items: &[T], source_path: Option<&str>) -> Result<u64> {
        self.write_streaming(dest_rel, source_path, true, false, false, |w| {
            for it in items {
                serde_json::to_writer(&mut *w, it)?;
                w.write_all(b"\n")?;
            }
            Ok(())
        })
    }

    pub fn write_json<T: Serialize>(&mut self, dest_rel: &str, value: &T, source_path: Option<&str>, secrets: bool) -> Result<u64> {
        self.write_streaming(dest_rel, source_path, true, secrets, false, |w| {
            serde_json::to_writer_pretty(&mut *w, value)?;
            w.write_all(b"\n")?;
            Ok(())
        })
    }

    pub fn push_external_artifact(&mut self, rel: &str, source: Option<&str>, size: u64, sha256: String, mtime_ns: Option<i64>, secrets: bool, pii: bool, partial: bool, note: Option<&str>) {
        let rec = ArtifactRecord {
            artifact_id: format!("{}-{}", self.id, total_next_id()),
            collector: self.id.clone(),
            path: rel.to_string(),
            source_path: source.map(|s| s.to_string()),
            status: if partial { ArtifactStatus::Partial } else { ArtifactStatus::Collected },
            skip_reason: None,
            size,
            source_size: None,
            sha256: Some(sha256),
            hash_status: "computed".to_string(),
            source_mtime_ns: mtime_ns,
            source_changed: false,
            in_archive: false,
            zip_entry: None,
            contains_secrets: secrets,
            contains_pii: pii,
            untrusted_tool_source: false,
            note: note.map(|s| s.to_string()),
        };
        self.push_record(rec);
    }

    pub fn note_symlink(&mut self, link_logical: &str, target: String) {
        self.symlinks.push((link_logical.to_string(), target));
    }

    pub fn write_raw_meta(&self, dest_rel: &str, f: &File, resolved_src: &Path) {
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::MetadataExt;
            let Ok(st) = f.metadata() else { return };
            let acl = linuxinfosc_platform::oslinux::get_xattr_fd(f, "system.posix_acl_access").ok().flatten();
            let selinux = linuxinfosc_platform::oslinux::get_xattr_fd(f, "security.selinux").ok().flatten();
            let caps = linuxinfosc_platform::oslinux::get_xattr_fd(f, "security.capability").ok().flatten();
            let entry = serde_json::json!({
                "path": dest_rel,
                "source_path": resolved_src.to_string_lossy(),
                "uid": st.uid(),
                "gid": st.gid(),
                "mode": format!("{:o}", st.mode() & 0o7777),
                "mtime_ns": st.mtime() * 1_000_000_000 + st.mtime_nsec(),
                "atime_ns": st.atime() * 1_000_000_000 + st.atime_nsec(),
                "ctime_ns": st.ctime() * 1_000_000_000 + st.ctime_nsec(),
                "acl_xattr_hex": acl.map(|v| linuxinfosc_core::hash::hex_lower(&v)),
                "selinux_context": selinux.map(|v| String::from_utf8_lossy(&v).trim_matches('\0').to_string()),
                "file_caps": caps.as_ref().and_then(|b| linuxinfosc_platform::cfg_parse::parse_vfs_cap_data(b)).map(|c| serde_json::to_value(c).ok()),
            });
            if let Ok(line) = serde_json::to_string(&entry) {
                if let Ok(mut out) = open_private_append(&self.evidence_dir.join("raw_meta.jsonl")) {
                    let _ = writeln!(out, "{line}");
                }
            }
        }
        let _ = (dest_rel, f, resolved_src);
    }

    pub fn copy_one(&mut self, resolved_src: &Path, dest_rel: &str, max_bytes: u64, truncatable: bool, secrets: bool) -> Result<u64> {
        #[cfg(target_os = "linux")]
        {
            let (mut f, used_noatime, real_open, symlink_note) = if let Some(off_root) = self.opts.offline_root.clone() {
                let logical = self.logical_of(resolved_src);
                let mut note = None;
                if let Ok(lm) = std::fs::symlink_metadata(resolved_src) {
                    if lm.file_type().is_symlink() {
                        if let Ok(tgt) = std::fs::read_link(resolved_src) {
                            self.note_symlink(&logical, tgt.to_string_lossy().to_string());
                        }
                    }
                }
                let (f, used, resolved_lg) = linuxinfosc_platform::rootfs::open_root_contained(&off_root, Path::new(&logical), self.opts.no_atime)
                    .map_err(|e| CollectError::io("open offline-root contained file", &e))?;
                if std::fs::symlink_metadata(resolved_src).map(|m| m.file_type().is_symlink()).unwrap_or(false) {
                    note = Some(format!("symlink resolved within offline root to {resolved_lg}"));
                }
                let real_for_meta = PathBuf::from(&resolved_lg);
                (f, used, real_for_meta, note)
            } else {
                let mut real_open = resolved_src.to_path_buf();
                let mut symlink_note = None;
                if let Ok(lm) = std::fs::symlink_metadata(resolved_src) {
                    if lm.file_type().is_symlink() {
                        if let Ok(tgt) = std::fs::read_link(resolved_src) {
                            let tgt_str = tgt.to_string_lossy().to_string();
                            self.note_symlink(&self.logical_of(resolved_src), tgt_str.clone());
                        }
                        match std::fs::canonicalize(resolved_src) {
                            Ok(c) => {
                                symlink_note = Some(format!("symlink resolved to {}", c.display()));
                                real_open = c;
                            }
                            Err(e) => {
                                self.miss(format!("dangling symlink: {e}"), Some(&resolved_src.to_string_lossy()));
                                return Err(CollectError::io("symlink canonicalize", &e));
                            }
                        }
                    }
                }
                let (f, used) = linuxinfosc_platform::oslinux::open_file_safe(&real_open, self.opts.no_atime)?;
                (f, used, real_open, symlink_note)
            };
            let before = linuxinfosc_platform::oslinux::fd_stat(&f).map_err(|e| CollectError::io("fstat before", &e))?;
            let cap = max_bytes;
            let effective_limit = if truncatable && before.size > cap { cap } else { u64::MAX };
            let src_size = before.size;
            let rec_idx = self.records.len();
            let bytes = self.write_streaming(dest_rel, Some(&self.logical_of(resolved_src)), true, secrets, false, |hw| {
                let mut limited = (&mut f).take(effective_limit);
                let mut buf = [0u8; 128 * 1024];
                loop {
                    let n = limited.read(&mut buf)?;
                    if n == 0 { break; }
                    hw.write_all(&buf[..n])?;
                }
                Ok(())
            })?;

            let after = linuxinfosc_platform::oslinux::fd_stat(&f).ok();
            let source_changed = after.as_ref().map(|a| a.size != before.size || a.mtime_ns != before.mtime_ns).unwrap_or(false);
            if let Some(r) = self.records.get_mut(rec_idx) {
                    r.source_size = Some(src_size);
                    r.source_changed = source_changed;
                    if truncatable && src_size > cap && bytes <= cap {
                        r.status = ArtifactStatus::Partial;
                        r.note = Some(format!("truncated at cap {} bytes (source {} bytes)", cap, src_size));
                    }
                    if !used_noatime {
                        let extra = "O_NOATIME unavailable/fell back (atime may change)";
                        r.note = Some(match &r.note { Some(n) if !n.is_empty() => format!("{n}; {extra}"), _ => extra.to_string() });
                    }
                    if let Some(sn) = &symlink_note {
                        r.note = Some(match &r.note { Some(n) if !n.is_empty() => format!("{n}; {sn}"), _ => sn.clone() });
                    }
                    r.source_mtime_ns = Some(before.mtime_ns);
            }

            let actual_rel = self.records.get(rec_idx).map(|r| r.path.clone()).unwrap_or_else(|| dest_rel.to_string());
            let full_dest = self.evidence_dir.join(&actual_rel);
            if full_dest.exists() {
                linuxinfosc_platform::oslinux::restore_mtime(&full_dest, before.atime_ns, before.mtime_ns);
                self.write_raw_meta(&actual_rel, &f, &real_open);
            }
            return Ok(bytes);
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (resolved_src, dest_rel, max_bytes, truncatable, secrets);
            Err(CollectError::new("UNSUPPORTED", "FILESYSTEM", "copy_one only supported on Linux"))
        }
    }

    pub fn copy_logical(&mut self, logical: &str, max_bytes: u64, truncatable: bool, secrets: bool) -> Result<u64> {
        let resolved = self.resolve_src(logical);
        if !resolved.exists() && std::fs::symlink_metadata(&resolved).is_err() {
            self.miss("path not found (normal absence)", Some(logical));
            return Ok(0);
        }
        let rel = format!("raw{}", logical.replace('\\', "/"));
        self.copy_one(&resolved, &rel, max_bytes, truncatable, secrets)
    }

    pub fn mirror_logical(&mut self, logical_root: &str, max_total_bytes: u64, max_single_bytes: u64) -> CopyStats {
        self.mirror_into(logical_root, "raw", max_total_bytes, max_single_bytes, false, None)
    }

    pub fn mirror_into(
        &mut self,
        logical_root: &str,
        dest_prefix: &str,
        max_total_bytes: u64,
        max_single_bytes: u64,
        secrets: bool,
        shared_counter: Option<&Arc<AtomicU64>>,
    ) -> CopyStats {
        let mut stats = CopyStats::new();
        let root_resolved = self.resolve_src(logical_root);
        let lmeta = std::fs::symlink_metadata(&root_resolved);
        let Ok(_lmeta) = lmeta else {
            self.miss("root path not found (normal absence)", Some(logical_root));
            stats.missing_paths += 1;
            return stats;
        };

        let mut stack: Vec<PathBuf> = vec![root_resolved.clone()];
        let mut visited_canon: BTreeSet<PathBuf> = BTreeSet::new();
        let mut total_bytes = 0u64;

        while let Some(cur) = stack.pop() {
            if self.cancel.is_cancelled() {
                break;
            }
            let meta = match std::fs::symlink_metadata(&cur) {
                Ok(m) => m,
                Err(e) => { self.fail_io("lstat", &cur, e); stats.failed += 1; continue; }
            };
            if meta.is_dir() {
                if let Ok(c) = std::fs::canonicalize(&cur) {
                    if !visited_canon.insert(c) {
                        continue;
                    }
                }
                match std::fs::read_dir(&cur) {
                    Ok(rd) => {
                        for ent in rd {
                            if self.cancel.is_cancelled() { break; }
                            match ent {
                                Ok(e) => stack.push(e.path()),
                                Err(e) => { self.fail_io("read_dir entry", &cur, e); stats.failed += 1; }
                            }
                        }
                    }
                    Err(e) => {
                        let msg = e.to_string();
                        self.fail_io("read_dir (ACL/LSM?)", &cur, e);
                        self.write_status_file_or_note(logical_root, &cur, &msg);
                        stats.failed += 1;
                    }
                }
                continue;
            }

            let logical_file = self.logical_of(&cur);
            let rel_in_root = cur.strip_prefix(&root_resolved).unwrap_or(Path::new(""));
            let logical_rel = Path::new(logical_root.trim_start_matches('/')).join(rel_in_root);
            let dest_rel = format!("{}/{}", dest_prefix.trim_end_matches('/'), logical_rel.to_string_lossy().replace('\\', "/"));

            if meta.file_type().is_symlink() {
                if let Ok(t) = std::fs::read_link(&cur) {
                    self.note_symlink(&logical_file, t.to_string_lossy().into_owned());
                }
            } else if !secrets && is_sensitive_config_name(&logical_file) {
                stats.budget_skipped += 1;
                continue;
            }

            let src_sz = if meta.is_file() { meta.len() } else { 0 };
            let _ = max_single_bytes;
            let over_total = total_bytes >= max_total_bytes;
            let shared_over = shared_counter.map(|c| c.load(Ordering::Relaxed) >= max_total_bytes).unwrap_or(false);
            if over_total || shared_over {
                stats.budget_skipped += 1;
                continue;
            }
            let reserved = src_sz.min(max_single_bytes.max(1));
            if let Some(c) = shared_counter {
                let prev = c.fetch_add(reserved, Ordering::Relaxed);
                if prev + reserved > max_total_bytes {
                    stats.budget_skipped += 1;
                    continue;
                }
            }

            match self.copy_one(&cur, &dest_rel, max_single_bytes, false, secrets) {
                Ok(n) => {
                    total_bytes += n;
                    stats.copied += 1;
                    stats.bytes += n;
                    if meta.file_type().is_symlink() {
                        if let Some(last) = self.records.last_mut() {
                            last.note = Some(format!("{}; symlink target content copied (link in _SYMLINKS.txt)", last.note.clone().unwrap_or_default()));
                        }
                    }
                }
                Err(e) => {
                    stats.failed += 1;
                    if e.errno != Some(libc::ENOENT) {
                        self.log_err(&e.reason_code, "FILESYSTEM", "failed", "error", e.message.clone(), Some(&logical_file));
                    }
                }
            }
        }
        stats
    }

    fn write_status_file_or_note(&mut self, logical_root: &str, failed_dir: &Path, err: &str) {
        let note_file = self.evidence_dir.join(format!("raw{}/_STATUS.txt", logical_root.trim_start_matches('/')));
        if let Some(p) = note_file.parent() {
            let _ = std::fs::create_dir_all(p);
        }
        if let Ok(mut f) = open_private_append(&note_file) {
            let _ = writeln!(f, "# enumerate error: {}: {}", failed_dir.display(), err);
        }
    }

    pub fn write_dir_listing(&mut self, logical_dir: &str, dest_rel: &str) -> usize {
        let p = self.resolve_src(logical_dir);
        let mut lines = Vec::new();
        if let Ok(rd) = std::fs::read_dir(&p) {
            for e in rd.flatten() {
                let m = e.metadata().ok();
                let name = e.file_name().to_string_lossy().to_string();
                let size = m.as_ref().map(|m| m.len()).unwrap_or(0);
                let is_dir = m.as_ref().map(|m| m.is_dir()).unwrap_or(false);
                let mtime = m.and_then(|m| m.modified().ok()).and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs()).unwrap_or(0);
                lines.push(format!("{}\t{}\t{}\t{}", if is_dir { "d" } else { "-" }, size, mtime, name));
            }
        }
        lines.sort();
        let body = if lines.is_empty() { "(empty or unreadable)\n".to_string() } else { lines.join("\n") + "\n" };
        let _ = self.write_bytes(dest_rel, body.as_bytes(), Some(logical_dir), true, false);
        lines.len()
    }
}

fn total_next_id() -> u64 {
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    COUNTER.fetch_add(1, Ordering::Relaxed)
}

pub fn jsonl_bytes<T: Serialize>(items: &[T]) -> Vec<u8> {
    let mut out = Vec::new();
    for it in items {
        if serde_json::to_writer(&mut out, it).is_ok() {
            out.push(b'\n');
        }
    }
    out
}

fn create_private_dirs(path: &Path) -> std::io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut b = std::fs::DirBuilder::new();
        b.recursive(true).mode(0o700);
        b.create(path)?;
        if let Ok(meta) = std::fs::metadata(path) {
            if meta.is_dir() {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700));
            }
        }
        return Ok(());
    }
    #[cfg(not(target_os = "linux"))]
    {
        std::fs::create_dir_all(path)
    }
}

pub(crate) fn create_private_file(path: &Path) -> std::io::Result<File> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        use std::os::unix::fs::PermissionsExt;
        let f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)?;
        let _ = f.set_permissions(std::fs::Permissions::from_mode(0o600));
        return Ok(f);
    }
    #[cfg(not(target_os = "linux"))]
    {
        File::create(path)
    }
}

fn open_private_append(path: &Path) -> std::io::Result<File> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        use std::os::unix::fs::PermissionsExt;
        let f = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)?;
        let _ = f.set_permissions(std::fs::Permissions::from_mode(0o600));
        return Ok(f);
    }
    #[cfg(not(target_os = "linux"))]
    {
        OpenOptions::new().create(true).append(true).open(path)
    }
}

pub fn read_small_text(path: &Path, max: u64) -> Option<String> {
    read_regular_text(path, max).ok()
}

pub fn read_regular_text(path: &Path, max: u64) -> std::io::Result<String> {
    #[cfg(target_os = "linux")]
    {
        let (f, _) = linuxinfosc_platform::oslinux::open_file_safe(path, false).map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.message))?;
        let mut s = Vec::new();
        let f2 = f;
        f2.take(max).read_to_end(&mut s)?;
        Ok(String::from_utf8_lossy(&s).into_owned())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let m = std::fs::symlink_metadata(path)?;
        if !m.is_file() { return Err(std::io::Error::new(std::io::ErrorKind::Other, "not regular")); }
        let mut f = File::open(path)?;
        let mut s = Vec::new();
        let f2 = f;
        f2.take(max).read_to_end(&mut s)?;
        Ok(String::from_utf8_lossy(&s).into_owned())
    }
}

pub fn hash_file_hex(path: &Path) -> Option<String> {
    linuxinfosc_core::hash::sha256_file(path).ok()
}

pub fn hash_bytes_hex(data: &[u8]) -> String {
    sha256_hex(data)
}


pub fn is_sensitive_config_name(logical: &str) -> bool {
    let fname = logical.rsplit('/').next().unwrap_or(logical);
    if matches!(fname, "shadow" | "shadow-" | "gshadow" | "gshadow-") {
        return true;
    }
    if (logical.contains("/.ssh/") || logical.contains("/ssh/")) && !fname.ends_with(".pub")
        && (fname.starts_with("id_") || fname.starts_with("ssh_host_") && fname.ends_with("_key")) {
        return true;
    }
    if matches!(fname, "kubelet.conf" | "admin.conf" | "credentials" | ".git-credentials") {
        return true;
    }
    false
}
