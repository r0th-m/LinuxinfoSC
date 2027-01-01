use std::collections::{BTreeMap, HashMap};
use std::ffi::CString;
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use linuxinfosc_core::hash::HashKind;
use linuxinfosc_platform::cfg_parse::{is_network_fs, parse_mountinfo};
use linuxinfosc_platform::oslinux;
use linuxinfosc_report::ArtifactStatus;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::ctx::{read_small_text, CollectorContext};

pub fn volumes(ctx: &mut CollectorContext) {
    let mi_txt = std::fs::read_to_string(ctx.resolve_src("/proc/self/mountinfo")).unwrap_or_default();
    let mounts = parse_mountinfo(&mi_txt);
    ctx.copy_logical("/proc/self/mountinfo", 16 << 20, false, false).ok();
    ctx.copy_logical("/proc/mounts", 4 << 20, false, false).ok();

    let mut mount_rows = Vec::new();
    for m in &mounts {
        let local_fs = !is_network_fs(&m.fs_type);
        let space = if local_fs {
            let p = ctx.resolve_src(&m.mount_point);
            oslinux::statvfs_path(&p).ok().map(|s| json!({"total_bytes": s.total_bytes, "avail_bytes": s.avail_bytes}))
        } else { None };
        mount_rows.push(json!({
            "mount_point": m.mount_point, "source": m.source, "fs_type": m.fs_type, "options": m.options,
            "super_options": m.super_options, "root_within_fs": m.root,
            "is_network_fs": !local_fs, "space": space,
        }));
    }
    let _ = ctx.write_json("inventory/mounts_parsed.json", &json!(mount_rows), Some("/proc/self/mountinfo"), false);

    let mut block_devs = Vec::new();
    if let Ok(rd) = std::fs::read_dir(ctx.resolve_src("/sys/block")) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if name.starts_with("loop") || name.starts_with("ram") { continue; }
            let p = e.path();
            let sectors = read_small_text(&p.join("size"), 64).and_then(|s| s.trim().parse::<u64>().ok()).unwrap_or(0);
            let model = read_small_text(&p.join("device/model"), 256).map(|s| s.trim().to_string());
            let vendor = read_small_text(&p.join("device/vendor"), 256).map(|s| s.trim().to_string());
            let serial = read_small_text(&p.join("device/serial"), 256).map(|s| s.trim().to_string());
            block_devs.push(json!({
                "name": name, "size_bytes_from_sectors": sectors.saturating_mul(512),
                "model": model, "vendor": vendor, "serial": serial,
            }));
        }
    }
    let mut by_links = BTreeMap::new();
    for d in ["/dev/disk/by-uuid", "/dev/disk/by-id"] {
        if let Ok(rd) = std::fs::read_dir(ctx.resolve_src(d)) {
            for e in rd.flatten() {
                if let Ok(t) = std::fs::read_link(e.path()) {
                    by_links.insert(format!("{d}/{}", e.file_name().to_string_lossy()), t.to_string_lossy().into_owned());
                }
            }
        }
    }
    let _ = ctx.write_json("inventory/block_and_volumes.json", &json!({
        "mount_count": mounts.len(),
        "network_mounts_excluded_from_live_statvfs": mounts.iter().filter(|m| is_network_fs(&m.fs_type)).count(),
        "block_devices": block_devs,
        "by_uuid_and_id_links": by_links,
    }), Some("/sys/block"), false);
}

pub fn kernel_meta(ctx: &mut CollectorContext) {
    let mut copied_btf = Vec::new();
    let btf_dir = ctx.resolve_src("/sys/kernel/btf");
    let mut btf_bytes_total = 0u64;
    if btf_dir.is_dir() {
        if let Ok(rd) = std::fs::read_dir(&btf_dir) {
            let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
            entries.sort_by_key(|p| if p.file_name().map(|n| n == "vmlinux").unwrap_or(false) { 0 } else { 1 });
            for p in entries {
                if ctx.cancel.is_cancelled() { break; }
                let fname = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                let sz = std::fs::metadata(&p).map(|m| m.len()).unwrap_or(8 * 1024 * 1024);
                if fname != "vmlinux" && btf_bytes_total + sz.max(8 * 1024 * 1024) > 64 * 1024 * 1024 {
                    continue;
                }
                let dest = format!("kernel_meta/btf/{fname}");
                if let Ok(n) = ctx.copy_one(&p, &dest, 128 << 20, false, false) {
                    btf_bytes_total += n;
                    copied_btf.push(json!({"source": format!("/sys/kernel/btf/{fname}"), "dest": dest, "bytes": n}));
                }
            }
        }
    }

    ctx.copy_logical("/proc/kallsyms", u64::MAX, false, false).ok();
    ctx.copy_logical("/proc/version", 64 * 1024, false, false).ok();
    ctx.copy_logical("/sys/kernel/notes", 4 << 20, false, false).ok();
    for f in ["/proc/sys/kernel/kptr_restrict", "/proc/sys/kernel/dmesg_restrict", "/sys/kernel/security/lockdown"] {
        ctx.copy_logical(f, 64 * 1024, false, false).ok();
    }

    let ks_dest = ctx.evidence_dir.join("raw/proc/kallsyms");
    let mut lines_total = 0u64;
    let mut nonzero_addr_lines = 0u64;
    let mut module_tag_lines = 0u64;
    if let Ok(f) = File::open(&ks_dest) {
        use std::io::BufRead;
        let r = std::io::BufReader::with_capacity(256 * 1024, f);
        for l in r.lines() {
            let Ok(line) = l else { break };
            lines_total += 1;
            if line.len() >= 16 && line.as_bytes()[..16] != *b"0000000000000000" {
                nonzero_addr_lines += 1;
            }
            if line.ends_with(']') && line.contains("\t[") {
                module_tag_lines += 1;
            }
        }
    }

    let _ = ctx.write_json("kernel_meta/kernel_meta_summary.json", &json!({
        "btf_files_copied": copied_btf.len(),
        "btf_total_bytes": btf_bytes_total,
        "btf_entries": copied_btf,
        "kallsyms_lines": lines_total,
        "kallsyms_nonzero_address_lines": nonzero_addr_lines,
        "kallsyms_module_tag_lines": module_tag_lines,
        "kallsyms_addresses_masked": lines_total > 0 && nonzero_addr_lines == 0,
        "usage_note": "Feed BTF files + raw/proc/kallsyms + raw/proc/version to mquire/Volatility offline when external debuginfo/ISF is missing",
    }), Some("/sys/kernel/btf/vmlinux"), false);
}

// ---- L0 streaming index ----

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IndexEntry {
    pub path: String,
    pub size: i64,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub inode: u64,
    pub dev: u64,
    pub nlink: u32,
    pub mtime_ns: i64,
    pub atime_ns: i64,
    pub ctime_ns: i64,
    pub btime_ns: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub link_to: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub err: String,
    #[serde(default)]
    pub caps: bool,
}

fn path_prefix_match(path: &str, excl: &str) -> bool {
    let e = excl.trim_end_matches('/');
    if e.is_empty() { return false; }
    path == e || path.starts_with(&format!("{e}/"))
}

fn statx_or_lstat(path: &Path, display_path: &str) -> std::io::Result<IndexEntry> {
    let c = CString::new(path.as_os_str().as_bytes()).map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "nul"))?;
    unsafe {
        let mut sx: libc::statx = std::mem::zeroed();
        let flags = libc::AT_SYMLINK_NOFOLLOW | libc::AT_NO_AUTOMOUNT | libc::AT_STATX_DONT_SYNC;
        let mask = libc::STATX_BASIC_STATS | libc::STATX_BTIME;
        if libc::statx(libc::AT_FDCWD, c.as_ptr(), flags, mask, &mut sx) == 0 {
            let link_to = if (sx.stx_mode as u32) & libc::S_IFMT == libc::S_IFLNK {
                std::fs::read_link(path).map(|p| p.to_string_lossy().into_owned()).unwrap_or_default()
            } else { String::new() };
            let btime = if (sx.stx_mask & libc::STATX_BTIME) != 0 {
                sx.stx_btime.tv_sec * 1_000_000_000 + sx.stx_btime.tv_nsec as i64
            } else { 0 };
            return Ok(IndexEntry {
                path: display_path.to_string(),
                size: sx.stx_size as i64,
                mode: sx.stx_mode as u32,
                uid: sx.stx_uid,
                gid: sx.stx_gid,
                inode: sx.stx_ino,
                dev: libc::makedev(sx.stx_dev_major, sx.stx_dev_minor),
                nlink: sx.stx_nlink,
                mtime_ns: sx.stx_mtime.tv_sec * 1_000_000_000 + sx.stx_mtime.tv_nsec as i64,
                atime_ns: sx.stx_atime.tv_sec * 1_000_000_000 + sx.stx_atime.tv_nsec as i64,
                ctime_ns: sx.stx_ctime.tv_sec * 1_000_000_000 + sx.stx_ctime.tv_nsec as i64,
                btime_ns: btime,
                link_to,
                err: String::new(),
                caps: false,
            });
        }
    }
    let m = std::fs::symlink_metadata(path)?;
    Ok(IndexEntry {
        path: display_path.to_string(),
        size: m.size() as i64,
        mode: m.mode(),
        uid: m.uid(),
        gid: m.gid(),
        inode: m.ino(),
        dev: m.dev(),
        nlink: m.nlink() as u32,
        mtime_ns: m.mtime() * 1_000_000_000 + m.mtime_nsec(),
        atime_ns: m.atime() * 1_000_000_000 + m.atime_nsec(),
        ctime_ns: m.ctime() * 1_000_000_000 + m.ctime_nsec(),
        btime_ns: 0,
        link_to: if m.file_type().is_symlink() { std::fs::read_link(path).map(|p| p.to_string_lossy().into_owned()).unwrap_or_default() } else { String::new() },
        err: String::new(),
        caps: false,
    })
}

struct WalkerShared {
    queue: Vec<(PathBuf, String)>,
    pending: usize,
    cancelled: bool,
}
pub fn index(ctx: &mut CollectorContext) {
    walk_l0(ctx, "inventory/index.jsonl", Some("inventory/index.efu"));
}

fn walk_l0(ctx: &mut CollectorContext, jsonl_rel: &str, efu_rel: Option<&str>) {
    let start = Instant::now();
    let out_canon = std::fs::canonicalize(&ctx.evidence_dir).unwrap_or_else(|_| ctx.evidence_dir.clone());
    let root_phys = ctx.resolve_src("/");
    let root_logical = "/".to_string();

    let out_abs = std::path::absolute(&ctx.evidence_dir).unwrap_or_else(|_| ctx.evidence_dir.clone());

    let mut excludes: Vec<String> = vec!["/proc".into(), "/sys".into(), "/dev".into(), "/run".into()];
    {
        let mi_txt = std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
        for m in parse_mountinfo(&mi_txt) {
            if is_network_fs(&m.fs_type) { excludes.push(m.mount_point); }
        }
        excludes.push("/.snapshots".to_string());
    }

    let root_dev = std::fs::symlink_metadata(&root_phys).ok().map(|m| m.dev());
    let xdev = ctx.opts.xdev && ctx.opts.offline_root.is_none();
    let workers = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4).clamp(2, 32);
    let (tx, rx) = mpsc::channel::<IndexEntry>();
    let shared = Arc::new((Mutex::new(WalkerShared { queue: vec![(root_phys.clone(), root_logical.clone())], pending: 1, cancelled: false }), Condvar::new()));

    let mut handles = Vec::new();
    for _ in 0..workers {
        let sh = Arc::clone(&shared);
        let tx = tx.clone();
        let excl = excludes.clone();
        let rootp = root_phys.clone();
        let outc = out_canon.clone();
        let outa = out_abs.clone();
        let cancel = ctx.cancel.clone();
        handles.push(std::thread::spawn(move || {
            loop {
                let (dir_phys, dir_logical) = {
                    let (lock, cv) = &*sh;
                    let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
                    loop {
                        if st.cancelled || cancel.is_cancelled() { st.cancelled = true; cv.notify_all(); return; }
                        if let Some(item) = st.queue.pop() {
                            break item;
                        }
                        if st.pending == 0 {
                            cv.notify_all();
                            return;
                        }
                        let (guard, _) = cv.wait_timeout(st, Duration::from_millis(200)).unwrap_or_else(|e| e.into_inner());
                        st = guard;
                    }
                };

                match std::fs::read_dir(&dir_phys) {
                    Ok(rd) => {
                        for ent in rd {
                            if cancel.is_cancelled() { break; }
                            let Ok(e) = ent else { continue };
                            let phys = e.path();
                            let rel = phys.strip_prefix(&rootp).unwrap_or(&phys).to_string_lossy().replace('\\', "/");
                            let logical = format!("/{}", rel.trim_start_matches('/'));
                            let logical = if logical.len() > 1 { logical.trim_end_matches('/').to_string() } else { logical };
                            if excl.iter().any(|ex| path_prefix_match(&logical, ex)) { continue; }
                            if phys.starts_with(&outc) || phys.starts_with(&outa) {
                                continue;
                            }
                            match statx_or_lstat(&phys, &logical) {
                                Ok(mut entry) => {
                                    let is_dir = (entry.mode & libc::S_IFMT) == libc::S_IFDIR;
                                    if xdev && !is_dir && (entry.mode & libc::S_IFMT) != libc::S_IFLNK && root_dev != Some(entry.dev) {
                                        // Non-dir on another mount reached via hard mount path? skip descent only for dirs below
                                    }
                                    if xdev && is_dir && root_dev != Some(entry.dev) {
                                        entry.err = String::new();
                                        let _ = tx.send(entry);
                                        continue; // record mountpoint entry, do not traverse across xdev
                                    }
                                    if (entry.mode & libc::S_IFMT) == libc::S_IFREG && (entry.mode & 0o6000 != 0) {
                                        entry.caps = oslinux::get_xattr_path(&phys, "security.capability").ok().flatten().is_some();
                                    }
                                    if tx.send(entry).is_err() { break; }
                                    if is_dir {
                                        let (lock, cv) = &*sh;
                                        let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
                                        if !st.cancelled {
                                            st.queue.push((phys, logical));
                                            st.pending += 1;
                                            cv.notify_one();
                                        }
                                    }
                                }
                                Err(err) => {
                                    let _ = tx.send(IndexEntry {
                                        path: logical, size: 0, mode: 0, uid: 0, gid: 0, inode: 0, dev: 0, nlink: 0,
                                        mtime_ns: 0, atime_ns: 0, ctime_ns: 0, btime_ns: 0, link_to: String::new(),
                                        err: err.to_string(), caps: false,
                                    });
                                }
                            }
                        }
                    }
                    Err(err) => {
                        let _ = tx.send(IndexEntry {
                            path: dir_logical, size: 0, mode: 0, uid: 0, gid: 0, inode: 0, dev: 0, nlink: 0,
                            mtime_ns: 0, atime_ns: 0, ctime_ns: 0, btime_ns: 0, link_to: String::new(),
                            err: err.to_string(), caps: false,
                        });
                    }
                }
                {
                    let (lock, cv) = &*sh;
                    let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
                    st.pending = st.pending.saturating_sub(1);
                    if st.pending == 0 || st.cancelled {
                        if st.cancelled { st.queue.clear(); }
                        cv.notify_all();
                    }
                }
            }
        }));
    }
    drop(tx);

    let ev_dir = ctx.evidence_dir.clone();
    let jl_abs = ev_dir.join(jsonl_rel);
    let ef_abs = efu_rel.map(|r| ev_dir.join(r));
    let vol_name = std::fs::read_to_string("/proc/sys/kernel/hostname").map(|s| s.trim().replace(':', "_")).unwrap_or_else(|_| "linux".into());

    let consumer = std::thread::spawn(move || -> std::io::Result<(u64, u64, u64, u64, u64, String, String, u64, u64)> {
        if let Some(p) = &ef_abs { if let Some(par) = p.parent() { std::fs::create_dir_all(par)?; } }
        if let Some(par) = jl_abs.parent() { std::fs::create_dir_all(par)?; }
        let mut jbw = BufWriter::with_capacity(512 * 1024, crate::ctx::create_private_file(&jl_abs)?);
        let mut jhash = HashKind::sha256();
        let mut jbytes = 0u64;

        let mut ebw = match &ef_abs {
            Some(p) => {
                let mut b = BufWriter::with_capacity(256 * 1024, crate::ctx::create_private_file(p)?);
                b.write_all(b"Filename,Size,Date Modified,Date Created,Attributes\r\n")?;
                Some(b)
            }
            None => None,
        };
        let mut ehash = HashKind::sha256();
        if ebw.is_some() { ehash.update(b"Filename,Size,Date Modified,Date Created,Attributes\r\n"); }

        let mut count = 0u64;
        let mut files = 0u64;
        let mut dirs = 0u64;
        let mut syms = 0u64;
        let mut errs = 0u64;

        for e in rx {
            let line = serde_json::to_vec(&e).unwrap_or_default();
            jbw.write_all(&line)?;
            jbw.write_all(b"\n")?;
            jhash.update(&line);
            jhash.update(b"\n");
            jbytes += line.len() as u64 + 1;

            let ftype = e.mode & libc::S_IFMT;
            if ftype == libc::S_IFDIR { dirs += 1; } else if ftype == libc::S_IFLNK { syms += 1; } else if ftype == libc::S_IFREG { files += 1; }
            if !e.err.is_empty() { errs += 1; }
            count += 1;

            if let Some(bw) = &mut ebw {
                let path_ev = if e.path == "/" { format!("{vol_name}:\\") } else {
                    format!("{vol_name}:\\{}", e.path.trim_start_matches('/').replace('/', "\\"))
                };
                let base = e.path.rsplit('/').next().unwrap_or("");
                let attrs: u32 = (if ftype == libc::S_IFDIR { 0x10 } else if e.mode & 0o200 == 0 { 0x01 } else { 0x80 })
                    | if base.starts_with('.') { 0x02 } else { 0 };
                let mft = if e.mtime_ns > 0 { e.mtime_ns / 100 + 116_444_736_000_000_000 } else { 0 };
                let bft = if e.btime_ns > 0 { e.btime_ns / 100 + 116_444_736_000_000_000 } else if e.ctime_ns > 0 { e.ctime_ns / 100 + 116_444_736_000_000_000 } else { 0 };
                let row = format!("{},{},{},{},{}\r\n", csv_quote(&path_ev), e.size, mft, bft, attrs);
                bw.write_all(row.as_bytes())?;
                ehash.update(row.as_bytes());
            }
        }
        jbw.flush()?;
        drop(jbw);
        if let Some(mut bw) = ebw { bw.flush()?; drop(bw); }
        Ok((count, files, dirs, syms, errs, jhash.finalize_hex(), ehash.finalize_hex(), jbytes, start.elapsed().as_millis() as u64))
    });

    for h in handles { let _ = h.join(); }
    let res = consumer.join().unwrap_or_else(|_| Ok((0, 0, 0, 0, 0, String::new(), String::new(), 0, start.elapsed().as_millis() as u64)));
    let (count, files, dirs, syms, errs, jsha, esha, _jbytes, elapsed) = match res { Ok(v) => v, Err(e) => {
        ctx.log_err("FILESYSTEM", "FILESYSTEM", "failed", "error", format!("index writer failed: {e}"), None);
        (0, 0, 0, 0, 0, String::new(), String::new(), 0, start.elapsed().as_millis() as u64)
    } };

    let partial = ctx.cancel.is_cancelled();
    ctx.push_external_artifact(jsonl_rel, Some(&format!("L0 walk of {}", root_logical)), count_for_bytes(&ctx.evidence_dir.join(jsonl_rel)), jsha, None, false, false, partial, Some("L0 metadata index (jsonl); truth source"));
    if let Some(r) = efu_rel {
        let p = ctx.evidence_dir.join(r);
        let sz = std::fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
        if count > 0 || sz > 0 {
            ctx.push_external_artifact(r, Some("L0 derived EFU view"), sz, esha, None, false, false, partial, Some("Derived EFU view for Everything; JSONL is authoritative"));
        }
    }
    ctx.flush_stream();

    let _ = ctx.write_json("inventory/index_summary.json", &json!({
        "target_logical": root_logical,
        "offline_root": ctx.opts.offline_root,
        "entries": count, "files": files, "dirs": dirs, "symlinks": syms, "errors": errs,
        "excludes": excludes, "xdev": xdev,
        "partial_cancelled": partial,
        "elapsed_ms": elapsed,
        "self_output_dir_excluded": ctx.evidence_dir.to_string_lossy(),
    }), None, false);

}

fn count_for_bytes(p: &Path) -> u64 {
    std::fs::metadata(p).map(|m| m.len()).unwrap_or(0)
}

fn csv_formula_guard(s: &str) -> String {
    if s.starts_with('=') || s.starts_with('+') || s.starts_with('-') || s.starts_with('@') || s.starts_with('\t') || s.starts_with('\r') {
        format!("'{s}")
    } else {
        s.to_string()
    }
}

fn csv_quote(s: &str) -> String {
    if s.contains(',') || s.contains('"') || s.contains('\n') || s.contains('\r') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else { s.to_string() }
}

pub fn full_etc(ctx: &mut CollectorContext) {
    let st = ctx.mirror_into("/etc", "raw", 1024 << 20, 16 << 20, false, None);
    let _ = ctx.write_json("inventory/full_etc_summary.json", &json!({
        "files_copied": st.copied, "bytes_copied": st.bytes, "sensitive_or_budget_skipped": st.budget_skipped,
        "missing_root": st.missing_paths, "failed": st.failed,
        "note": "Sensitive credential/private-key filenames are skipped when --sensitive metadata-only",
    }), Some("/etc"), false);
}

pub fn user_xattr(ctx: &mut CollectorContext) {
    let mut rows = Vec::new();
    let mut checked = 0u64;
    let max_files = 200_000u64;

    for root in ["/home", "/root", "/tmp"] {
        let rp = ctx.resolve_src(root);
        if !rp.is_dir() { continue; }
        let mut stack = vec![(rp, 0usize)];
        while let Some((d, depth)) = stack.pop() {
            if checked >= max_files || ctx.cancel.is_cancelled() { break; }
            if depth > 4 { continue; }
            if let Ok(rd) = std::fs::read_dir(&d) {
                for e in rd.flatten() {
                    let p = e.path();
                    let Ok(lm) = std::fs::symlink_metadata(&p) else { continue };
                    if lm.is_dir() { stack.push((p, depth + 1)); continue; }
                    if !lm.is_file() { continue; }
                    checked += 1;
                    if let Some(vals) = list_user_xattrs(&p) {
                        for (k, v) in vals {
                            let printable = String::from_utf8_lossy(&v).into_owned();
                            rows.push(json!({"path": ctx.logical_of(&p), "xattr": k, "value_text": printable, "value_hex": linuxinfosc_core::hash::hex_lower(&v)}));
                        }
                    }
                }
            }
        }
    }
    let _ = ctx.write_jsonl("filesystem/user_xattr.jsonl", &rows, Some("/home"));
    let _ = ctx.write_json("filesystem/user_xattr_summary.json", &json!({ "files_checked": checked, "user_xattr_entries": rows.len() }), None, false);
}

fn list_user_xattrs(path: &Path) -> Option<Vec<(String, Vec<u8>)>> {
    let c = CString::new(path.as_os_str().as_bytes()).ok()?;
    unsafe {
        let n = libc::llistxattr(c.as_ptr(), std::ptr::null_mut(), 0);
        if n <= 0 { return None; }
        let mut buf = vec![0u8; n as usize];
        let m = libc::llistxattr(c.as_ptr(), buf.as_mut_ptr() as *mut libc::c_char, buf.len());
        if m <= 0 { return None; }
        buf.truncate(m as usize);
        let mut out = Vec::new();
        for name in buf.split(|&b| b == 0).filter(|s| !s.is_empty()) {
            let name_str = String::from_utf8_lossy(name).into_owned();
            if !name_str.starts_with("user.") { continue; }
            let nc = CString::new(name).ok()?;
            let mut vb = vec![0u8; 8192];
            let r = libc::lgetxattr(c.as_ptr(), nc.as_ptr(), vb.as_mut_ptr() as *mut libc::c_void, vb.len());
            if r >= 0 && r <= 8192 {
                vb.truncate(r as usize);
                out.push((name_str, vb));
            }
        }
        Some(out)
    }
}

pub fn recursive(ctx: &mut CollectorContext) {
    let mut stack = vec![ctx.resolve_src("/")];
    let rootp = ctx.resolve_src("/");
    let outc = std::fs::canonicalize(&ctx.evidence_dir).unwrap_or_else(|_| ctx.evidence_dir.clone());
    let max_rows = 5_000_000u64;
    let count = std::cell::Cell::new(0u64);
    let dest_rel = "inventory/inventory_recursive.csv";
    let cancel_tok = ctx.cancel.clone();
    let res = ctx.write_streaming(dest_rel, Some("/ (full recursive walk)"), false, false, false, |hw| {
        hw.write_all(b"path,size,mode,mtime_ns,ino\n").map_err(|e| linuxinfosc_core::CollectError::io("write csv hdr", &e))?;
        while let Some(d) = stack.pop() {
            if cancel_tok.is_cancelled() || count.get() >= max_rows { break; }
            let Ok(rd) = std::fs::read_dir(&d) else { continue };
            for e in rd.flatten() {
                if count.get() >= max_rows || cancel_tok.is_cancelled() { break; }
                let p = e.path();
                if p.starts_with(&outc) { continue; }
                let lp = p.to_string_lossy();
                if lp.starts_with("/proc/") || lp.starts_with("/sys/") || lp.starts_with("/dev/") { continue; }
                let Ok(lm) = std::fs::symlink_metadata(&p) else { continue };
                if lm.is_dir() { stack.push(p.clone()); }
                let disp = format!("/{}", p.strip_prefix(&rootp).unwrap_or(&p).to_string_lossy());
                let disp = csv_formula_guard(&disp);
                let esc = disp.replace('"', "\"\"");
                let row = format!("\"{}\",{},{},{},{}\n", esc, lm.len(), lm.mode(), lm.mtime(), lm.ino());
                hw.write_all(row.as_bytes()).map_err(|e| linuxinfosc_core::CollectError::io("write csv row", &e))?;
                count.set(count.get() + 1);
            }
        }
        Ok(())
    });
    let written = res.unwrap_or(0);
    let _ = ctx.write_json("inventory/recursive_summary.json", &json!({ "rows_written": count.get(), "csv_file_bytes": written, "max_rows_cap": max_rows }), None, false);
}

// ---- Experimental read-only ext4 raw inode / extent / directory scanner ----

#[derive(Debug, Clone, Copy)]
struct ExtSuper {
    block_size: u64,
    inode_size: u64,
    inodes_count: u32,
    inodes_per_group: u32,
    desc_size: u64,
    is_64bit: bool,
}

fn read_at_exact(f: &File, offset: u64, len: usize) -> std::io::Result<Vec<u8>> {
    let mut out = vec![0u8; len];
    let mut done = 0usize;
    while done < len {
        let n = f.read_at(&mut out[done..], offset + done as u64)?;
        if n == 0 { return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "short block device read")); }
        done += n;
    }
    Ok(out)
}

fn parse_ext_super(sb: &[u8]) -> Option<ExtSuper> {
    if sb.len() < 1024 { return None; }
    let magic = u16::from_le_bytes([sb[56], sb[57]]);
    if magic != 0xEF53 { return None; }
    let log_bs = u32::from_le_bytes(sb[24..28].try_into().ok()?);
    if log_bs > 6 { return None; }
    let block_size = 1024u64 << log_bs;
    let is_64bit = (u32::from_le_bytes(sb[96..100].try_into().ok()?) & 0x80) != 0;
    let desc_size = if is_64bit { u16::from_le_bytes([sb[254], sb[255]]).max(32) as u64 } else { 32 };
    Some(ExtSuper {
        block_size,
        inode_size: u16::from_le_bytes([sb[88], sb[89]]).max(128) as u64,
        inodes_count: u32::from_le_bytes(sb[0..4].try_into().ok()?),
        inodes_per_group: u32::from_le_bytes(sb[40..44].try_into().ok()?),
        desc_size,
        is_64bit,
    })
}

fn inode_table_block_for_group(f: &File, super_b: &ExtSuper, group: u64, gdt_first_block: u64) -> Option<u64> {
    let gd_off = gdt_first_block * super_b.block_size + group * super_b.desc_size;
    let gd = read_at_exact(f, gd_off, super_b.desc_size as usize).ok()?;
    if gd.len() < 12 { return None; }
    let lo = u32::from_le_bytes(gd[8..12].try_into().ok()?) as u64;
    let hi = if super_b.is_64bit && super_b.desc_size >= 64 && gd.len() >= 44 {
        u32::from_le_bytes(gd[40..44].try_into().ok()?) as u64
    } else { 0 };
    Some((hi << 32) | lo)
}

fn extent_blocks_in_node(node: &[u8], f: &File, super_b: &ExtSuper, depth_guard: usize, out: &mut Vec<(u32, u64, u32)>) {
    if depth_guard > 5 || node.len() < 12 { return; }
    let magic = u16::from_le_bytes([node[0], node[1]]);
    if magic != 0xf30a { return; }
    let entries = u16::from_le_bytes([node[2], node[3]]) as usize;
    let depth = u16::from_le_bytes([node[6], node[7]]) as usize;
    if 12 + entries * 12 > node.len() { return; }
    for i in 0..entries {
        let p = 12 + i * 12;
        if depth == 0 {
            let logical = u32::from_le_bytes(node[p..p + 4].try_into().unwrap());
            let mut len = u16::from_le_bytes([node[p + 4], node[p + 5]]) as u32;
            if len > 32768 { len = 32768; } // unwritten extent flag encoding
            let hi = u16::from_le_bytes([node[p + 6], node[p + 7]]) as u64;
            let lo = u32::from_le_bytes(node[p + 8..p + 12].try_into().unwrap()) as u64;
            out.push((logical, (hi << 32) | lo, len));
        } else {
            let lo = u32::from_le_bytes(node[p + 4..p + 8].try_into().unwrap()) as u64;
            let hi = u16::from_le_bytes([node[p + 8], node[p + 9]]) as u64;
            let child_block = (hi << 32) | lo;
            if child_block == 0 || child_block * super_b.block_size > 1 << 50 { continue; }
            if let Ok(child) = read_at_exact(f, child_block * super_b.block_size, super_b.block_size as usize) {
                extent_blocks_in_node(&child, f, super_b, depth_guard + 1, out);
            }
        }
    }
}

fn read_inode_bytes(f: &File, super_b: &ExtSuper, ino: u32, gdt_block: u64, group_cache: &mut HashMap<u64, u64>) -> Option<Vec<u8>> {
    if ino == 0 || ino > super_b.inodes_count { return None; }
    let zero_based = ino as u64 - 1;
    let group = zero_based / super_b.inodes_per_group as u64;
    let local_idx = zero_based % super_b.inodes_per_group as u64;
    let table_block = if let Some(&b) = group_cache.get(&group) {
        b
    } else {
        let b = inode_table_block_for_group(f, super_b, group, gdt_block)?;
        group_cache.insert(group, b);
        b
    };
    let off = table_block * super_b.block_size + local_idx * super_b.inode_size;
    read_at_exact(f, off, super_b.inode_size as usize).ok()
}

pub fn ext_raw(ctx: &mut CollectorContext) {
    let Some(dev_path) = &ctx.opts.raw_device else {
        ctx.emit_job_status(ArtifactStatus::NotApplicable, Some("NOT_APPLICABLE"), Some("filesystem.ext_raw is an opt-in offline mode collector; pass --raw-device <ext4 block device or image file>"));
        return;
    };
    let resolved_dev = if ctx.opts.offline_root.is_some() && !dev_path.exists() {
        ctx.resolve_src(&dev_path.to_string_lossy())
    } else { dev_path.clone() };
    if !resolved_dev.exists() {
        ctx.emit_job_status(ArtifactStatus::Failed, Some("FILE_ABSENT"), Some(&format!("raw device path not found: {}", resolved_dev.display())));
        return;
    }

    let f = match OpenOptions::new().read(true).write(false).open(&resolved_dev) {
        Ok(f) => f,
        Err(e) => {
            ctx.fail_io("open raw device read-only", &resolved_dev, e);
            ctx.emit_job_status(ArtifactStatus::NotApplicable, Some("CAP_MISSING"), Some("cannot open raw device read-only"));
            return;
        }
    };

    let sb_buf = match read_at_exact(&f, 1024, 1024) {
        Ok(b) => b,
        Err(e) => {
            ctx.emit_job_status(ArtifactStatus::NotApplicable, Some("FILESYSTEM"), Some(&format!("cannot read ext superblock at offset 1024: {e}")));
            return;
        }
    };
    let Some(sb) = parse_ext_super(&sb_buf) else {
        ctx.emit_job_status(ArtifactStatus::NotApplicable, Some("NOT_APPLICABLE"), Some("superblock magic is not 0xEF53 (not ext2/3/4 filesystem)"));
        return;
    };
    let gdt_first_block: u64 = if sb.block_size == 1024 { 2 } else { 1 };

    let out_dir = ctx.evidence_dir.join("filesystem");
    std::fs::create_dir_all(&out_dir).ok();
    let ino_rel = "filesystem/ext_inodes.jsonl";
    let dir_rel = "filesystem/ext_dir_entries.jsonl";
    let mut ino_bw = BufWriter::with_capacity(256 * 1024, File::create(out_dir.join("ext_inodes.jsonl")).unwrap());
    let mut dir_bw = BufWriter::with_capacity(256 * 1024, File::create(out_dir.join("ext_dir_entries.jsonl")).unwrap());
    let mut ino_hash = HashKind::sha256();
    let mut dir_hash = HashKind::sha256();

    let total_inodes = (sb.inodes_count as u64).min(2_000_000);
    let mut group_cache: HashMap<u64, u64> = HashMap::new();
    let mut ino_records = 0u64;
    let mut nonzero_inodes = 0u64;
    let mut dir_entries_count = 0u64;
    let mut dir_inode_ids: Vec<u32> = Vec::new();
    let start = Instant::now();

    for ino in 1..=total_inodes {
        if ino % 256 == 0 && (ctx.cancel.is_cancelled() || start.elapsed() > Duration::from_secs(240)) {
            break;
        }
        let Some(ib) = read_inode_bytes(&f, &sb, ino as u32, gdt_first_block, &mut group_cache) else { continue };
        if ib.len() < 100 { continue; }
        let mode = u16::from_le_bytes([ib[0], ib[1]]) as u32;
        let dtime = u32::from_le_bytes(ib[20..24].try_into().unwrap());
        let links = u16::from_le_bytes(ib[26..27 + 1].try_into().unwrap());
        let flags = u32::from_le_bytes(ib[32..36].try_into().unwrap());
        let size_lo = u32::from_le_bytes(ib[4..8].try_into().unwrap()) as u64;
        let size_hi = u32::from_le_bytes(ib[108..112].try_into().unwrap()) as u64;
        let is_dir = (mode & 0o170000) == 0o040000;
        let size = if !is_dir { size_lo | (size_hi << 32) } else { size_lo as u64 };
        let allocated = mode != 0 || links > 0;
        if !allocated && dtime == 0 && mode == 0 { continue; }

        let kind_name = if is_dir { "dir" } else if (mode & 0o170000) == 0o100000 { "regular" } else if (mode & 0o170000) == 0o120000 { "symlink" } else { "other" };
        let row = json!({
            "type": "inode", "ino": ino, "mode_octal": format!("{:o}", mode & 0o7777), "file_kind": kind_name,
            "size": size, "dtime_epoch": dtime, "links_count": links, "extents_flag": (flags & 0x80000) != 0,
            "deleted_or_unlinked": dtime > 0 || links == 0,
        });
        if let Ok(b) = serde_json::to_vec(&row) {
            ino_bw.write_all(&b).ok();
            ino_bw.write_all(b"\n").ok();
            ino_hash.update(&b); ino_hash.update(b"\n");
            ino_records += 1;
        }
        nonzero_inodes += 1;
        if is_dir && (flags & 0x80000) != 0 {
            dir_inode_ids.push(ino as u32);
        }
    }

    // Collect directory entries per block for best-effort path reconstruction and raw listing
    let mut all_dirents: Vec<(u32, u32, String, u8)> = Vec::new(); // (parent_ino, child_ino, name, ftype)
    for &dino in &dir_inode_ids {
        if ctx.cancel.is_cancelled() { break; }
        let Some(ib) = read_inode_bytes(&f, &sb, dino, gdt_first_block, &mut group_cache) else { continue };
        let mut extents = Vec::new();
        extent_blocks_in_node(&ib[40..100], &f, &sb, 0, &mut extents);
        for (lblk, pblk, len) in extents {
            for b in 0..len as u64 {
                let disk_off = (pblk + b) * sb.block_size;
                let Ok(buf) = read_at_exact(&f, disk_off, sb.block_size as usize) else { continue };
                let mut pos = 0usize;
                while pos + 8 <= buf.len() {
                    let child_ino = u32::from_le_bytes(buf[pos..pos + 4].try_into().unwrap());
                    let rec_len = u16::from_le_bytes(buf[pos + 4..pos + 6].try_into().unwrap()) as usize;
                    let name_len = buf[pos + 6] as usize;
                    let ftype = buf[pos + 7];
                    if rec_len < 8 || rec_len % 4 != 0 || pos + rec_len > buf.len() || name_len > rec_len - 8 {
                        break;
                    }
                    if child_ino != 0 && name_len > 0 && name_len <= 255 && ftype <= 7 {
                        let name = String::from_utf8_lossy(&buf[pos + 8..pos + 8 + name_len]).into_owned();
                        if name != "." && name != ".." {
                            all_dirents.push((dino, child_ino, name.clone(), ftype));
                            let row = json!({"type": "dir_entry", "parent_ino": dino, "child_ino": child_ino, "name": name, "file_type": ftype, "logical_block": lblk + b as u32});
                            if let Ok(bs) = serde_json::to_vec(&row) {
                                dir_bw.write_all(&bs).ok();
                                dir_bw.write_all(b"\n").ok();
                                dir_hash.update(&bs); dir_hash.update(b"\n");
                                dir_entries_count += 1;
                            }
                        }
                    }
                    pos += rec_len;
                }
            }
        }
    }

    ino_bw.flush().ok();
    dir_bw.flush().ok();
    drop(ino_bw);
    drop(dir_bw);

    // Best-effort path map from root inode 2 (only non-cycle BFS)
    let mut paths: HashMap<u32, String> = HashMap::new();
    paths.insert(2, "/".to_string());
    let mut changed = true;
    let mut rounds = 0;
    while changed && rounds < 16 {
        changed = false;
        rounds += 1;
        for (parent, child, name, _) in &all_dirents {
            if paths.contains_key(child) { continue; }
            if let Some(pp) = paths.get(parent) {
                let np = if pp == "/" { format!("/{name}") } else { format!("{pp}/{name}") };
                paths.insert(*child, np);
                changed = true;
            }
        }
    }

    ctx.push_external_artifact(ino_rel, Some(&resolved_dev.to_string_lossy()), count_file(&ctx.evidence_dir.join(ino_rel)), ino_hash.finalize_hex(), None, false, false, false, Some("Raw ext4 inode table records (allocated and dtime-marked)"));
    ctx.push_external_artifact(dir_rel, Some(&resolved_dev.to_string_lossy()), count_file(&ctx.evidence_dir.join(dir_rel)), dir_hash.finalize_hex(), None, false, false, false, Some("Raw ext4 directory entries per extent block"));

    // Write path-mapped subset for quick analysis
    let mapped_path_rel = "filesystem/ext_paths_mapped.jsonl";
    let mut mapped_items = Vec::new();
    for (ino, p) in &paths {
        mapped_items.push(json!({"ino": ino, "path_best_effort": p}));
    }
    mapped_items.sort_by(|a, b| a["path_best_effort"].as_str().cmp(&b["path_best_effort"].as_str()));
    let _ = ctx.write_jsonl(mapped_path_rel, &mapped_items, Some(&resolved_dev.to_string_lossy()));

    let _ = ctx.write_json("filesystem/ext_raw_summary.json", &json!({
        "device_image": resolved_dev.to_string_lossy(),
        "filesystem": "ext (magic 0xEF53 verified)",
        "block_size": sb.block_size, "inode_size": sb.inode_size, "inodes_total_sb": sb.inodes_count,
        "inode_rows_written": ino_records, "inodes_scanned": nonzero_inodes, "directory_inodes_parsed": dir_inode_ids.len(),
        "dir_entries_extracted": dir_entries_count, "paths_mapped_best_effort": paths.len(),
        "consistency_note": "Raw live/offline block read is point-in-time approximate; on mounted RW filesystem blocks can change during scan. Prefer unmounted/offline snapshot or BLKROSET read-only block device.",
    }), Some(&resolved_dev.to_string_lossy()), false);
}

fn count_file(p: &Path) -> u64 {
    std::fs::metadata(p).map(|m| m.len()).unwrap_or(0)
}
