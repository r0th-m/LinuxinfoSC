use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::io::Write as _;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use linuxinfosc_archive::pack_evidence;
use linuxinfosc_collectors::ctx::CollectorContext;
use linuxinfosc_collectors::run_collector;
use linuxinfosc_core::code::{exit, reason};
use linuxinfosc_core::hash::sha256_file;
use linuxinfosc_core::spec::{Profile, RunOpts, SPECS};
use linuxinfosc_core::time::{local_fmt, local_offset_secs_now, local_timezone_name, now_unix_ns, now_unix_secs, rfc3339_utc};
use linuxinfosc_core::{CancelToken, CollectError, Result};
use linuxinfosc_report::{
    read_jsonl, status_counts_summary, write_compat_files, write_json_pretty, write_readable_views,
    write_summary_and_integrity, ArtifactRecord, ArtifactStatus, CollectionLog, ErrorBus, FootprintLog,
    ManifestWriter, RunCounts, RunMeta, SummaryIntegrity, SummaryJson, ArchiveSummary,
};

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct WorkerDone {
    completed_normally: bool,
    panicked: bool,
    error: Option<String>,
    symlinks: Vec<(String, String)>,
    readable: Vec<(String, String)>,
    errors: Vec<linuxinfosc_report::ErrorRecord>,
}

pub fn run_worker_child(opts: RunOpts, id: &str, state_dir: &Path) -> i32 {
    let mut ctx = CollectorContext::new(id, opts.clone(), opts.out_dir.clone(), CancelToken::new());
    let rec_sink = state_dir.join(format!("{id}.records.jsonl"));
    if ctx.enable_stream_sink(rec_sink).is_err() {
        return 2;
    }
    let done_path = state_dir.join(format!("{id}.done.json"));
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        run_collector(&mut ctx);
    }));
    ctx.flush_stream();
    match res {
        Ok(()) => {
            let wd = WorkerDone {
                completed_normally: true,
                panicked: false,
                error: None,
                symlinks: ctx.symlinks,
                readable: ctx.readable,
                errors: ctx.errors,
            };
            let _ = write_json_pretty(&done_path, &wd);
            0
        }
        Err(_) => {
            let wd = WorkerDone {
                completed_normally: false,
                panicked: true,
                error: Some("collector panicked".into()),
                symlinks: ctx.symlinks,
                readable: ctx.readable,
                errors: ctx.errors,
            };
            let _ = write_json_pretty(&done_path, &wd);
            2
        }
    }
}

struct RunControl {
    cancel_flag: Arc<AtomicBool>,
}

static SIG_CANCEL: AtomicBool = AtomicBool::new(false);

pub fn global_signal_flag() -> &'static AtomicBool {
    &SIG_CANCEL
}

extern "C" fn on_signal(_sig: libc::c_int) {
    SIG_CANCEL.store(true, Ordering::SeqCst);
}

pub fn install_signal_handlers() {
    #[cfg(target_os = "linux")]
    unsafe {
        let fp_sig: extern "C" fn(i32) = on_signal;
        libc::signal(libc::SIGINT, fp_sig as usize);
        libc::signal(libc::SIGTERM, fp_sig as usize);
    }
}

pub struct RunResult {
    pub exit_code: i32,
    pub evidence_dir: PathBuf,
    pub zip_path: Option<PathBuf>,
    pub summary: SummaryJson,
}

fn disk_usage(dir: &Path) -> (u64, u64, f64) {
    #[cfg(target_os = "linux")]
    {
        if let Ok(s) = linuxinfosc_platform::oslinux::statvfs_path(dir) {
            return (s.avail_bytes, s.total_bytes, s.avail_fraction);
        }
    }
    (u64::MAX, 1, 1.0)
}

fn disk_thresholds(dir: &Path) -> (u64, u64) {
    let (_a, total, _f) = disk_usage(dir);
    let ten_pct = total / 10;
    let two_gib = 2u64 * 1024 * 1024 * 1024;
    let safety = ten_pct.max(two_gib);
    (safety, two_gib)
}

fn kill_child(child: &mut Child) {
    #[cfg(target_os = "linux")]
    unsafe {
        libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
    }
    let t = Instant::now();
    while t.elapsed() < Duration::from_secs(2) {
        if child.try_wait().ok().flatten().is_some() {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    #[cfg(target_os = "linux")]
    unsafe {
        libc::kill(child.id() as libc::pid_t, libc::SIGKILL);
    }
    let _ = child.kill();
    let _ = child.wait();
}

fn priority_in_phase(id: &str) -> u32 {
    match id {
        "volatile.system" => 0,
        "volatile.time_sync" => 1,
        "volatile.dmesg" => 2,
        "volatile.processes" => 3,
        "volatile.network_sockets" => 4,
        "volatile.login_sessions" => 5,
        "volatile.pid_hidden_check" => 6,
        "volatile.process_tree" => 10,
        "inventory.kernel_meta" => 0,
        _ => 5,
    }
}

pub fn run(opts: RunOpts, external_cancel: Arc<AtomicBool>) -> Result<RunResult> {
    fs::create_dir_all(&opts.out_dir).map_err(|e| CollectError::io("create output dir", &e))?;
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&opts.out_dir, fs::Permissions::from_mode(0o700));
    }
    let evidence_dir = opts.out_dir.clone();
    let canonical_ev = fs::canonicalize(&evidence_dir).unwrap_or_else(|_| evidence_dir.clone());

    let opts = opts;

    let safety_line = disk_thresholds(&evidence_dir).0;
    let hard_floor = disk_thresholds(&evidence_dir).1;
    let (avail0, _total0, _f0) = disk_usage(&evidence_dir);
    if avail0 < safety_line && !opts.ack_disk_low {
        let msg = format!("output filesystem available space {avail0} bytes below safety line {safety_line} (use --ack-disk-low to override)");
        let summary = minimal_fatal_summary(&opts, &evidence_dir, &msg, exit::FATAL);
        return Ok(RunResult { exit_code: exit::FATAL, evidence_dir: canonical_ev, zip_path: None, summary });
    }

    let log = CollectionLog::create(&evidence_dir)?;
    log.line(&format!("collection started profile={} zip={}", opts.profile.as_str(), opts.zip));
    let started_epoch = now_unix_secs();
    let started_utc = rfc3339_utc(started_epoch);
    let tz_off = local_offset_secs_now();
    let tz_name = local_timezone_name();
    let host = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_else(|_| "unknown".into()).trim().to_string();
    let ip = current_ip_string();
    let run_id = format!("{:x}-{}", now_unix_ns(), std::process::id());

    let fp = FootprintLog::create(&evidence_dir, &opts.tool_version, &host, &ip)?;
    fp.native(&format!("collect start profile={} zip={}", opts.profile.as_str(), opts.zip), tz_off);

    let mf_writer = ManifestWriter::create(&evidence_dir)?;
    let err_bus = Arc::new(ErrorBus::new());
    let state_dir = evidence_dir.join(".sched_state");
    fs::create_dir_all(&state_dir).ok();
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700));
    }

    let cancel_token = CancelToken::new();
    let ctrl = Arc::new(RunControl {
        cancel_flag: external_cancel,
    });

    let mut selected: Vec<&'static linuxinfosc_core::spec::CollectorSpec> = SPECS.iter().filter(|s| s.selected(&opts)).collect();
    selected.sort_by_key(|s| (s.phase, priority_in_phase(s.id), s.id));

    let mut all_records: Vec<ArtifactRecord> = Vec::new();
    let mut all_errors: Vec<linuxinfosc_report::ErrorRecord> = Vec::new();
    let mut all_symlinks: Vec<(String, String)> = Vec::new();
    let mut all_readable: Vec<(String, String)> = Vec::new();
    let mut job_times: HashMap<String, (u64, bool, bool)> = HashMap::new(); // id -> (ms, timed_out, aborted)

    let mut aborted = false;
    let mut abort_reason: Option<String> = None;
    let mut disk_low_stopped = false;

    for spec in &selected {
        if ctrl.cancel_flag.load(Ordering::SeqCst) || global_signal_flag().load(Ordering::SeqCst) {
            aborted = true;
            abort_reason = Some("user_cancelled".into());
            cancel_token.cancel();
            break;
        }
        let (av, _, _) = disk_usage(&evidence_dir);
        let floor = if opts.ack_disk_low { hard_floor } else { safety_line };
        if av < floor {
            disk_low_stopped = true;
            abort_reason = Some(reason::DISK_LOW.to_string());
            log.line(&format!("DISK_LOW stop launching new jobs: avail={} floor={}", av, floor));
            cancel_token.cancel();
            break;
        }

        let job_start = Instant::now();
        log.line(&format!("job start {} timeout_ms={}", spec.id, spec.timeout_ms(&opts)));
        fp.native(&format!("job start {}", spec.id), tz_off);

        let isolated = !opts.no_isolate;
        let mut timed_out = false;
        let mut job_aborted = false;

        if isolated {
            let mut attempt = 0;
            loop {
                attempt += 1;
                timed_out = false;
                job_aborted = false;
                run_isolated_job(spec.id, &opts, &evidence_dir, &state_dir, &cancel_token, &ctrl.cancel_flag, spec.timeout_ms(&opts), hard_floor, &evidence_dir, &mut timed_out, &mut job_aborted, &mut all_records, &mut all_errors, &mut all_symlinks, &mut all_readable, &log);
                if timed_out && opts.on_timeout == "retry" && attempt < 2 {
                    log.line(&format!("on-timeout=retry retrying job {} once", spec.id));
                    continue;
                }
                break;
            }
        } else {
            let mut ctx = CollectorContext::new(spec.id, opts.clone(), evidence_dir.clone(), cancel_token.clone());
            ctx.shared_log_bytes = Arc::new(std::sync::atomic::AtomicU64::new(0));
            let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run_collector(&mut ctx)));
            if res.is_err() {
                all_errors.push(linuxinfosc_report::json_error("WORKER_CRASH", "SCHEMA", "failed", "error", spec.id, "in-process collector panic caught".into()));
                ctx.emit_job_status(ArtifactStatus::Failed, Some("WORKER_CRASH"), Some("in-process collector panicked"));
            }
            all_errors.extend(ctx.errors.clone());
            all_symlinks.extend(ctx.symlinks.clone());
            all_readable.extend(ctx.readable.clone());
            all_records.extend(ctx.records);
        }

        // If on_timeout == abort and timed_out, abort remaining jobs
        if timed_out && opts.on_timeout == "abort" {
            aborted = true;
            abort_reason = Some(format!("timeout_abort:{}", spec.id));
            cancel_token.cancel();
        }
        if job_aborted {
            aborted = true;
            abort_reason = Some("cancelled".into());
        }

        let dur_ms = job_start.elapsed().as_millis() as u64;
        job_times.insert(spec.id.to_string(), (dur_ms, timed_out, job_aborted));
        log.line(&format!("job end {} ms={} timed_out={}", spec.id, dur_ms, timed_out));
        fp.native(&format!("job end {} ms={} timed_out={}", spec.id, dur_ms, timed_out), tz_off);
    }

    if ctrl.cancel_flag.load(Ordering::SeqCst) || global_signal_flag().load(Ordering::SeqCst) {
        aborted = true;
        if abort_reason.is_none() { abort_reason = Some("user_cancelled".into()); }
    }

    // Deduplicate / normalize manifest records so path uniqueness and sha256 match actual files on disk
    normalize_records(&evidence_dir, &mut all_records);

    let manifest_records = all_records.clone();
    for r in &manifest_records {
        mf_writer.append(r)?;
    }
    mf_writer.rewrite_all(&manifest_records)?;
    mf_writer.finish()?;
    err_bus.write_file(&evidence_dir.join("errors.jsonl"))?;
    // Write per-context errors collected in all_errors
    {
        let tmp_err = evidence_dir.join("errors.jsonl.tmp");
        {
            let f = File::create(&tmp_err)?;
            let mut w = std::io::BufWriter::new(f);
            for e in &all_errors {
                use std::io::Write;
                serde_json::to_writer(&mut w, e)?;
                w.write_all(b"\n")?;
            }
            w.flush()?;
        }
        fs::rename(&tmp_err, evidence_dir.join("errors.jsonl"))?;
    }

    // Merge readable sections by unique name (combine duplicates)
    let mut readable_map: BTreeMap<String, String> = BTreeMap::new();
    for (k, v) in all_readable {
        readable_map.entry(k).and_modify(|e| { e.push('\n'); e.push_str(&v); }).or_insert(v);
    }
    let readable_vec: Vec<(String, String)> = readable_map.into_iter().collect();
    write_readable_views(&evidence_dir, &readable_vec)?;

    let ended_epoch = now_unix_secs();
    let run_meta = RunMeta {
        host: host.clone(),
        ip: ip.clone(),
        hostname: host.clone(),
        started_epoch,
        ended_epoch,
        started_utc: started_utc.clone(),
        timezone: tz_name.clone(),
        tz_offset_sec: tz_off,
        uid: current_uid(),
        gid: current_gid(),
        caps_eff: current_cap_eff(),
        selinux_mode: current_selinux(),
        is_container: is_container(),
        boot_id: std::fs::read_to_string("/proc/sys/kernel/random/boot_id").ok().map(|s| s.trim().to_string()),
        non_root: current_uid() != 0,
    };

    // Archive before compat hash manifest so manifest.jsonl includes in_archive flags and final summary reflects archive
    let mut archive_summary = ArchiveSummary {
        enabled: opts.zip, path: None, custody_path: None, verified: false,
        skipped_reason: None, sha256: None, size: None,
    };
    let mut archive_failed = false;
    let mut zip_path_opt = None;

    if opts.zip {
        let (av_now, _, _) = disk_usage(&evidence_dir);
        if av_now < hard_floor {
            archive_summary.skipped_reason = Some(reason::DISK_LOW.to_string());
            log.line("archive skipped due to low disk before pack");
        } else {
            fp.native("archive pack start (Zip64)", tz_off);
            let zip_path = sibling_zip_path(&evidence_dir);
            match pack_evidence(&evidence_dir, &zip_path, &mut all_records, &run_id, &opts.tool_version, opts.profile.as_str(), &host) {
                Ok(ci) => {
                    mf_writer.rewrite_all(&all_records)?;
                    let sidecar = linuxinfosc_archive::default_custody_sidecar(&zip_path);
                    mf_writer.rewrite_all(&all_records)?;
                    let mut ci2 = ci.clone();
                    ci2.manifest_root_sha256 = sha256_file(&evidence_dir.join("manifest.jsonl")).ok();
                    ci2.evidence_root_sha256 = Some(linuxinfosc_report::compute_evidence_root(&all_records));
                    let sidecar_p = linuxinfosc_archive::default_custody_sidecar(&zip_path);
                    let _ = write_json_pretty(&sidecar_p, &ci2);
                    let _ = write_json_pretty(&evidence_dir.join("custody.json"), &ci2);
                    archive_summary.verified = ci.closure.verified;
                    archive_summary.sha256 = ci.archive_sha256.clone();
                    archive_summary.size = Some(ci.archive_size);
                    archive_summary.path = Some(zip_path.to_string_lossy().into_owned());
                    archive_summary.custody_path = Some(sidecar.to_string_lossy().into_owned());
                    zip_path_opt = Some(zip_path);
                    log.line(&format!("archive packed verified={}", ci.closure.verified));
                    if !ci.closure.verified { archive_failed = true; }
                }
                Err(e) => {
                    archive_summary.skipped_reason = Some(format!("ARCHIVE_ERROR: {}", e.message));
                    archive_failed = true;
                    log.line(&format!("archive failed: {e}"));
                }
            }
        }
    }

    // Write compat files after manifest.jsonl is final (compat files are outside evidence closure)
    let _ = write_compat_files(&evidence_dir, &run_meta, &all_records, &all_errors, &all_symlinks, opts.zip || opts.profile == Profile::Strict);
    fp.flush();

    let counts = RunCounts::from_records(&all_records);
    let mut collectors_map = BTreeMap::new();
    for spec in &selected {
        let (dur, timed_out, ab) = job_times.get(spec.id).copied().unwrap_or((0, false, false));
        let errs_for_id = all_errors.iter().filter(|e| e.collector == spec.id && e.action == "failed").count();
        let mut cs = status_counts_summary(spec.id, &all_records, errs_for_id, dur, timed_out);
        if ab && cs.status != "DEGRADED" {
            cs.status = "DEGRADED".into();
        }
        collectors_map.insert(spec.id.to_string(), cs);
    }

    let top_errors: Vec<String> = all_errors.iter().filter(|e| e.severity == "error").take(10).map(|e| format!("{}: {}", e.collector, e.message)).collect();

    let exit_code = if archive_failed {
        exit::ARCHIVE
    } else if aborted {
        exit::ABORTED
    } else if counts.failed > 0 || counts.skipped > 0 {
        exit::PARTIAL
    } else {
        exit::OK
    };
    if !archive_failed && exit_code == exit::PARTIAL {
        // not_applicable never increments skipped in RunCounts; only explicit skipped/failed/partial? Check partial:
    }

    log.line(&format!("collection finalize exit_code={}", exit_code));
    log.flush();

    let mut summary = SummaryJson {
        schema_version: "1.0".into(),
        tool: "linuxinfosc".into(),
        tool_version: opts.tool_version.clone(),
        run_id: run_id.clone(),
        profile: opts.profile.as_str().to_string(),
        host: host.clone(),
        ip: ip.clone(),
        pid: std::process::id(),
        uid: current_uid(),
        gid: current_gid(),
        hostname: host,
        started_utc,
        ended_utc: rfc3339_utc(ended_epoch),
        started_local: local_fmt(started_epoch, tz_off),
        timezone: tz_name,
        tz_offset: linuxinfosc_core::time::format_tz_offset(tz_off),
        elapsed_ms: (ended_epoch - started_epoch).max(0) as u64 * 1000,
        boot_id: run_meta.boot_id.clone(),
        is_container: run_meta.is_container,
        root_or_privileged: run_meta.uid == 0,
        os_release: std::fs::read_to_string("/etc/os-release").ok().and_then(|t| {
            t.lines().find_map(|l| l.trim().strip_prefix("PRETTY_NAME=").map(|s| s.trim_matches('"').to_string()))
        }).unwrap_or_default(),
        kernel_release: std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default().trim().to_string(),
        arch: std::env::consts::ARCH.to_string(),
        exit_code,
        exit_reason: abort_reason.or_else(|| if archive_failed { Some("ARCHIVE_ERROR".into()) } else { None }),
        aborted,
        disk_low_stopped,
        counts,
        collectors: collectors_map,
        hash_mode: if opts.profile == Profile::Strict || opts.zip { "INLINE_SHA256_ALL_COPIED".into() } else { "INLINE_SHA256_ALL_COPIED".into() },
        integrity: SummaryIntegrity {
            manifest_sha256: None, errors_sha256: None, collection_log_sha256: None, evidence_root_sha256: None,
        },
        archive: archive_summary,
        top_errors,
    };
    write_summary_and_integrity(&evidence_dir, &mut summary, &all_records)?;

    // Remove empty scratch directory if all worker files were cleaned
    let _ = fs::remove_dir(&state_dir);

    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::PermissionsExt;
        enforce_evidence_permissions(&evidence_dir);
        if let Some(zp) = &zip_path_opt {
            let _ = fs::set_permissions(zp, fs::Permissions::from_mode(0o600));
        }
        if let Some(cp) = &summary.archive.custody_path {
            let _ = fs::set_permissions(cp, fs::Permissions::from_mode(0o600));
        }
    }

    Ok(RunResult { exit_code, evidence_dir: canonical_ev, zip_path: zip_path_opt, summary })
}

#[cfg(target_os = "linux")]
fn enforce_evidence_permissions(root: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(root, fs::Permissions::from_mode(0o700));
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        if let Ok(rd) = fs::read_dir(&d) {
            for e in rd.flatten() {
                let p = e.path();
                let Ok(lm) = fs::symlink_metadata(&p) else { continue };
                if lm.file_type().is_symlink() { continue; }
                if lm.is_dir() {
                    let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o700));
                    stack.push(p);
                } else if lm.is_file() {
                    let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o600));
                }
            }
        }
    }
}

fn run_isolated_job(
    id: &str,
    opts: &RunOpts,
    evidence_dir: &Path,
    state_dir: &Path,
    cancel_token: &CancelToken,
    global_cancel: &Arc<AtomicBool>,
    timeout_ms: u64,
    hard_floor: u64,
    _ev_check: &Path,
    timed_out: &mut bool,
    job_aborted: &mut bool,
    all_records: &mut Vec<ArtifactRecord>,
    all_errors: &mut Vec<linuxinfosc_report::ErrorRecord>,
    all_symlinks: &mut Vec<(String, String)>,
    all_readable: &mut Vec<(String, String)>,
    log: &CollectionLog,
) {
    let opt_file = state_dir.join(format!("{id}.opts.json"));
    let done_file = state_dir.join(format!("{id}.done.json"));
    let rec_file = state_dir.join(format!("{id}.records.jsonl"));
    for f in [&opt_file, &done_file, &rec_file] {
        let _ = fs::remove_file(f);
    }
    if let Err(e) = write_json_pretty(&opt_file, opts) {
        all_errors.push(linuxinfosc_report::json_error("SCHEMA", "SCHEMA", "failed", "error", id, format!("write worker opts failed: {e}")));
        return;
    }
    let log_file_path = state_dir.join(format!("{id}.stderr.log"));
    let stdout_f = File::create(&log_file_path).ok();
    let stderr_f = stdout_f.as_ref().and_then(|f| f.try_clone().ok());

    let exe = match std::env::current_exe() {
        Ok(e) => e,
        Err(e) => {
            all_errors.push(linuxinfosc_report::json_error("WORKER_CRASH", "SCHEMA", "failed", "error", id, format!("current_exe failed: {e}")));
            return;
        }
    };

    let mut cmd = Command::new(exe);
    cmd.arg("__worker").arg("--job").arg(id).arg("--opts-file").arg(&opt_file).arg("--state-dir").arg(state_dir)
        .stdin(Stdio::null());
    if let Some(f) = stdout_f { cmd.stdout(Stdio::from(f)); }
    if let Some(f) = stderr_f { cmd.stderr(Stdio::from(f)); } else { cmd.stderr(Stdio::null()); }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            all_errors.push(linuxinfosc_report::json_error("WORKER_CRASH", "SCHEMA", "failed", "error", id, format!("spawn worker failed: {e}")));
            return;
        }
    };

    let start = Instant::now();
    let timeout = Duration::from_millis(timeout_ms);
    let mut status: Option<std::process::ExitStatus> = None;

    loop {
        match child.try_wait() {
            Ok(Some(st)) => { status = Some(st); break; }
            Ok(None) => {}
            Err(e) => { log.line(&format!("worker try_wait error {id}: {e}")); break; }
        }
        if global_cancel.load(Ordering::SeqCst) || global_signal_flag().load(Ordering::SeqCst) || cancel_token.is_cancelled() {
            *job_aborted = true;
            cancel_token.cancel();
            kill_child(&mut child);
            break;
        }
        let (av, _, _) = disk_usage(evidence_dir);
        if av < hard_floor {
            log.line(&format!("worker disk hard floor breach {id}: avail={av}"));
            kill_child(&mut child);
            *job_aborted = true;
            break;
        }
        if start.elapsed() >= timeout {
            *timed_out = true;
            log.line(&format!("worker TIMEOUT {id} after {} ms", start.elapsed().as_millis()));
            kill_child(&mut child);
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    if status.is_none() {
        status = child.try_wait().ok().flatten();
    }

    // Collect streamed records (works even if child was killed mid-run)
    if rec_file.exists() {
        if let Ok(recs) = read_jsonl::<ArtifactRecord>(&rec_file) {
            all_records.extend(recs);
        }
    }

    let mut done_ok = false;
    let mut wd_opt: Option<WorkerDone> = None;
    if done_file.exists() {
        if let Ok(txt) = fs::read_to_string(&done_file) {
            if let Ok(wd) = serde_json::from_str::<WorkerDone>(&txt) {
                done_ok = wd.completed_normally;
                wd_opt = Some(wd);
            }
        }
    }

    if let Some(wd) = wd_opt {
        all_symlinks.extend(wd.symlinks);
        all_readable.extend(wd.readable);
        all_errors.extend(wd.errors);
        if wd.panicked {
            all_errors.push(linuxinfosc_report::json_error("WORKER_CRASH", "SCHEMA", "failed", "error", id, "worker panicked; partial records retained".into()));
        }
    }

    if *timed_out {
        let mut r = ArtifactRecord::status_only(id, ArtifactStatus::Skipped, Some("TIMEOUT"), Some(&format!("job exceeded timeout {} ms; partial completed artifacts retained", timeout_ms)));
        r.note = Some(format!("timed out after {} ms", start.elapsed().as_millis()));
        all_records.push(r);
        all_errors.push(linuxinfosc_report::json_error("TIMEOUT", "TIMEOUT", "skipped", "warn", id, format!("timeout after {} ms", timeout_ms)));
    } else if *job_aborted {
        all_records.push(ArtifactRecord::status_only(id, ArtifactStatus::Skipped, Some("CANCELLED"), Some("cancelled by user or safety condition; partial artifacts retained")));
    } else if !done_ok {
        all_errors.push(linuxinfosc_report::json_error("WORKER_CRASH", "SCHEMA", "failed", "error", id, format!("worker did not finish cleanly (status {:?})", status)));
        all_records.push(ArtifactRecord::status_only(id, ArtifactStatus::Failed, Some("WORKER_CRASH"), Some("worker exited abnormally; partial artifacts retained")));
    }

    // Clean worker scratch files for this job
    for f in [&opt_file, &done_file, &rec_file, &log_file_path] {
        let _ = fs::remove_file(f);
    }
}

fn normalize_records(dir: &Path, records: &mut Vec<ArtifactRecord>) {
    // First drop records pointing to non-existent paths or compute actual sha256 on disk
    let mut seen_by_path: HashMap<String, String> = HashMap::new();
    let mut out = Vec::with_capacity(records.len());

    for mut r in records.drain(..) {
        if r.path.is_empty() {
            out.push(r);
            continue;
        }
        let full = dir.join(&r.path);
        let Ok(md) = fs::metadata(&full) else {
            // File no longer on disk -> convert to failed record with empty path
            r.status = ArtifactStatus::Failed;
            r.path = String::new();
            r.note = Some(format!("file missing after job (note={})", r.note.unwrap_or_default()));
            out.push(r);
            continue;
        };
        if !md.is_file() {
            continue;
        }
        let actual_sha = sha256_file(&full).unwrap_or_default();
        let actual_size = md.len();
        if let Some(prev_sha) = seen_by_path.get(&r.path) {
            if prev_sha == &actual_sha {
                // Identical duplicate record for same file path -> drop duplicate manifest row
                continue;
            }
        }
        r.size = actual_size;
        if r.status.is_evidence() {
            r.sha256 = Some(actual_sha.clone());
            r.hash_status = "computed".into();
        }
        seen_by_path.insert(r.path.clone(), actual_sha);
        out.push(r);
    }
    *records = out;
}

fn minimal_fatal_summary(opts: &RunOpts, _dir: &Path, msg: &str, code: i32) -> SummaryJson {
    SummaryJson {
        schema_version: "1.0".into(), tool: "linuxinfosc".into(), tool_version: opts.tool_version.clone(),
        run_id: format!("{:x}", now_unix_ns()), profile: opts.profile.as_str().into(),
        host: std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default().trim().into(),
        ip: String::new(), pid: std::process::id(), uid: current_uid(), gid: current_gid(),
        hostname: String::new(), started_utc: rfc3339_utc(now_unix_secs()), ended_utc: rfc3339_utc(now_unix_secs()),
        started_local: String::new(), timezone: local_timezone_name(), tz_offset: "+0000".into(),
        elapsed_ms: 0, boot_id: None, is_container: false, root_or_privileged: current_uid() == 0,
        os_release: String::new(), kernel_release: String::new(), arch: std::env::consts::ARCH.into(),
        exit_code: code, exit_reason: Some(format!("{}: {msg}", reason::DISK_LOW)), aborted: false, disk_low_stopped: true,
        counts: RunCounts::default(), collectors: BTreeMap::new(), hash_mode: "NONE".into(),
        integrity: SummaryIntegrity { manifest_sha256: None, errors_sha256: None, collection_log_sha256: None, evidence_root_sha256: None },
        archive: ArchiveSummary { enabled: opts.zip, path: None, custody_path: None, verified: false, skipped_reason: Some("DISK_LOW".into()), sha256: None, size: None },
        top_errors: vec![msg.to_string()],
    }
}

fn sibling_zip_path(evidence_dir: &Path) -> PathBuf {
    let parent = evidence_dir.parent().unwrap_or(Path::new("."));
    let base_name = evidence_dir.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "Forensic".into());
    let mut candidate = parent.join(format!("{base_name}.zip"));
    let mut i = 1;
    while candidate.exists() {
        candidate = parent.join(format!("{base_name}_{i:02}.zip"));
        i += 1;
    }
    candidate
}

fn current_uid() -> u32 {
    #[cfg(target_os = "linux")]
    unsafe { libc::getuid() }
    #[cfg(not(target_os = "linux"))]
    { 0 }
}

fn current_gid() -> u32 {
    #[cfg(target_os = "linux")]
    unsafe { libc::getgid() }
    #[cfg(not(target_os = "linux"))]
    { 0 }
}

fn current_cap_eff() -> String {
    #[cfg(target_os = "linux")]
    {
        return std::fs::read_to_string("/proc/self/status").ok().and_then(|s| {
            s.lines().find_map(|l| l.strip_prefix("CapEff:").map(|v| v.trim().to_string()))
        }).unwrap_or_else(|| "0".into());
    }
    #[cfg(not(target_os = "linux"))]
    { "0".into() }
}

fn current_selinux() -> String {
    #[cfg(target_os = "linux")]
    {
        let mode = std::fs::read_to_string("/sys/fs/selinux/enforce").ok().map(|s| if s.trim() == "1" { "enforcing" } else { "permissive_or_disabled" });
        return mode.unwrap_or_else(|| "not_present".into()).to_string();
    }
    #[cfg(not(target_os = "linux"))]
    { "not_applicable".into() }
}

fn is_container() -> bool {
    #[cfg(target_os = "linux")]
    { return linuxinfosc_platform::oslinux::is_container_context(); }
    #[cfg(not(target_os = "linux"))]
    { false }
}

fn current_ip_string() -> String {
    #[cfg(target_os = "linux")]
    { return linuxinfosc_platform::oslinux::host_ipv4_addr(); }
    #[cfg(not(target_os = "linux"))]
    { "127.0.0.1".into() }
}
