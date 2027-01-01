#[cfg(target_os = "linux")]
mod app {
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

use linuxinfosc_core::code::exit;
use linuxinfosc_core::hash::multi_hash_file;
use linuxinfosc_core::spec::{LogsPolicy, Profile, RunOpts, SensitivePolicy, SPECS};
use linuxinfosc_core::time::now_unix_secs;
use serde_json::{json, Value};

const USAGE: &str = r#"LinuxInfoSC — Linux 应急响应纯采集器 (Rust 静态零外部命令版)

用法:
  linuxinfosc [collect] [选项]
  linuxinfosc trace [--events exec,exit,net,dns] [--dns] [--duration 10s] [--out <dir>] [--iface <网卡名>]
  linuxinfosc capabilities
  linuxinfosc verify <archive.zip> [--deep] [--pub <trusted_pub.pem>]
  linuxinfosc hash <文件路径>            (等价 --hash-file <路径>)
  linuxinfosc pack <证据目录>
  linuxinfosc keygen --out <前缀>
  linuxinfosc sign <目标文件> --key <priv.pem>
  linuxinfosc export <证据目录> [--out <目录>]

collect 常用选项:
  --profile <quick|standard|strict|lite|custom>  档位(默认 standard; strict 默认打包 zip)
  --only <id1,id2>        只运行指定采集器 ID(可多次)
  --skip <id1,id2>        跳过指定采集器 ID(可多次)
  --out <目录>            证据根目录 Forensic_<IP>_<主机名> 建在哪个目录下(默认当前可执行文件目录)
  --zip / --no-zip        强制打包/不打包 Zip64 + custody.json
  --sensitive <metadata-only|full>  敏感内容策略(默认 metadata-only)
  --logs <full|budget|inventory>    日志策略(strict 默认 full, 其余 budget)
  --copy-logs             大日志超预算时仍整目录拷贝
  --timeout <ms>          全局超时覆盖
  --timeout-class <T-M=ms,T-S=ms>   分级超时覆盖
  --on-timeout <skip|abort|retry>   超时处置(默认 skip)
  --ack-disk-low          确认输出盘低于安全线仍继续(仅守 2 GiB 硬底线)
  --naming <default|timestamp>      输出目录命名(默认 Forensic_<IP>_<host>[_01])
  --offline-root <挂载根>           离线 Live USB 模式: 把该目录当目标机根目录读取
  --imds <auto|off>                 IMDS 只读元数据探测(默认 auto: 仅探测链路本地地址, 绕代理, 限时<=1.5s, metadata-only 下只记 STS AccessKeyId/过期时间不记 Secret; off 关闭)
  --no-xdev               索引允许跨文件系统挂载点(默认不跨)
  --raw-device <设备/镜像>          配合 --only filesystem.ext_raw 指定 ext 原始只读对象
  --disable-noatime       禁用 O_NOATIME(默认开启, 避免污染 atime)
  -Hash / --hash          兼容旧参数: 等价 --profile strict
  /lite /quick /strict    兼容旧参数: 对应 profile

退出码: 0 正常 | 1 部分完成(有失败/跳过) | 2 致命启动错误 | 3 用户中止 | 4 参数错误 | 5 归档/校验失败
纯采集边界: 目标机不做威胁定性研判、不跑 YARA、不装任何包、不调用目标机外部命令(隔离 worker 为程序自身)。
"#;

struct CliErr(i32, String);

fn cerr(code: i32, msg: impl Into<String>) -> CliErr { CliErr(code, msg.into()) }

pub fn run_cli_main() {
    let code = run_main();
    std::process::exit(code);
}

fn run_main() -> i32 {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match dispatch(&args) {
        Ok(code) => code,
        Err(CliErr(code, msg)) => {
            eprintln!("[linuxinfosc] {msg}");
            code
        }
    }
}

fn next_val(args: &[String], i: &mut usize, opt: &str) -> Result<String, CliErr> {
    *i += 1;
    if *i >= args.len() {
        return Err(cerr(exit::CONFIG, format!("option {opt} requires a value")));
    }
    Ok(args[*i].clone())
}

fn dispatch(args: &[String]) -> Result<i32, CliErr> {
    if args.is_empty() {
        return run_collect_cli(&[]);
    }
    let first = args[0].as_str();
    if matches!(first, "--help" | "-h" | "help") {
        print!("{USAGE}");
        return Ok(exit::OK);
    }
    if matches!(first, "--version" | "-V" | "version") {
        println!("linuxinfosc {}", env!("CARGO_PKG_VERSION"));
        return Ok(exit::OK);
    }
    if args[0] == "__worker" {
        return run_worker_mode(&args[1..]);
    }
    match first {
        "collect" => run_collect_cli(&args[1..]),
        "trace" => run_trace_cli(&args[1..]),
        "capabilities" => {
            let cap = capabilities_json();
            println!("{}", serde_json::to_string_pretty(&cap).unwrap());
            Ok(exit::OK)
        }
        "verify" => run_verify_cli(&args[1..]),
        "hash" | "--hash-file" => run_hash_cli(&args[1..]),
        "pack" => run_pack_cli(&args[1..]),
        "keygen" => run_keygen_cli(&args[1..]),
        "sign" => run_sign_cli(&args[1..]),
        "export" => run_export_cli(&args[1..]),
        _ if first.starts_with('-') || matches!(first, "/lite" | "/quick" | "/strict") => run_collect_cli(args),
        other => Err(cerr(exit::CONFIG, format!("unknown subcommand '{other}' (see --help)"))),
    }
}

fn parse_list(csv_or_single: &str) -> Vec<String> {
    csv_or_single.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect()
}

fn run_worker_mode(args: &[String]) -> Result<i32, CliErr> {
    let mut job = String::new();
    let mut opts_file = PathBuf::new();
    let mut state_dir = PathBuf::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--job" => job = next_val(args, &mut i, "--job")?,
            "--opts-file" => opts_file = PathBuf::from(next_val(args, &mut i, "--opts-file")?),
            "--state-dir" => state_dir = PathBuf::from(next_val(args, &mut i, "--state-dir")?),
            _ => {}
        }
        i += 1;
    }
    let txt = fs::read_to_string(&opts_file).map_err(|e| cerr(exit::FATAL, format!("read worker opts: {e}")))?;
    let opts: RunOpts = serde_json::from_str(&txt).map_err(|e| cerr(exit::CONFIG, format!("parse worker opts: {e}")))?;
    Ok(linuxinfosc_scheduler::run_worker_child(opts, &job, &state_dir))
}

fn run_collect_cli(args: &[String]) -> Result<i32, CliErr> {
    let mut opts = RunOpts::default();
    let mut out_base: Option<PathBuf> = None;
    let mut zip_explicit: Option<bool> = None;
    let mut naming = "default".to_string();
    let mut profile_explicit = false;
    let mut hash_flag = false;

    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "--profile" => {
                let v = next_val(args, &mut i, a)?;
                opts.profile = Profile::parse(&v).ok_or_else(|| cerr(exit::CONFIG, format!("invalid profile '{v}'")))?;
                profile_explicit = true;
            }
            "--only" | "--modules" => opts.only.extend(parse_list(&next_val(args, &mut i, a)?)),
            "--skip" => opts.skip.extend(parse_list(&next_val(args, &mut i, a)?)),
            "--out" => out_base = Some(PathBuf::from(next_val(args, &mut i, a)?)),
            "--zip" => zip_explicit = Some(true),
            "--no-zip" => zip_explicit = Some(false),
            "--sensitive" => {
                let v = next_val(args, &mut i, a)?;
                opts.sensitive = match v.as_str() {
                    "metadata-only" | "metadata" => SensitivePolicy::MetadataOnly,
                    "full" => SensitivePolicy::Full,
                    _ => return Err(cerr(exit::CONFIG, format!("invalid --sensitive '{v}' (metadata-only|full)"))),
                };
            }
            "--logs" => {
                let v = next_val(args, &mut i, a)?;
                opts.logs_policy = match v.as_str() {
                    "full" => LogsPolicy::Full,
                    "budget" => LogsPolicy::Budget,
                    "inventory" => LogsPolicy::Inventory,
                    _ => return Err(cerr(exit::CONFIG, format!("invalid --logs '{v}' (full|budget|inventory)"))),
                };
            }
            "--copy-logs" => opts.copy_logs = true,
            "--disable-noatime" => opts.no_atime = false,
            "--no-isolate" => opts.no_isolate = true,
            "--timeout" => {
                let v = next_val(args, &mut i, a)?;
                opts.timeout_ms_override = Some(v.parse().map_err(|_| cerr(exit::CONFIG, format!("bad --timeout '{v}'")))?);
            }
            "--timeout-class" => {
                let v = next_val(args, &mut i, a)?;
                for pair in v.split(',') {
                    let (k, ms) = pair.split_once('=').ok_or_else(|| cerr(exit::CONFIG, format!("bad timeout-class '{pair}'")))?;
                    let val: u64 = ms.parse().map_err(|_| cerr(exit::CONFIG, format!("bad timeout ms '{ms}'")))?;
                    if !matches!(k.trim(), "T-S" | "T-M" | "T-L" | "T-XL") {
                        return Err(cerr(exit::CONFIG, format!("unknown timeout class '{k}'")));
                    }
                    opts.timeout_class_overrides.insert(k.trim().to_string(), val);
                }
            }
            "--on-timeout" => {
                let v = next_val(args, &mut i, a)?;
                if !matches!(v.as_str(), "skip" | "abort" | "retry") {
                    return Err(cerr(exit::CONFIG, format!("invalid --on-timeout '{v}'")));
                }
                opts.on_timeout = v;
            }
            "--ack-disk-low" => opts.ack_disk_low = true,
            "--naming" => naming = next_val(args, &mut i, a)?,
            "--offline-root" => opts.offline_root = Some(PathBuf::from(next_val(args, &mut i, a)?)),
            "--imds" => {
                let v = next_val(args, &mut i, a)?;
                if !matches!(v.as_str(), "auto" | "off") {
                    return Err(cerr(exit::CONFIG, format!("invalid --imds '{v}' (auto|off)")));
                }
                opts.imds = v;
            }
            "--no-xdev" => opts.xdev = false,
            "--raw-device" => opts.raw_device = Some(PathBuf::from(next_val(args, &mut i, a)?)),
            "--no-interactive" => opts.interactive = false,
            "--verbose" | "--quiet" | "--no-interactive=true" => {}
            "--no-hash" => {}
            "--hash" | "-Hash" => { hash_flag = true; profile_explicit = true; opts.profile = Profile::Strict; }
            "/lite" | "--lite" => { opts.profile = Profile::Lite; profile_explicit = true; }
            "/quick" | "--quick" => { opts.profile = Profile::Quick; profile_explicit = true; }
            "/strict" | "--strict" => { opts.profile = Profile::Strict; profile_explicit = true; }
            _ => {
                return Err(cerr(exit::CONFIG, format!("unknown collect option '{a}' (see --help)")));
            }
        }
        i += 1;
    }
    let _ = profile_explicit;

    if hash_flag { opts.profile = Profile::Strict; }
    opts.zip = zip_explicit.unwrap_or_else(|| opts.profile.default_zip());
    if opts.profile == Profile::Strict {
        if opts.logs_policy == LogsPolicy::Budget { opts.logs_policy = LogsPolicy::Full; }
    }
    opts.tool_version = env!("CARGO_PKG_VERSION").to_string();

    // Validate IDs in only/skip against SPECS (warn on unknown ID via config error 4 to catch typos)
    for id in opts.only.iter().chain(opts.skip.iter()) {
        if !SPECS.iter().any(|s| s.id == id.as_str()) {
            return Err(cerr(exit::CONFIG, format!("unknown collector ID '{id}' (use --only/--skip with IDs from design/USAGE; run --help)")));
        }
    }

    linuxinfosc_scheduler::install_signal_handlers();

    let parent_base = match out_base {
        Some(p) => p,
        None => {
            let exe = std::env::current_exe().map_err(|e| cerr(exit::FATAL, e.to_string()))?;
            exe.parent().unwrap_or(Path::new(".")).to_path_buf()
        }
    };
    fs::create_dir_all(&parent_base).map_err(|e| cerr(exit::FATAL, format!("cannot create output base {}: {e}", parent_base.display())))?;

    let host = fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_else(|_| "unknown".into()).trim().replace(' ', "_");
    let ip = linuxinfosc_platform::oslinux::host_ipv4_addr();
    let mut dir_name = format!("Forensic_{ip}_{host}");
    if naming == "timestamp" {
        let off = linuxinfosc_core::time::local_offset_secs_now();
        let s = linuxinfosc_core::time::local_fmt(now_unix_secs(), off);
        let compact = format!("{}-{}", s[0..10].replace('-', ""), s[11..19].replace(':', ""));
        dir_name = format!("Forensic_{ip}_{host}_{compact}");
    }
    let mut out_dir = parent_base.join(&dir_name);
    if naming != "timestamp" {
        let mut n = 1;
        while out_dir.exists() {
            out_dir = parent_base.join(format!("{dir_name}_{n:02}"));
            n += 1;
        }
    } else if out_dir.exists() {
        out_dir = parent_base.join(format!("{dir_name}_{}", std::process::id()));
    }
    opts.out_dir = out_dir.clone();

    let cancel = Arc::new(AtomicBool::new(false));
    let res = linuxinfosc_scheduler::run(opts, cancel).map_err(|e| cerr(exit::FATAL, format!("collection failed: {e}")))?;

    eprintln!("[linuxinfosc] evidence_dir={} exit_code={}", res.evidence_dir.display(), res.exit_code);
    eprintln!("[linuxinfosc] collected={} partial={} skipped={} failed={} na={} zip={:?}",
        res.summary.counts.collected, res.summary.counts.partial, res.summary.counts.skipped,
        res.summary.counts.failed, res.summary.counts.not_applicable, res.zip_path);
    println!("{}", serde_json::to_string_pretty(&json!({
        "evidence_dir": res.evidence_dir,
        "zip": res.zip_path,
        "exit_code": res.exit_code,
        "summary": res.summary,
    })).unwrap());

    Ok(res.exit_code)
}

fn run_trace_cli(args: &[String]) -> Result<i32, CliErr> {
    let mut events = vec!["exec".to_string()];
    let mut duration_secs = 10u64;
    let mut out_dir: Option<PathBuf> = None;
    let mut iface_index = 0u32;
    let mut max_events = 0u64;
    let mut dns_only_flag = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--events" => {
                let v = next_val(args, &mut i, "--events")?;
                events = parse_list(&v);
            }
            "--dns" => dns_only_flag = true,
            "--duration" => duration_secs = parse_duration_secs(&next_val(args, &mut i, "--duration")?)?,
            "--out" | "-o" => out_dir = Some(PathBuf::from(next_val(args, &mut i, "--out")?)),
            "--iface" => {
                let v = next_val(args, &mut i, "--iface")?;
                if let Ok(n) = v.parse::<u32>() { iface_index = n; }
                else {
                    #[cfg(target_os = "linux")]
                    {
                        let c = std::ffi::CString::new(v.as_str()).unwrap();
                        let idx = unsafe { libc::if_nametoindex(c.as_ptr()) };
                        if idx == 0 { return Err(cerr(exit::CONFIG, format!("interface '{v}' not found"))); }
                        iface_index = idx;
                    }
                }
            }
            "--max-events" => {
                max_events = next_val(args, &mut i, "--max-events")?.parse().map_err(|_| cerr(exit::CONFIG, "bad --max-events"))?;
            }
            _ => return Err(cerr(exit::CONFIG, format!("unknown trace option '{}'", args[i]))),
        }
        i += 1;
    }
    if dns_only_flag { events = vec!["dns".to_string()]; }
    if duration_secs == 0 { duration_secs = 1; }

    let base = out_dir.unwrap_or_else(|| PathBuf::from(format!("linuxinfosc-trace-{}", now_unix_secs())));
    fs::create_dir_all(&base).map_err(|e| cerr(exit::FATAL, format!("create trace out dir: {e}")))?;
    linuxinfosc_scheduler::install_signal_handlers();
    let cancel = linuxinfosc_core::CancelToken::new();

    let has_dns = events.iter().any(|e| e == "dns");
    let other: Vec<String> = events.iter().filter(|e| e.as_str() != "dns").cloned().collect();
    let mut results = Vec::new();

    if has_dns {
        let dns_dir = base.join("dns");
        let cancel_d = cancel.clone();
        let d = if duration_secs == 0 { 10 } else { duration_secs };
        let meta = linuxinfosc_platform::trace::sys::run_dns_packet_trace(
            &linuxinfosc_platform::trace::sys::DnsTraceOpts {
                duration_secs: d, iface_index, max_events, max_bytes_out: 1 << 30, refresh_owner_ms: 2000,
            },
            &cancel_d,
            &dns_dir,
        );
        match meta {
            Ok(m) => results.push(m),
            Err(e) => {
                eprintln!("[trace] dns packet trace error: {e}");
                results.push(json!({"backend": "af_packet_cbpf", "error": e.message}));
            }
        }
    }
    if !other.is_empty() {
        let tf_dir = base.join("tracefs");
        let meta = linuxinfosc_platform::trace::sys::run_tracefs_trace(&other, duration_secs, 1 << 30, &cancel, &tf_dir);
        match meta {
            Ok(m) => results.push(m),
            Err(e) => {
                eprintln!("[trace] tracefs trace error: {e}");
                results.push(json!({"backend": "tracefs_instance", "error": e.message, "reason_code": e.reason_code}));
            }
        }
    }
    // Also write unified manifest summary outside dirs
    let _ = fs::write(base.join("trace_summary.json"), serde_json::to_vec_pretty(&json!(results)).unwrap());
    println!("{}", serde_json::to_string_pretty(&json!(results)).unwrap());
    Ok(exit::OK)
}

fn parse_duration_secs(s: &str) -> Result<u64, CliErr> {
    let t = s.trim();
    if let Some(v) = t.strip_suffix("ms") {
        let ms: u64 = v.parse().map_err(|_| cerr(exit::CONFIG, format!("bad duration '{s}'")))?;
        return Ok((ms + 999) / 1000);
    }
    if let Some(v) = t.strip_suffix('s') { return v.parse().map_err(|_| cerr(exit::CONFIG, format!("bad duration '{s}'"))); }
    if let Some(v) = t.strip_suffix('m') { let n: u64 = v.parse().map_err(|_| cerr(exit::CONFIG, format!("bad duration '{s}'")))?; return Ok(n * 60); }
    if let Some(v) = t.strip_suffix('h') { let n: u64 = v.parse().map_err(|_| cerr(exit::CONFIG, format!("bad duration '{s}'")))?; return Ok(n * 3600); }
    t.parse().map_err(|_| cerr(exit::CONFIG, format!("bad duration '{s}'")))
}

fn run_verify_cli(args: &[String]) -> Result<i32, CliErr> {
    let mut zip: Option<PathBuf> = None;
    let mut deep = false;
    let mut pub_path: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--deep" | "--deep-verify" => deep = true,
            "--pub" | "--trusted-pub" => pub_path = Some(PathBuf::from(next_val(args, &mut i, "--pub")?)),
            s if !s.starts_with('-') && zip.is_none() => zip = Some(PathBuf::from(s)),
            other => return Err(cerr(exit::CONFIG, format!("unknown verify arg '{other}'"))),
        }
        i += 1;
    }
    let zip_path = zip.ok_or_else(|| cerr(exit::CONFIG, "verify requires <archive.zip> path"))?;
    if !zip_path.is_file() {
        return Err(cerr(exit::ARCHIVE, format!("archive not found: {}", zip_path.display())));
    }
    let rep = linuxinfosc_archive::verify_zip(&zip_path, deep, None, None).map_err(|e| cerr(exit::ARCHIVE, e.to_string()))?;

    let mut sig_checked = false;
    let mut sig_ok = true;
    let sig_path = PathBuf::from(format!("{}.sig", zip_path.display()));
    if sig_path.is_file() {
        sig_checked = true;
        let pk = match &pub_path {
            Some(p) => linuxinfosc_sign::load_public_key(p).map_err(|e| cerr(exit::CONFIG, e.to_string()))?,
            None => {
                let side_pub = PathBuf::from(format!("{}.pub.pem", zip_path.display()));
                if side_pub.is_file() {
                    eprintln!("[verify] WARNING: no --pub supplied; using TOFU sidecar public key {}", side_pub.display());
                    linuxinfosc_sign::load_public_key(&side_pub).map_err(|e| cerr(exit::ARCHIVE, e.to_string()))?
                } else {
                    eprintln!("[verify] signature file present but no --pub and no {}.pub.pem", zip_path.display());
                    return Ok(exit::ARCHIVE);
                }
            }
        };
        sig_ok = linuxinfosc_sign::verify_file_with_key(&pk, &zip_path, &sig_path).map_err(|e| cerr(exit::ARCHIVE, e.to_string()))?;
    }

    let verified = rep.verified && sig_ok;
    println!("{}", serde_json::to_string_pretty(&json!({
        "archive": zip_path,
        "verified": verified,
        "deep": deep,
        "signature_checked": sig_checked,
        "signature_ok": sig_ok,
        "closure": rep.closure,
        "problems": rep.problems,
    })).unwrap());
    Ok(if verified { exit::OK } else { exit::ARCHIVE })
}

fn run_hash_cli(args: &[String]) -> Result<i32, CliErr> {
    let mut file: Option<PathBuf> = None;
    let mut stdout_only = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--hash-file" => { i += 1; if i >= args.len() { return Err(cerr(exit::CONFIG, "--hash-file needs path")); } file = Some(PathBuf::from(&args[i])); }
            "--stdout" => stdout_only = true,
            s if !s.starts_with('-') && file.is_none() => file = Some(PathBuf::from(s)),
            other => return Err(cerr(exit::CONFIG, format!("unknown hash arg '{other}'"))),
        }
        i += 1;
    }
    let path = file.ok_or_else(|| cerr(exit::CONFIG, "hash requires a file path"))?;
    let mh = multi_hash_file(&path).map_err(|e| cerr(exit::FATAL, format!("hash {} failed: {e}", path.display())))?;
    let j = serde_json::json!({"file": path, "md5": mh.md5, "sha1": mh.sha1, "sha256": mh.sha256, "size": mh.size});
    let side = PathBuf::from(format!("{}.hashes.json", path.display()));
    if !stdout_only {
        if let Err(e) = fs::write(&side, serde_json::to_vec_pretty(&j).unwrap()) {
            return Err(cerr(exit::FATAL, format!("write {} failed: {e} (use --stdout for stdout-only)", side.display())));
        }
    }
    println!("{}", serde_json::to_string_pretty(&j).unwrap());
    Ok(exit::OK)
}

fn run_pack_cli(args: &[String]) -> Result<i32, CliErr> {
    let dir = args.first().filter(|s| !s.starts_with('-')).map(PathBuf::from).ok_or_else(|| cerr(exit::CONFIG, "pack requires <evidence_dir>"))?;
    let mf_path = dir.join("manifest.jsonl");
    let mut records = linuxinfosc_report::read_jsonl::<linuxinfosc_report::ArtifactRecord>(&mf_path)
        .map_err(|e| cerr(exit::CONFIG, format!("read {}: {e}", mf_path.display())))?;
    let zip = PathBuf::from(format!("{}.zip", dir.to_string_lossy().trim_end_matches('/')));
    let info = linuxinfosc_archive::pack_evidence(&dir, &zip, &mut records, "manual-pack", env!("CARGO_PKG_VERSION"), "manual", "manual")
        .map_err(|e| cerr(exit::ARCHIVE, e.to_string()))?;
    // Keep manifest.jsonl in_archive flags consistent with custody closure
    let mut buf = String::new();
    for r in &records {
        if let Ok(line) = serde_json::to_string(r) { buf.push_str(&line); buf.push(char::from(10)); }
    }
    let _ = fs::write(&mf_path, buf);
    Ok(if info.closure.verified { exit::OK } else { exit::ARCHIVE })
}

fn run_keygen_cli(args: &[String]) -> Result<i32, CliErr> {
    let mut out = PathBuf::from("linuxinfosc-key");
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--out" { i += 1; if i >= args.len() { return Err(cerr(exit::CONFIG, "--out needs prefix")); } out = PathBuf::from(&args[i]); }
        i += 1;
    }
    let (priv_p, pub_p) = linuxinfosc_sign::generate_keypair(&out).map_err(|e| cerr(exit::FATAL, e.to_string()))?;
    println!("{}", serde_json::json!({"private_key": priv_p, "public_key": pub_p}).to_string());
    Ok(exit::OK)
}

fn run_sign_cli(args: &[String]) -> Result<i32, CliErr> {
    let mut targets: Vec<PathBuf> = Vec::new();
    let mut key: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--key" => { i += 1; if i >= args.len() { return Err(cerr(exit::CONFIG, "--key needs path")); } key = Some(PathBuf::from(&args[i])); }
            s if !s.starts_with('-') => targets.push(PathBuf::from(s)),
            other => return Err(cerr(exit::CONFIG, format!("unknown sign arg '{other}'"))),
        }
        i += 1;
    }
    let key = key.ok_or_else(|| cerr(exit::CONFIG, "sign requires --key <priv.pem>"))?;
    if targets.is_empty() { return Err(cerr(exit::CONFIG, "sign requires at least one target file")); }

    let mut outs = Vec::new();
    for t in targets {
        let sig_out = PathBuf::from(format!("{}.sig", t.display()));
        linuxinfosc_sign::sign_file(&key, &t, &sig_out).map_err(|e| cerr(exit::FATAL, e.to_string()))?;
        let pub_out = PathBuf::from(format!("{}.pub.pem", t.display()));
        linuxinfosc_sign::export_public_for_private(&key, &pub_out).map_err(|e| cerr(exit::FATAL, e.to_string()))?;
        outs.push(json!({"signed_file": t, "signature": sig_out, "public_key_sidecar": pub_out}));
    }
    println!("{}", serde_json::to_string_pretty(&Value::Array(outs)).unwrap());
    Ok(exit::OK)
}

fn capabilities_json() -> Value {
    let kernel = fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default().trim().to_string();
    let cap_ids = linuxinfosc_platform::oslinux::getpid_caps_and_ids();

    // BPF ringbuf syscall probe (create tiny map then immediately close fd)
    let ringbuf_probe: Value = bpf_ringbuf_probe();

    let mut colls = Vec::new();
    for s in SPECS {
        colls.push(json!({
            "id": s.id, "phase": s.phase, "timeout_class": s.timeout_class.name(),
            "worker_isolated": s.isolate, "optional_default_off": !(s.quick || s.standard || s.strict || s.lite),
            "enabled_quick": s.quick, "enabled_standard": s.standard, "enabled_strict": s.strict, "enabled_lite": s.lite,
        }));
    }
    json!({
        "tool": "linuxinfosc",
        "version": env!("CARGO_PKG_VERSION"),
        "kernel_release": kernel,
        "arch": std::env::consts::ARCH,
        "process": cap_ids,
        "lsm": linuxinfosc_platform::oslinux::selinux_status(),
        "is_container_context": linuxinfosc_platform::oslinux::is_container_context(),
        "syscall_and_interface_probes": {
            "bpf_ringbuf_map_create_supported": ringbuf_probe,
            "tracefs_mounted": Path::new("/sys/kernel/tracing/events").is_dir() || Path::new("/sys/kernel/debug/tracing/events").is_dir(),
            "btf_vmlinux_present": fs::metadata("/sys/kernel/btf/vmlinux").map(|m| m.len()).unwrap_or(0),
            "audit_netlink_open": probe_audit_socket(),
            "o_noatime_support_on_self_exe": probe_noatime(),
        },
        "collectors": colls,
    })
}

fn bpf_ringbuf_probe() -> Value {
    #[cfg(target_os = "linux")]
    unsafe {
        // struct { __u32 type; __u32 key_size; __u32 value_size; __u32 max_entries; __u32 map_flags; }
        let mut attr = [0u8; 32];
        attr[0..4].copy_from_slice(&27u32.to_ne_bytes()); // BPF_MAP_TYPE_RINGBUF
        attr[12..16].copy_from_slice(&4096u32.to_ne_bytes()); // max_entries 4096 (page multiple)
        let fd = libc::syscall(libc::SYS_bpf, 0, attr.as_mut_ptr() as *mut libc::c_void, attr.len()); // BPF_MAP_CREATE=0
        if fd >= 0 {
            libc::close(fd as libc::c_int);
            return json!({"supported": true, "note": "BPF_MAP_TYPE_RINGBUF created and closed immediately (no residue)"});
        }
        let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        return json!({"supported": false, "errno": err, "message": std::io::Error::last_os_error().to_string()});
    }
    #[cfg(not(target_os = "linux"))]
    { json!({"supported": false}) }
}

fn probe_audit_socket() -> Value {
    #[cfg(target_os = "linux")]
    {
        match linuxinfosc_platform::netlink::sys::NlSocket::open(linuxinfosc_platform::netlink::NETLINK_AUDIT) {
            Ok(mut nl) => match nl.query(linuxinfosc_platform::netlink::AUDIT_GET, &[0u8; 40], Duration::from_secs(2)) {
                Ok((m, _)) => json!({"supported": true, "reply_msgs": m.len()}),
                Err(e) => json!({"supported": false, "error": e.message}),
            },
            Err(e) => json!({"supported": false, "error": e.message}),
        }
    }
    #[cfg(not(target_os = "linux"))]
    { json!({"supported": false}) }
}

fn probe_noatime() -> Value {
    #[cfg(target_os = "linux")]
    {
        let p = std::path::Path::new("/proc/sys/kernel/osrelease");
        return json!({"proc_read_ok": std::fs::read(p).is_ok(), "note": "O_NOATIME attempted per-file with EPERM fallback recorded in raw_meta"});
    }
    #[cfg(not(target_os = "linux"))]
    { json!({"proc_read_ok": false}) }
}

fn run_export_cli(args: &[String]) -> Result<i32, CliErr> {
    let dir = args.first().filter(|s| !s.starts_with('-')).map(PathBuf::from).ok_or_else(|| cerr(exit::CONFIG, "export requires <evidence_dir>"))?;
    let mut out_dir = dir.join("readable");
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--out" && i + 1 < args.len() { i += 1; out_dir = PathBuf::from(&args[i]); }
        i += 1;
    }
    fs::create_dir_all(&out_dir).map_err(|e| cerr(exit::FATAL, e.to_string()))?;
    let mut written = Vec::new();

    let mut render_jsonl_table = |fname: &str, rel: &str, title: &str, cols: &[&str]| -> bool {
        let p = dir.join(rel);
        let Ok(txt) = fs::read_to_string(&p) else { return false };
        let mut body = format!("# {title}\n# source: {rel} (objective raw-derived view, no verdict)\n");
        body.push_str(&cols.join("\t"));
        body.push('\n');
        for line in txt.lines() {
            if line.trim().is_empty() { continue; }
            if let Ok(v) = serde_json::from_str::<Value>(line) {
                let row: Vec<String> = cols.iter().map(|c| format_cell(v.get(*c))).collect();
                body.push_str(&row.join("\t"));
                body.push('\n');
            }
        }
        if fs::write(out_dir.join(fname), body).is_ok() { written.push(fname.to_string()); return true; }
        false
    };

    render_jsonl_table("01-processes.txt", "volatile/processes.jsonl", "进程快照", &["pid", "ppid", "uid_eff", "login_uid", "comm", "exe"]);
    render_jsonl_table("03-users.txt", "config/accounts_parsed.jsonl", "账号与密码状态", &["name", "uid", "passwd_state", "shell", "home"]);
    render_jsonl_table("05-systemd-units.txt", "persistence/systemd_units.jsonl", "Systemd 单元(含 drop-in 解析)", &["unit_name", "main_path"]);
    render_jsonl_table("06-installed-packages.txt", "baseline/installed_packages.jsonl", "已安装软件包", &["manager", "name", "version", "arch"]);
    render_jsonl_table("07-package-tampered.txt", "baseline/tampered_files.jsonl", "包摘要校验不一致项", &["path", "algo", "expected", "actual"]);

    // JSON summary rendering fallback for key summary files
    for (fname, rel) in [
        ("02-connections-summary.txt", "network/sockets_merged.json"),
        ("04-login-summary.txt", "logs/login_raw_summary.json"),
        ("09-audit-status.txt", "audit/audit_status.json"),
        ("10-kernel-meta.txt", "kernel_meta/kernel_meta_summary.json"),
        ("08-orphan-exes.txt", "orphan_exes.json"),
    ] {
        if let Ok(t) = fs::read_to_string(dir.join(rel)) {
            let pretty = serde_json::from_str::<Value>(&t).ok().and_then(|v| serde_json::to_string_pretty(&v).ok()).unwrap_or(t);
            let header = format!("# {rel}\n\n{pretty}\n");
            let _ = fs::write(out_dir.join(fname), header);
        }
    }

    println!("{}", json!({"readable_dir": out_dir, "files_written": written}).to_string());
    Ok(exit::OK)
}

fn format_cell(v: Option<&Value>) -> String {
    match v {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.replace('\t', " ").replace('\n', " "),
        Some(other) => other.to_string().replace('\t', " ").replace('\n', " "),
    }
}

}

#[cfg(target_os = "linux")]
fn main() { app::run_cli_main(); }

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("LinuxInfoSC is a Linux-only collector.");
    std::process::exit(2);
}
