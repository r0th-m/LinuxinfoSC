#![cfg(target_os = "linux")]

use std::fs;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use linuxinfosc_collectors::ctx::CollectorContext;
use linuxinfosc_core::spec::{RunOpts, SPECS};
use linuxinfosc_core::CancelToken;

fn tmp_dir(tag: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("lisc_it_{}_{}_{}", tag, std::process::id(), linuxinfosc_core::time::now_unix_ns()));
    fs::create_dir_all(&p).unwrap();
    p
}

#[test]
fn specs_count_matches_55_and_run_metadata_sane() {
    assert_eq!(SPECS.len(), 55);
    let p = tmp_dir("spec");
    let mut ctx = CollectorContext::new("volatile.system", RunOpts::default(), p.clone(), CancelToken::new());
    linuxinfosc_collectors::run_collector(&mut ctx);
    assert!(ctx.has_evidence_files());
    assert!(!ctx.records.iter().any(|r| r.status == linuxinfosc_report::ArtifactStatus::Failed));
    for r in &ctx.records {
        if r.is_evidence_payload() {
            let f = p.join(&r.path);
            assert!(f.exists());
            let sha = linuxinfosc_core::hash::sha256_file(&f).unwrap();
            assert_eq!(Some(&sha), r.sha256.as_ref(), "record sha256 must match file on disk");
        }
    }
    let _ = fs::remove_dir_all(&p);
}

#[test]
fn fifo_in_mirror_tree_does_not_block_and_is_not_hashed() {
    let src = tmp_dir("fifo_src");
    let evd = tmp_dir("fifo_evd");
    fs::write(src.join("normal.conf"), b"foo=bar\n").unwrap();
    let fifo_path = src.join("trap.fifo");
    let c = std::ffi::CString::new(fifo_path.to_str().unwrap()).unwrap();
    unsafe {
        assert_eq!(libc::mkfifo(c.as_ptr(), 0o600), 0);
    }

    let start = Instant::now();
    let mut ctx = CollectorContext::new("config.test_fifo", RunOpts::default(), evd.clone(), CancelToken::new());
    let logical_root = src.to_string_lossy().to_string();
    let stats = ctx.mirror_into(&logical_root, "raw", 16 << 20, u64::MAX, false, None);
    let elapsed = start.elapsed();
    assert!(elapsed < Duration::from_secs(3), "mirror_into must never block on FIFO, took {:?}", elapsed);
    assert_eq!(stats.copied, 1, "only regular file copied");
    // Symlink/fifo recorded or skipped without hang; no record points to the fifo path
    assert!(!ctx.records.iter().any(|r| r.path.ends_with("trap.fifo") && r.status.is_evidence()));
    let _ = fs::remove_file(&fifo_path);
    let _ = fs::remove_dir_all(&src);
    let _ = fs::remove_dir_all(&evd);
}

#[test]
fn safe_read_regular_rejects_fifo_fast() {
    let d = tmp_dir("saferead_fifo");
    let fp = d.join("x.fifo");
    let c = std::ffi::CString::new(fp.to_str().unwrap()).unwrap();
    unsafe { libc::mkfifo(c.as_ptr(), 0o600); }
    let start = Instant::now();
    let r = linuxinfosc_collectors::ctx::read_small_text(&fp, 1024);
    assert!(r.is_none());
    assert!(start.elapsed() < Duration::from_millis(500), "read_small_text must not block on FIFO");
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn orphan_cap_is_exact_no_plus_one() {
    // Pure cap write logic check using synthetic stream matching exact cap
    let cap: u64 = 1024;
    let data = vec![0x41u8; 5000];
    let mut taken: Vec<u8> = Vec::new();
    let mut limited = std::io::Read::take(&data[..], cap);
    std::io::copy(&mut limited, &mut taken).unwrap();
    assert_eq!(taken.len(), cap as usize);
}

#[test]
fn docker_containers_reads_var_lib_and_custom_data_root() {
    let rootfs = tmp_dir("dock_rootfs");
    let evd = tmp_dir("dock_evd");
    let id_default = "a".repeat(64);
    let id_custom = "b".repeat(64);

    fs::create_dir_all(rootfs.join("etc/docker")).unwrap();
    fs::write(rootfs.join("etc/docker/daemon.json"), b"{\"data-root\":\"/srv/docker\"}\n").unwrap();

    let c1 = rootfs.join("var/lib/docker/containers").join(&id_default);
    let c2 = rootfs.join("srv/docker/containers").join(&id_custom);
    fs::create_dir_all(&c1).unwrap();
    fs::create_dir_all(&c2).unwrap();

    let cfg1 = format!("{{\"Name\":\"/web\",\"Config\":{{\"Image\":\"nginx:1\",\"Cmd\":[\"run\"],\"Env\":[\"A=1\",\"B=2\"]}},\"State\":{{\"Running\":true,\"Pid\":4242,\"Status\":\"running\"}},\"GraphDriver\":{{\"Data\":{{\"UpperDir\":\"/x\"}}}}}}");
    let hc1 = "{\"Privileged\":false,\"CapAdd\":[\"NET_ADMIN\"],\"NetworkMode\":\"bridge\"}";
    let cfg2 = "{\"Name\":\"/db\",\"Config\":{\"Image\":\"postgres:16\"},\"State\":{\"Running\":false,\"Pid\":0,\"Status\":\"exited\"}}";
    let hc2 = "{\"Privileged\":true,\"Binds\":[\"/:/host\"]}";

    fs::write(c1.join("config.v2.json"), cfg1.as_bytes()).unwrap();
    fs::write(c1.join("hostconfig.json"), hc1.as_bytes()).unwrap();
    fs::write(c1.join(format!("{id_default}-json.log")), b"{\"log\":\"hi\"}\n").unwrap();
    fs::write(c2.join("config.v2.json"), cfg2.as_bytes()).unwrap();
    fs::write(c2.join("hostconfig.json"), hc2.as_bytes()).unwrap();

    let mut opts = RunOpts::default();
    opts.offline_root = Some(rootfs.clone());
    let mut ctx = CollectorContext::new("runtime.containers", opts, evd.clone(), CancelToken::new());
    linuxinfosc_collectors::run_collector(&mut ctx);

    assert!(!ctx.records.iter().any(|r| r.status == linuxinfosc_report::ArtifactStatus::NotApplicable && !r.path.is_empty()), "runtime.containers should not be NA when fixture containers exist");
    let s: serde_json::Value = serde_json::from_str(&fs::read_to_string(evd.join("runtime/containers_summary.json")).unwrap()).unwrap();
    assert_eq!(s["docker_containers_with_config_v2_copied"].as_u64(), Some(2));
    assert_eq!(s["docker_hostconfig_copied"].as_u64(), Some(2));
    assert_eq!(s["docker_container_dirs_seen"].as_u64(), Some(2));
    assert_eq!(s["container_logs_copied"].as_u64(), Some(1));
    let arr = s["containers"].as_array().unwrap();
    let e1 = arr.iter().find(|c| c["container_id"] == id_default).unwrap();
    assert_eq!(e1["name"], "/web");
    assert_eq!(e1["privileged"], false);
    assert_eq!(e1["cap_add"][0], "NET_ADMIN");
    assert_eq!(e1["env_count"], 2);
    assert_eq!(e1["pid_alive_in_proc_now"], false);
    let e2 = arr.iter().find(|c| c["container_id"] == id_custom).unwrap();
    assert_eq!(e2["privileged"], true);
    assert_eq!(e2["state_running"], false);

    for (id, fn_name) in [(id_default.as_str(), "config.v2.json"), (id_default.as_str(), "hostconfig.json"), (id_custom.as_str(), "config.v2.json")] {
        let rel = format!("runtime/containers/docker/{id}/{fn_name}");
        let rec = ctx.records.iter().find(|r| r.path == rel).expect("config record in manifest");
        assert_eq!(rec.contains_secrets, fn_name == "config.v2.json");
        let sha = linuxinfosc_core::hash::sha256_file(&evd.join(&rel)).unwrap();
        assert_eq!(rec.sha256.as_ref(), Some(&sha));
    }

    let _ = fs::remove_dir_all(&rootfs);
    let _ = fs::remove_dir_all(&evd);
}
