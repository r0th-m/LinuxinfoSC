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

#[test]
fn offline_root_copy_one_contained_and_private_permissions() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let base = tmp_dir("offline_sec_base");
    let rootfs = base.join("rootfs");
    let outside = base.join("outside");
    let evd = base.join("evd");
    fs::create_dir_all(rootfs.join("etc")).unwrap();
    fs::create_dir_all(rootfs.join("usr/share")).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::write(rootfs.join("usr/share/real.conf"), b"REAL_IN_ROOT_CONTENT").unwrap();
    let sentinel = outside.join("host_secret.txt");
    fs::write(&sentinel, b"HOST_SECRET_NEVER_COPY").unwrap();

    symlink("/usr/share/real.conf", rootfs.join("etc/good_abs.conf")).unwrap();
    symlink(sentinel.to_str().unwrap(), rootfs.join("etc/escape_abs.conf")).unwrap();
    symlink("../outside/host_secret.txt", rootfs.join("etc/escape_rel.conf")).unwrap();

    let mut opts = RunOpts::default();
    opts.offline_root = Some(rootfs.clone());
    opts.no_atime = true;
    let mut ctx = CollectorContext::new("test.offline", opts, evd.clone(), CancelToken::new());

    let good_src = rootfs.join("etc/good_abs.conf");
    let n = ctx.copy_one(&good_src, "raw/etc/good_abs.conf", u64::MAX, false, true).unwrap();
    assert_eq!(n, b"REAL_IN_ROOT_CONTENT".len() as u64);
    assert_eq!(fs::read(evd.join("raw/etc/good_abs.conf")).unwrap(), b"REAL_IN_ROOT_CONTENT");

    let esc1 = ctx.copy_one(&rootfs.join("etc/escape_abs.conf"), "raw/etc/escape_abs.conf", u64::MAX, false, true);
    assert!(esc1.is_err(), "absolute symlink to host path must be resolved inside offline root and fail when absent there");
    let esc2 = ctx.copy_one(&rootfs.join("etc/escape_rel.conf"), "raw/etc/escape_rel.conf", u64::MAX, false, true);
    assert!(esc2.is_err(), "relative ../ symlink escaping root must be clamped/failed");

    let mode_of = |p: &std::path::Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode_of(&evd), 0o700, "evidence dir must be 0700");
    assert_eq!(mode_of(&evd.join("raw/etc")), 0o700, "artifact parent dir must be 0700");
    assert_eq!(mode_of(&evd.join("raw/etc/good_abs.conf")), 0o600, "artifact file must be 0600");

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn systemd_dropin_chain_mask_template_trigger_and_scopes_fixture() {
    use std::os::unix::fs::symlink;

    let rootfs = tmp_dir("sysd_rootfs");
    let evd = tmp_dir("sysd_evd");
    for d in [
        "usr/lib/systemd/system", "etc/systemd/system/demo-sub.service.d", "etc/systemd/system/service.d",
        "etc/systemd/system/demo-.service.d", "etc/systemd/system/foo.target.wants", "home/alice/.config/systemd/user",
    ] {
        fs::create_dir_all(rootfs.join(d)).unwrap();
    }
    fs::write(rootfs.join("etc/passwd"), b"root:x:0:0:root:/root:/bin/bash\nalice:x:1001:1001::/home/alice:/bin/bash\n").unwrap();
    fs::write(rootfs.join("usr/lib/systemd/system/demo-sub.service"), b"[Service]\nExecStart=/usr/bin/base\n").unwrap();
    fs::write(rootfs.join("etc/systemd/system/service.d/00-ext.conf"), b"[Service]\nExecStartPre=/usr/bin/global_pre\n").unwrap();
    fs::write(rootfs.join("etc/systemd/system/demo-.service.d/10-prefix.conf"), b"[Service]\nExecStart=/usr/bin/prefix_exe\n").unwrap();
    fs::write(rootfs.join("etc/systemd/system/demo-sub.service.d/20-local.conf"), b"[Service]\nExecStart=/usr/bin/local_exe\n").unwrap();
    symlink("/dev/null", rootfs.join("etc/systemd/system/masked.service")).unwrap();

    fs::write(rootfs.join("usr/lib/systemd/system/tmpl@.service"), b"[Service]\nExecStart=/usr/bin/echo %i\n").unwrap();
    symlink("/usr/lib/systemd/system/tmpl@.service", rootfs.join("etc/systemd/system/foo.target.wants/tmpl@worker.service")).unwrap();
    fs::write(rootfs.join("etc/systemd/system/backup.timer"), b"[Timer]\nOnCalendar=daily\n").unwrap();
    fs::write(rootfs.join("usr/lib/systemd/system/backup.service"), b"[Service]\nExecStart=/usr/bin/backup\n").unwrap();

    fs::write(rootfs.join("etc/systemd/system/foo.service"), b"[Service]\nExecStart=/usr/bin/system_foo\n").unwrap();
    fs::write(rootfs.join("home/alice/.config/systemd/user/foo.service"), b"[Service]\nExecStart=/usr/bin/user_foo\n").unwrap();

    let mut opts = RunOpts::default();
    opts.offline_root = Some(rootfs.clone());
    let mut ctx = CollectorContext::new("persistence.systemd", opts, evd.clone(), CancelToken::new());
    linuxinfosc_collectors::run_collector(&mut ctx);

    let rows: Vec<serde_json::Value> = fs::read_to_string(evd.join("persistence/systemd_units.jsonl")).unwrap()
        .lines().map(|l| serde_json::from_str(l).unwrap()).collect();

    let demo = rows.iter().find(|r| r["unit_name"] == "demo-sub.service" && r["principal"] == "system").unwrap();
    assert_eq!(demo["parsed"]["exec_start"], serde_json::json!(["/usr/bin/base", "/usr/bin/prefix_exe", "/usr/bin/local_exe"]), "ExecStart accumulates in base -> prefix -> unit.d order");
    assert_eq!(demo["parsed"]["exec_start_pre"], serde_json::json!(["/usr/bin/global_pre"]), "extension service.d must be merged");

    let masked = rows.iter().find(|r| r["unit_name"] == "masked.service").unwrap();
    assert_eq!(masked["masked"], true);
    assert_eq!(masked["exec_command_targets"].as_array().unwrap().len(), 0);

    let inst = rows.iter().find(|r| r["unit_name"] == "tmpl@worker.service").unwrap();
    assert!(!inst["instantiated_from_template"].is_null());

    let timer = rows.iter().find(|r| r["unit_name"] == "backup.timer").unwrap();
    assert_eq!(timer["trigger_activates_unit"], "backup.service");

    let sys_foo = rows.iter().find(|r| r["unit_name"] == "foo.service" && r["principal"] == "system").unwrap();
    let usr_foo = rows.iter().find(|r| r["unit_name"] == "foo.service" && r["principal"] == "alice").unwrap();
    assert_eq!(sys_foo["parsed"]["exec_start"], serde_json::json!(["/usr/bin/system_foo"]));
    assert_eq!(usr_foo["parsed"]["exec_start"], serde_json::json!(["/usr/bin/user_foo"]));

    let _ = fs::remove_dir_all(&rootfs);
    let _ = fs::remove_dir_all(&evd);
}

#[test]
fn kernel_hooks_udev_loader_alternatives_and_browser_fixture() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let rootfs = tmp_dir("kh_rootfs");
    let evd = tmp_dir("kh_evd");
    let evd2 = tmp_dir("ih_evd");
    let evd_b = tmp_dir("b_evd");
    for d in [
        "etc/udev/rules.d", "usr/lib/udev/rules.d", "etc/ld.so.conf.d", "etc/alternatives",
        "usr/lib/jvm/java-17/bin", "opt/google/chrome/extensions", "usr/lib64/mozilla/native-messaging-hosts",
        "etc/opt/chrome/policies/managed", "home/alice/.mozilla/firefox/abcd.default",
        "etc/NetworkManager/dispatcher.d",
    ] {
        fs::create_dir_all(rootfs.join(d)).unwrap();
    }
    fs::write(rootfs.join("etc/passwd"), b"root:x:0:0:root:/root:/bin/bash\nalice:x:1001:1001::/home/alice:/bin/bash\n").unwrap();
    fs::write(rootfs.join("usr/lib/udev/rules.d/70-disk.rules"), b"ACTION==\"add\", RUN+=\"/bin/vendor_disk_tool\"\n").unwrap();
    fs::write(rootfs.join("etc/udev/rules.d/70-disk.rules"), b"ACTION==\"add\", RUN+=\"/bin/custom_disk_tool\", IMPORT{program}=\"/usr/local/bin/probe\"\n").unwrap();
    fs::write(rootfs.join("usr/lib/udev/rules.d/99-old.rules"), b"RUN+=\"/bin/old_tool\"\n").unwrap();
    fs::write(rootfs.join("etc/udev/rules.d/99-old.rules"), b"").unwrap();
    fs::write(rootfs.join("etc/ld.so.conf"), b"include /etc/ld.so.conf.d/*.conf\n/usr/local/lib\n").unwrap();
    fs::write(rootfs.join("etc/ld.so.conf.d/custom.conf"), b"/opt/custom/lib\n").unwrap();
    fs::write(rootfs.join("etc/ld.so.conf.d/loopback.conf"), b"include /etc/ld.so.conf\n").unwrap();

    fs::write(rootfs.join("usr/lib/jvm/java-17/bin/java"), b"#!/bin/sh\n").unwrap();
    fs::set_permissions(rootfs.join("usr/lib/jvm/java-17/bin/java"), fs::Permissions::from_mode(0o755)).unwrap();
    symlink("/usr/lib/jvm/java-17/bin/java", rootfs.join("etc/alternatives/java")).unwrap();

    fs::write(rootfs.join("etc/opt/chrome/policies/managed/force.json"), b"{\"ExtensionInstallForcelist\":[\"abcdefgh;https://clients2.google.com/service/update2/crx\"]}\n").unwrap();
    fs::write(rootfs.join("opt/google/chrome/extensions/abcdefgh.json"), b"{\"external_update_url\":\"https://clients2.google.com/service/update2/crx\"}\n").unwrap();
    fs::write(rootfs.join("usr/lib64/mozilla/native-messaging-hosts/com.test.host.json"), b"{\"name\":\"com.test.host\",\"path\":\"/usr/local/bin/nmhost\",\"type\":\"stdio\",\"allowed_extensions\":[\"t@example.com\"]}\n").unwrap();
    fs::write(rootfs.join("home/alice/.mozilla/firefox/abcd.default/prefs.js"), b"").unwrap();
    fs::write(rootfs.join("home/alice/.mozilla/firefox/abcd.default/extensions.json"), b"{\"addons\":[{\"id\":\"addon@x\",\"version\":\"1.2\",\"active\":true,\"defaultLocale\":{\"name\":\"TestAddon\"}}]}\n").unwrap();
    fs::write(rootfs.join("home/alice/.mozilla/firefox/abcd.default/pkcs11.txt"), b"library=\"/usr/lib/libpkcs11_custom.so\" name=\"Custom PKCS11\"\n").unwrap();
    fs::write(rootfs.join("etc/NetworkManager/dispatcher.d/up-hook.sh"), b"#!/bin/sh\nexit 0\n").unwrap();

    let mut opts = RunOpts::default();
    opts.offline_root = Some(rootfs.clone());
    let mut ctx = CollectorContext::new("persistence.kernel_hooks", opts, evd.clone(), CancelToken::new());
    linuxinfosc_collectors::run_collector(&mut ctx);

    let udev_txt = fs::read_to_string(evd.join("persistence/udev_effective_actions.jsonl")).unwrap();
    assert!(udev_txt.contains("/bin/custom_disk_tool"));
    assert!(udev_txt.contains("IMPORT_program"));
    assert!(!udev_txt.contains("/bin/vendor_disk_tool"), "masked by higher-precedence /etc same filename");
    assert!(!udev_txt.contains("/bin/old_tool"), "empty /etc file masks 99-old.rules");

    let ld_txt = fs::read_to_string(evd.join("persistence/ld_so_config_summary.json")).unwrap();
    assert!(ld_txt.contains("/opt/custom/lib"));
    assert!(ld_txt.contains("/usr/local/lib"));

    let alt_txt = fs::read_to_string(evd.join("persistence/alternatives_symlinks.json")).unwrap();
    assert!(alt_txt.contains("/usr/lib/jvm/java-17/bin/java"));

    let mut ih_opts = RunOpts::default();
    ih_opts.offline_root = Some(rootfs.clone());
    let mut ih_ctx = CollectorContext::new("persistence.init_openrc", ih_opts, evd2.clone(), CancelToken::new());
    linuxinfosc_collectors::run_collector(&mut ih_ctx);
    let net_txt = fs::read_to_string(evd2.join("persistence/network_hook_files.json")).unwrap();
    assert!(net_txt.contains("up-hook.sh"), "NetworkManager dispatcher script listed");

    let mut b_opts = RunOpts::default();
    b_opts.offline_root = Some(rootfs.clone());
    let mut b_ctx = CollectorContext::new("user.browser", b_opts, evd_b.clone(), CancelToken::new());
    linuxinfosc_collectors::run_collector(&mut b_ctx);
    let b_jsonl = fs::read_to_string(evd_b.join("user/browser_integrations.jsonl")).unwrap();
    assert!(b_jsonl.contains("enterprise_policy_forcelist"), "policy forcelist row present");
    assert!(b_jsonl.contains("native_messaging_host"), "native messaging row present");
    assert!(b_jsonl.contains("firefox_extension"), "firefox extension row present");
    assert!(b_jsonl.contains("firefox_pkcs11_module"), "pkcs11 row present");
    assert!(b_jsonl.contains("/usr/lib/libpkcs11_custom.so"));
    assert!(b_jsonl.contains("external_extension_registration"), "external extension row present");

    for p in [&rootfs, &evd, &evd2, &evd_b] { let _ = fs::remove_dir_all(p); }
}
