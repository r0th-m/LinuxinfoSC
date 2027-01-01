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

#[test]
fn web_logs_collected_from_dirs_conf_and_inventory_policy() {
    use linuxinfosc_core::spec::LogsPolicy;
    let rootfs = tmp_dir("weblog_rootfs");
    let evd = tmp_dir("weblog_evd");
    let evd_inv = tmp_dir("weblog_evd_inv");
    for d in ["var/log/nginx", "var/log/httpd", "etc/nginx/conf.d", "srv/weblogs"] {
        fs::create_dir_all(rootfs.join(d)).unwrap();
    }
    fs::write(rootfs.join("var/log/nginx/access.log"), b"10.0.0.1 - - [01/Jan/2027:10:00:00 +0800] \"POST /login HTTP/1.1\" 200\n").unwrap();
    fs::write(rootfs.join("var/log/nginx/access.log.2.gz"), b"fake-gz-bytes").unwrap();
    fs::write(rootfs.join("var/log/nginx/example.com.error.log"), b"2027/01/01 error sample\n").unwrap();
    fs::write(rootfs.join("var/log/httpd/access_log"), b"127.0.0.1 - frank [01/Jan/2027:10:00:00] \"GET / HTTP/1.0\" 200\n").unwrap();
    fs::write(rootfs.join("etc/nginx/nginx.conf"), b"user nginx;\nhttp {\n    access_log /var/log/nginx/access.log;\n    include /etc/nginx/conf.d/*.conf;\n}\n").unwrap();
    fs::write(rootfs.join("etc/nginx/conf.d/custom.conf"), b"server {\n    access_log /srv/weblogs/custom_access.log;\n    access_log /var/log/nginx/$host-var.log;\n}\n").unwrap();
    fs::write(rootfs.join("srv/weblogs/custom_access.log"), b"custom vhost hit\n").unwrap();

    let mut opts = RunOpts::default();
    opts.offline_root = Some(rootfs.clone());
    let mut ctx = CollectorContext::new("logs.syslog", opts, evd.clone(), CancelToken::new());
    linuxinfosc_collectors::run_collector(&mut ctx);

    for rel in [
        "raw/var/log/nginx/access.log",
        "raw/var/log/nginx/example.com.error.log",
        "raw/var/log/httpd/access_log",
        "raw/srv/weblogs/custom_access.log",
        "logs/web_logs_inventory.jsonl",
        "logs/web_logs_summary.json",
    ] {
        assert!(evd.join(rel).is_file(), "expected artifact {rel}; summary={:?} records={:?}", fs::read_to_string(evd.join("logs/web_logs_summary.json")).ok(), ctx.records.iter().map(|r| (&r.path, &r.status, &r.skip_reason)).collect::<Vec<_>>());
    }
    assert_eq!(fs::read(evd.join("raw/srv/weblogs/custom_access.log")).unwrap(), b"custom vhost hit\n");
    let summary: serde_json::Value = serde_json::from_str(&fs::read_to_string(evd.join("logs/web_logs_summary.json")).unwrap()).unwrap();
    assert!(summary["candidates_found"].as_u64().unwrap() >= 5);
    assert!(summary["dynamic_config_paths_skipped"].as_u64().unwrap() >= 1, "variable-based access_log skipped and counted");
    for r in &ctx.records {
        if r.is_evidence_payload() {
            let f = evd.join(&r.path);
            assert_eq!(linuxinfosc_core::hash::sha256_file(&f).unwrap(), r.sha256.clone().unwrap());
        }
    }

    let mut inv_opts = RunOpts::default();
    inv_opts.offline_root = Some(rootfs.clone());
    inv_opts.logs_policy = LogsPolicy::Inventory;
    let mut inv_ctx = CollectorContext::new("logs.syslog", inv_opts, evd_inv.clone(), CancelToken::new());
    linuxinfosc_collectors::run_collector(&mut inv_ctx);
    assert!(evd_inv.join("logs/web_logs_inventory.jsonl").is_file());
    assert!(!evd_inv.join("raw/var/log/nginx/access.log").exists(), "inventory policy must not copy web log payloads");
    let inv_summary: serde_json::Value = serde_json::from_str(&fs::read_to_string(evd_inv.join("logs/web_logs_summary.json")).unwrap()).unwrap();
    assert_eq!(inv_summary["files_copied"].as_u64(), Some(0));

    let _ = fs::remove_dir_all(&rootfs);
    let _ = fs::remove_dir_all(&evd);
    let _ = fs::remove_dir_all(&evd_inv);
}

#[test]
fn cloud_agents_text_trees_and_cloud_init_scripts_fixture() {
    let rootfs = tmp_dir("cloud_rootfs");
    let evd_a = tmp_dir("cloud_evd_a");
    let evd_p = tmp_dir("cloud_evd_p");
    for d in [
        "usr/local/share/aliyun-assist/work/inv_1",
        "var/lib/waagent/CustomScript/download/0",
        "etc/amazon/ssm",
        "var/lib/amazon/ssm/instance-associations/i-1",
        "etc/cloud/cloud.cfg.d",
        "var/lib/cloud/instance/scripts",
        "var/lib/cloud/instance/sem",
    ] {
        fs::create_dir_all(rootfs.join(d)).unwrap();
    }
    fs::write(rootfs.join("usr/local/share/aliyun-assist/work/inv_1/job.sh"), b"#!/bin/sh\nid > /tmp/pwned\n").unwrap();
    fs::write(rootfs.join("var/lib/waagent/CustomScript/download/0/run.sh"), b"#!/bin/bash\necho azure-backdoor\n").unwrap();
    fs::write(rootfs.join("var/lib/waagent/CustomScript/download/0/pkg.bin"), vec![0x7f, b'E', b'L', b'F', 0, 1, 2]).unwrap();
    fs::write(rootfs.join("etc/amazon/ssm/amazon-ssm-agent.json"), b"{\"Audit\":{\"CloudWatch\":\"false\"}}\n").unwrap();
    fs::write(rootfs.join("var/lib/amazon/ssm/instance-associations/i-1/stdout"), b"task output line\n").unwrap();

    fs::write(rootfs.join("etc/cloud/cloud.cfg.d/99-custom.cfg"), b"runcmd:\n - [ sh, -c, \"echo hi >> /etc/rc.local\" ]\n").unwrap();
    fs::write(rootfs.join("var/lib/cloud/instance/scripts/per-boot"), b"#!/bin/sh\necho backdoor-boot\n").unwrap();
    fs::write(rootfs.join("var/lib/cloud/instance/user-data.txt"), b"#cloud-config\npassword: bootstrappass\n").unwrap();
    fs::write(rootfs.join("var/lib/cloud/instance/obj.pkl"), b"\x80\x04N.").unwrap();
    fs::write(rootfs.join("var/lib/cloud/instance/sem/sem_once"), b"").unwrap();

    let mut opts_a = RunOpts::default();
    opts_a.offline_root = Some(rootfs.clone());
    let mut ctx_a = CollectorContext::new("logs.cloud_agents", opts_a, evd_a.clone(), CancelToken::new());
    linuxinfosc_collectors::run_collector(&mut ctx_a);

    let job_rel = "raw/usr/local/share/aliyun-assist/work/inv_1/job.sh";
    assert_eq!(fs::read(evd_a.join(job_rel)).unwrap(), b"#!/bin/sh\nid > /tmp/pwned\n");
    assert!(ctx_a.records.iter().any(|r| r.path == job_rel && r.contains_secrets), "cloud task scripts flagged contains_secrets");
    assert!(evd_a.join("raw/var/lib/waagent/CustomScript/download/0/run.sh").is_file());
    assert!(!evd_a.join("raw/var/lib/waagent/CustomScript/download/0/pkg.bin").exists(), "binary extension listed only in waagent text tree");
    let wa_listing = fs::read_to_string(evd_a.join("cloud_agents/azure_waagent_lib_listing.tsv")).unwrap();
    assert!(wa_listing.contains("pkg.bin") && wa_listing.contains("SKIP_TYPE"));
    assert!(evd_a.join("raw/etc/amazon/ssm/amazon-ssm-agent.json").is_file());
    assert!(evd_a.join("raw/var/lib/amazon/ssm/instance-associations/i-1/stdout").is_file());
    assert!(evd_a.join("cloud_agents/summary.json").is_file());

    let mut opts_p = RunOpts::default();
    opts_p.offline_root = Some(rootfs.clone());
    let mut ctx_p = CollectorContext::new("logs.pkg_history", opts_p, evd_p.clone(), CancelToken::new());
    linuxinfosc_collectors::run_collector(&mut ctx_p);
    assert!(evd_p.join("raw/etc/cloud/cloud.cfg.d/99-custom.cfg").is_file());
    let pb_rel = "raw/var/lib/cloud/instance/scripts/per-boot";
    assert!(evd_p.join(pb_rel).is_file());
    assert!(ctx_p.records.iter().any(|r| r.path == pb_rel && r.contains_secrets));
    assert!(evd_p.join("raw/var/lib/cloud/instance/user-data.txt").is_file());
    assert!(!evd_p.join("raw/var/lib/cloud/instance/obj.pkl").exists(), "python pickle cache excluded");
    let cl_listing = fs::read_to_string(evd_p.join("logs/cloud_init_lib_listing.tsv")).unwrap();
    assert!(cl_listing.contains("obj.pkl"), "excluded pickle still accounted in listing");

    for p in [&rootfs, &evd_a, &evd_p] { let _ = fs::remove_dir_all(p); }
}

#[test]
fn kubernetes_non_kubeadm_gate_and_sensitive_kubeconfigs() {
    use linuxinfosc_core::spec::SensitivePolicy;
    let rootfs = tmp_dir("kube_rootfs");
    let evd_m = tmp_dir("kube_evd_m");
    let evd_f = tmp_dir("kube_evd_f");
    let evd_na = tmp_dir("kube_evd_na");
    fs::create_dir_all(rootfs.join("var/lib/kubelet")).unwrap();
    fs::create_dir_all(rootfs.join("etc/rancher/k3s")).unwrap();
    fs::write(rootfs.join("var/lib/kubelet/config.yaml"), b"kind: KubeletConfiguration\napiVersion: kubelet.config.k8s.io/v1beta1\n").unwrap();
    fs::write(rootfs.join("var/lib/kubelet/kubeconfig"), b"apiVersion: v1\nclusters: []\nuser: secret-kubeconfig\n").unwrap();
    fs::write(rootfs.join("etc/rancher/k3s/k3s.yaml"), b"apiVersion: v1\nkind: Config\nk3s-secret-token: abc\n").unwrap();

    let mut m_opts = RunOpts::default();
    m_opts.offline_root = Some(rootfs.clone());
    let mut m_ctx = CollectorContext::new("runtime.kubernetes", m_opts, evd_m.clone(), CancelToken::new());
    linuxinfosc_collectors::run_collector(&mut m_ctx);
    assert!(evd_m.join("raw/var/lib/kubelet/config.yaml").is_file());
    assert!(!evd_m.join("raw/etc/rancher/k3s/k3s.yaml").exists(), "k3s kubeconfig gated by metadata-only");
    let ms: serde_json::Value = serde_json::from_str(&fs::read_to_string(evd_m.join("runtime/kubernetes_summary.json")).unwrap()).unwrap();
    assert_eq!(ms["kubelet_var_present"], true);
    assert_eq!(ms["rancher_or_k3s_present"], true);
    let kc_arr = ms["kubeconfigs"].as_array().unwrap();
    assert!(kc_arr.iter().any(|k| k["path"] == "/var/lib/kubelet/kubeconfig" && k["content_collected"] == false));

    let mut f_opts = RunOpts::default();
    f_opts.offline_root = Some(rootfs.clone());
    f_opts.sensitive = SensitivePolicy::Full;
    let mut f_ctx = CollectorContext::new("runtime.kubernetes", f_opts, evd_f.clone(), CancelToken::new());
    linuxinfosc_collectors::run_collector(&mut f_ctx);
    assert!(evd_f.join("raw/etc/rancher/k3s/k3s.yaml").is_file());
    let k3s_rel = "raw/etc/rancher/k3s/k3s.yaml";
    assert!(f_ctx.records.iter().any(|r| r.path == k3s_rel && r.contains_secrets));

    let empty_root = tmp_dir("kube_empty_root");
    let mut na_opts = RunOpts::default();
    na_opts.offline_root = Some(empty_root.clone());
    let mut na_ctx = CollectorContext::new("runtime.kubernetes", na_opts, evd_na.clone(), CancelToken::new());
    linuxinfosc_collectors::run_collector(&mut na_ctx);
    assert!(na_ctx.records.iter().any(|r| r.status == linuxinfosc_report::ArtifactStatus::NotApplicable));

    for p in [&rootfs, &evd_m, &evd_f, &evd_na, &empty_root] { let _ = fs::remove_dir_all(p); }
}

#[test]
fn cloud_cli_credentials_metadata_gate_and_full_copy() {
    use linuxinfosc_core::spec::SensitivePolicy;
    let rootfs = tmp_dir("cred_rootfs");
    let evd_m = tmp_dir("cred_evd_m");
    let evd_f = tmp_dir("cred_evd_f");
    for d in ["root/.azure", "home/alice/.tccli", "etc"] {
        fs::create_dir_all(rootfs.join(d)).unwrap();
    }
    fs::write(rootfs.join("etc/passwd"), b"root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n").unwrap();
    fs::write(rootfs.join("root/.ossutilconfig"), b"[Credentials]\naccessKeyID=LTAI_FAKE_TEST\naccessKeySecret=SECRETVAL\n").unwrap();
    fs::write(rootfs.join("root/.s3cfg"), b"access_key = FAKEKEY\nsecret_key = FAKESECRET\n").unwrap();
    fs::write(rootfs.join("home/alice/.tccli/default.configure"), b"secretId = SID_FAKE\nsecretKey = SKEY_FAKE\n").unwrap();
    fs::write(rootfs.join("root/.azure/azureProfile.json"), b"{\"subscriptions\":[]}\n").unwrap();

    let mut m_opts = RunOpts::default();
    m_opts.offline_root = Some(rootfs.clone());
    let mut m_ctx = CollectorContext::new("sensitive.credentials", m_opts, evd_m.clone(), CancelToken::new());
    linuxinfosc_collectors::run_collector(&mut m_ctx);
    let ms: serde_json::Value = serde_json::from_str(&fs::read_to_string(evd_m.join("sensitive/credentials_inventory.json")).unwrap()).unwrap();
    let entries = ms["entries"].as_array().unwrap();
    for suffix in ["/root/.ossutilconfig", "/root/.s3cfg", "/home/alice/.tccli/default.configure", "/root/.azure/azureProfile.json"] {
        assert!(entries.iter().any(|e| e["path"].as_str().map(|p| p.ends_with(suffix)).unwrap_or(false)), "missing metadata entry for {suffix}");
    }
    assert!(!evd_m.join("raw/root/.ossutilconfig").exists(), "metadata-only must not copy cloud credential file bodies");

    let mut f_opts = RunOpts::default();
    f_opts.offline_root = Some(rootfs.clone());
    f_opts.sensitive = SensitivePolicy::Full;
    let mut f_ctx = CollectorContext::new("sensitive.credentials", f_opts, evd_f.clone(), CancelToken::new());
    linuxinfosc_collectors::run_collector(&mut f_ctx);
    assert!(evd_f.join("raw/root/.ossutilconfig").is_file());
    assert!(evd_f.join("raw/home/alice/.tccli/default.configure").is_file());
    assert!(evd_f.join("raw/root/.azure/azureProfile.json").is_file());

    for p in [&rootfs, &evd_m, &evd_f] { let _ = fs::remove_dir_all(p); }
}

#[test]
fn imds_skipped_cleanly_in_offline_root_and_written_as_json() {
    let rootfs = tmp_dir("imds_rootfs");
    let evd = tmp_dir("imds_evd");
    fs::create_dir_all(rootfs.join("etc")).unwrap();
    fs::write(rootfs.join("etc/os-release"), b"NAME=\"TestOS\"\nID=test\n").unwrap();
    let mut opts = RunOpts::default();
    opts.offline_root = Some(rootfs.clone());
    let mut ctx = CollectorContext::new("volatile.system", opts, evd.clone(), CancelToken::new());
    linuxinfosc_collectors::run_collector(&mut ctx);
    let v: serde_json::Value = serde_json::from_str(&fs::read_to_string(evd.join("machine/imds.json")).unwrap()).unwrap();
    assert_eq!(v["skipped"], true);
    assert_eq!(v["reason"], "OFFLINE_ROOT_MODE_NO_NETWORK");
    let _ = fs::remove_dir_all(&rootfs);
    let _ = fs::remove_dir_all(&evd);
}

#[test]
fn l0_walk_excludes_its_own_output_dir_inside_walk_root() {
    let rootfs = tmp_dir("l0_rootfs");
    let evd = rootfs.join("out_evd_self");
    fs::create_dir_all(rootfs.join("etc")).unwrap();
    fs::write(rootfs.join("etc/hello.conf"), b"data=1\n").unwrap();
    fs::create_dir_all(&evd).unwrap();
    fs::write(evd.join("preexisting.txt"), b"should-be-excluded-by-out_abs").unwrap();

    let mut opts = RunOpts::default();
    opts.offline_root = Some(rootfs.clone());
    let mut ctx = CollectorContext::new("inventory.index", opts, evd.clone(), CancelToken::new());
    linuxinfosc_collectors::run_collector(&mut ctx);
    let idx_txt = fs::read_to_string(evd.join("inventory/index.jsonl")).unwrap();
    assert!(idx_txt.contains("hello.conf"), "fixture file indexed");
    assert!(!idx_txt.contains("preexisting.txt"), "self output directory excluded from index walk");
    assert!(evd.join("inventory/index.efu").is_file());
    let summary: serde_json::Value = serde_json::from_str(&fs::read_to_string(evd.join("inventory/index_summary.json")).unwrap()).unwrap();
    assert!(summary["entries"].as_u64().unwrap() >= 2);

    let _ = fs::remove_dir_all(&rootfs);
}
