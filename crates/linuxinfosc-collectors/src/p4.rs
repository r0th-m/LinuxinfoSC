use std::path::Path;

use serde_json::{json, Value};

use linuxinfosc_report::ArtifactStatus;

use crate::ctx::CollectorContext;

pub fn containers(ctx: &mut CollectorContext) {
    const CFG_CAP: u64 = 64 << 20;
    const LOG_SINGLE_CAP: u64 = 64 << 20;
    const LOG_CONTAINER_CAP: u64 = 256 << 20;
    const LOG_TOTAL_BUDGET: u64 = 2 << 30;

    ctx.mirror_into("/etc/docker", "raw", 16 << 20, 16 << 20, false, None);
    ctx.mirror_into("/etc/containerd", "raw", 16 << 20, 16 << 20, false, None);
    ctx.mirror_into("/etc/isulad", "raw", 16 << 20, 16 << 20, false, None);
    ctx.mirror_into("/etc/crictl.yaml", "raw", 2 << 20, 2 << 20, false, None);

    let mut data_roots: Vec<String> = vec!["/var/lib/docker".to_string()];
    let daemon_json_logical = "/etc/docker/daemon.json";
    let daemon_json_resolved = ctx.resolve_src(daemon_json_logical);
    if let Some(txt) = std::fs::read_to_string(&daemon_json_resolved).ok() {
        let parsed: Option<Value> = serde_json::from_str(&txt).ok();
        if let Some(dr) = parsed.as_ref().and_then(|v| v.get("data-root")).and_then(|v| v.as_str()) {
            if !dr.trim().is_empty() && dr != "/var/lib/docker" {
                data_roots.push(dr.trim_end_matches('/').to_string());
            }
        }
    }

    let mut summary_containers = Vec::new();
    let mut log_files_copied = 0usize;
    let mut log_files_skipped_budget = Vec::new();
    let mut total_log_bytes = 0u64;
    let mut docker_data_roots_found = Vec::new();
    let mut docker_containers_root_unreadable = Vec::new();
    let mut image_repos_copied = Vec::new();
    let mut copied_hostconfig = 0usize;
    let mut copied_config_v2 = 0usize;

    for dr in &data_roots {
        let dr_resolved = ctx.resolve_src(dr);
        let dr_meta = match std::fs::metadata(&dr_resolved) {
            Ok(m) if m.is_dir() => m,
            Ok(_) => continue,
            Err(e) => {
                if e.kind() == std::io::ErrorKind::PermissionDenied {
                    docker_data_roots_found.push(dr.clone());
                    docker_containers_root_unreadable.push(format!("{dr}: {e}"));
                    ctx.degrade(format!("cannot access Docker data root {dr}: {e}"), "PRIVILEGE", Some(dr));
                }
                continue;
            }
        };
        let _ = dr_meta;
        docker_data_roots_found.push(dr.clone());
        let image_root = dr_resolved.join("image");
        if let Ok(rd) = std::fs::read_dir(&image_root) {
            for e in rd.flatten() {
                let repos = e.path().join("repositories.json");
                if repos.is_file() {
                    let driver = e.file_name().to_string_lossy().to_string();
                    let dest = format!("runtime/containers/docker/image/{driver}/repositories.json");
                    if ctx.copy_one(&repos, &dest, CFG_CAP, false, false).is_ok() {
                        image_repos_copied.push(format!("{dr}/image/{driver}/repositories.json"));
                    }
                }
            }
        }
        let legacy_repos = dr_resolved.join("repositories.json");
        if legacy_repos.is_file() {
            if ctx.copy_one(&legacy_repos, "runtime/containers/docker/repositories.json", CFG_CAP, false, false).is_ok() {
                image_repos_copied.push(format!("{dr}/repositories.json"));
            }
        }

        let croot = dr_resolved.join("containers");
        match std::fs::metadata(&croot) {
            Ok(m) if m.is_dir() => {}
            Ok(_) => continue,
            Err(e) => {
                if e.kind() == std::io::ErrorKind::PermissionDenied {
                    ctx.degrade(format!("cannot stat {dr}/containers: {e}"), "PRIVILEGE", Some(&format!("{dr}/containers")));
                    docker_containers_root_unreadable.push(format!("{dr}/containers: {e}"));
                }
                continue;
            }
        }
        let rd = match std::fs::read_dir(&croot) {
            Ok(rd) => rd,
            Err(e) => {
                ctx.degrade(format!("cannot list {dr}/containers: {e}"), if e.kind() == std::io::ErrorKind::PermissionDenied { "PRIVILEGE" } else { "FILESYSTEM" }, Some(&format!("{dr}/containers")));
                docker_containers_root_unreadable.push(format!("{dr}/containers: {e}"));
                continue;
            }
        };
        for e in rd.flatten() {
            if ctx.cancel.is_cancelled() { break; }
            let p = e.path();
            if !p.is_dir() { continue; }
            let id = e.file_name().to_string_lossy().to_string();
            let mut info = serde_json::Map::new();
            info.insert("container_id".into(), json!(id));
            info.insert("data_root".into(), json!(dr));
            let mut pid_from_cfg: Option<i64> = None;
            let mut running_from_cfg: Option<bool> = None;

            let cfg_path = p.join("config.v2.json");
            if cfg_path.is_file() {
                let mut parsed_cfg: Option<Value> = None;
                if let Ok(t) = std::fs::read_to_string(&cfg_path) {
                    parsed_cfg = serde_json::from_str::<Value>(&t).ok();
                }
                match ctx.copy_one(&cfg_path, &format!("runtime/containers/docker/{id}/config.v2.json"), CFG_CAP, false, true) {
                    Ok(_) => {
                        copied_config_v2 += 1;
                        if let Some(v) = &parsed_cfg {
                            info.insert("name".into(), v.get("Name").cloned().unwrap_or(Value::Null));
                            info.insert("created".into(), v.get("Created").cloned().unwrap_or(Value::Null));
                            info.insert("image_config_ref".into(), v.get("Image").cloned().unwrap_or(Value::Null));
                            info.insert("image".into(), v.pointer("/Config/Image").cloned().unwrap_or(Value::Null));
                            info.insert("cmd".into(), v.pointer("/Config/Cmd").cloned().unwrap_or(Value::Null));
                            info.insert("entrypoint".into(), v.pointer("/Config/Entrypoint").cloned().unwrap_or(Value::Null));
                            info.insert("working_dir".into(), v.pointer("/Config/WorkingDir").cloned().unwrap_or(Value::Null));
                            info.insert("user".into(), v.pointer("/Config/User").cloned().unwrap_or(Value::Null));
                            info.insert("labels".into(), v.pointer("/Config/Labels").cloned().unwrap_or(Value::Null));
                            info.insert("env_count".into(), v.pointer("/Config/Env").and_then(|x| x.as_array()).map(|a| json!(a.len())).unwrap_or(json!(0)));
                            info.insert("env_content_collected_in_file".into(), json!(true));
                            info.insert("mounts".into(), v.get("MountPoints").cloned().unwrap_or(Value::Null));
                            info.insert("graph_driver_data".into(), v.pointer("/GraphDriver/Data").cloned().unwrap_or(Value::Null));
                            let st = v.get("State").cloned().unwrap_or(Value::Null);
                            if let Some(pid) = st.get("Pid").and_then(|x| x.as_i64()) { pid_from_cfg = Some(pid); }
                            if let Some(r) = st.get("Running").and_then(|x| x.as_bool()) { running_from_cfg = Some(r); }
                            info.insert("state_running".into(), st.get("Running").cloned().unwrap_or(Value::Null));
                            info.insert("state_status".into(), st.get("Status").cloned().unwrap_or(Value::Null));
                            info.insert("state_pid".into(), st.get("Pid").cloned().unwrap_or(Value::Null));
                            info.insert("state_started_at".into(), st.get("StartedAt").cloned().unwrap_or(Value::Null));
                            info.insert("state_finished_at".into(), st.get("FinishedAt").cloned().unwrap_or(Value::Null));
                            info.insert("state_exit_code".into(), st.get("ExitCode").cloned().unwrap_or(Value::Null));
                            info.insert("restart_count".into(), v.get("RestartCount").cloned().unwrap_or(Value::Null));
                        } else {
                            info.insert("config_v2_parse_ok".into(), json!(false));
                        }
                    }
                    Err(err) => {
                        ctx.degrade(format!("copy failed for {dr}/containers/{id}/config.v2.json: {err}"), "FILESYSTEM", Some(&format!("{dr}/containers/{id}/config.v2.json")));
                    }
                }
            } else {
                info.insert("config_v2_present".into(), json!(false));
            }

            let hc_path = p.join("hostconfig.json");
            if hc_path.is_file() {
                let parsed_hc: Option<Value> = std::fs::read_to_string(&hc_path).ok().and_then(|t| serde_json::from_str(&t).ok());
                match ctx.copy_one(&hc_path, &format!("runtime/containers/docker/{id}/hostconfig.json"), CFG_CAP, false, false) {
                    Ok(_) => {
                        copied_hostconfig += 1;
                        if let Some(v) = &parsed_hc {
                            info.insert("privileged".into(), v.get("Privileged").cloned().unwrap_or(Value::Bool(false)));
                            info.insert("cap_add".into(), v.get("CapAdd").cloned().unwrap_or(Value::Null));
                            info.insert("cap_drop".into(), v.get("CapDrop").cloned().unwrap_or(Value::Null));
                            info.insert("security_opt".into(), v.get("SecurityOpt").cloned().unwrap_or(Value::Null));
                            info.insert("network_mode".into(), v.get("NetworkMode").cloned().unwrap_or(Value::Null));
                            info.insert("pid_mode".into(), v.get("PidMode").cloned().unwrap_or(Value::Null));
                            info.insert("ipc_mode".into(), v.get("IpcMode").cloned().unwrap_or(Value::Null));
                            info.insert("binds".into(), v.get("Binds").cloned().unwrap_or(Value::Null));
                            info.insert("mounts_hc".into(), v.get("Mounts").cloned().unwrap_or(Value::Null));
                            info.insert("restart_policy".into(), v.get("RestartPolicy").cloned().unwrap_or(Value::Null));
                            info.insert("log_config".into(), v.get("LogConfig").cloned().unwrap_or(Value::Null));
                        }
                    }
                    Err(err) => {
                        ctx.degrade(format!("copy failed for {dr}/containers/{id}/hostconfig.json: {err}"), "FILESYSTEM", Some(&format!("{dr}/containers/{id}/hostconfig.json")));
                    }
                }
            }

            if let Some(pid) = pid_from_cfg {
                let alive = pid > 0 && ctx.resolve_src(&format!("/proc/{pid}")).exists();
                info.insert("pid_alive_in_proc_now".into(), json!(alive));
                info.insert("state_running_consistent_with_proc".into(), json!(running_from_cfg.map(|r| r == alive || (!r && pid == 0))));
            } else {
                info.insert("pid_alive_in_proc_now".into(), Value::Null);
            }

            for aux in ["hostname", "hosts", "resolv.conf"] {
                let ap = p.join(aux);
                if ap.is_file() {
                    let _ = ctx.copy_one(&ap, &format!("runtime/containers/docker/{id}/{aux}"), 4 << 20, false, false);
                }
            }

            let mut container_log_bytes = 0u64;
            let mut container_log_files: Vec<Value> = Vec::new();
            if let Ok(lrd) = std::fs::read_dir(&p) {
                for ent in lrd.flatten() {
                    let fname = ent.file_name().to_string_lossy().to_string();
                    if !fname.ends_with(".log") { continue; }
                    let fpath = ent.path();
                    if !fpath.is_file() { continue; }
                    let sz = std::fs::metadata(&fpath).map(|m| m.len()).unwrap_or(0);
                    let logical_log = format!("{dr}/containers/{id}/{fname}");
                    if sz > LOG_SINGLE_CAP || container_log_bytes + sz > LOG_CONTAINER_CAP || total_log_bytes + sz > LOG_TOTAL_BUDGET {
                        log_files_skipped_budget.push(json!({
                            "path": logical_log,
                            "size": sz,
                            "reason": "LOG_BUDGET",
                        }));
                        container_log_files.push(json!({"file": fname, "size": sz, "copied": false, "reason": "LOG_BUDGET"}));
                        continue;
                    }
                    let dest = format!("runtime/containers/docker/{id}/{fname}");
                    if ctx.copy_one(&fpath, &dest, LOG_SINGLE_CAP, false, true).is_ok() {
                        log_files_copied += 1;
                        container_log_bytes += sz;
                        total_log_bytes += sz;
                        container_log_files.push(json!({"file": fname, "size": sz, "copied": true}));
                    }
                }
            }
            info.insert("log_files".into(), Value::Array(container_log_files));
            info.insert("log_bytes_copied".into(), json!(container_log_bytes));
            summary_containers.push(Value::Object(info));
        }
    }

    summary_containers.sort_by(|a, b| a.get("container_id").and_then(|x| x.as_str()).cmp(&b.get("container_id").and_then(|x| x.as_str())));

    let mut sockets = serde_json::Map::new();
    for s in ["/var/run/docker.sock", "/run/docker.sock", "/run/containerd/containerd.sock", "/var/run/crio/crio.sock", "/var/run/isulad.sock"] {
        sockets.insert(s.to_string(), json!(ctx.resolve_src(s).exists()));
    }

    let containerd_meta_paths = [
        "/var/lib/containerd/io.containerd.metadata.v1.bolt/meta.db",
        "/run/containerd",
    ];
    let containerd_meta_present = ctx.resolve_src(containerd_meta_paths[0]).is_file();
    let containerd_tasks_root_logical = "/run/containerd/io.containerd.runtime.v2.task";
    let containerd_tasks_root = ctx.resolve_src(containerd_tasks_root_logical);
    let mut containerd_running_tasks = Vec::new();
    if containerd_tasks_root.is_dir() {
        if let Ok(ns_rd) = std::fs::read_dir(&containerd_tasks_root) {
            for ns in ns_rd.flatten() {
                if !ns.path().is_dir() { continue; }
                let ns_name = ns.file_name().to_string_lossy().to_string();
                if let Ok(t_rd) = std::fs::read_dir(ns.path()) {
                    for task in t_rd.flatten() {
                        if !task.path().is_dir() { continue; }
                        let tid = task.file_name().to_string_lossy().to_string();
                        let mut tinfo = serde_json::Map::new();
                        tinfo.insert("namespace".into(), json!(ns_name));
                        tinfo.insert("id".into(), json!(tid));
                        let init_pid = std::fs::read_to_string(task.path().join("init.pid")).ok().and_then(|s| s.trim().parse::<i64>().ok());
                        tinfo.insert("init_pid".into(), json!(init_pid));
                        if let Some(pid) = init_pid {
                            tinfo.insert("init_pid_alive_in_proc".into(), json!(pid > 0 && ctx.resolve_src(&format!("/proc/{pid}")).exists()));
                        }
                        let tcfg = task.path().join("config.json");
                        if tcfg.is_file() {
                            if ctx.copy_one(&tcfg, &format!("runtime/containers/containerd/{ns_name}/{tid}/config.json"), CFG_CAP, false, true).is_ok() {
                                tinfo.insert("bundle_config_copied".into(), json!(true));
                            }
                        }
                        containerd_running_tasks.push(Value::Object(tinfo));
                    }
                }
            }
        }
    }

    let mut podman_containers = Vec::new();
    let podman_oc = ctx.resolve_src("/var/lib/containers/storage/overlay-containers");
    if podman_oc.is_dir() {
        if let Ok(rd) = std::fs::read_dir(&podman_oc) {
            for e in rd.flatten() {
                if !e.path().is_dir() { continue; }
                let id = e.file_name().to_string_lossy().to_string();
                let ucfg = e.path().join("userdata/config.json");
                if ucfg.is_file() {
                    let _ = ctx.copy_one(&ucfg, &format!("runtime/containers/podman/{id}/config.json"), CFG_CAP, false, true);
                }
                podman_containers.push(json!({"id": id}));
            }
        }
    }

    let mut cri_log_links = Vec::new();
    let cri_dir = ctx.resolve_src("/var/log/containers");
    if let Ok(rd) = std::fs::read_dir(&cri_dir) {
        for e in rd.flatten() {
            let p = e.path();
            let target = std::fs::read_link(&p).ok().map(|t| t.to_string_lossy().to_string());
            if let Some(t) = &target {
                let link_logical = format!("/var/log/containers/{}", e.file_name().to_string_lossy());
                ctx.note_symlink(&link_logical, t.clone());
            }
            cri_log_links.push(json!({
                "name": e.file_name().to_string_lossy(),
                "symlink_target": target,
            }));
        }
    }
    ctx.write_dir_listing("/var/log/containers", "runtime/containers/cri_var_log_containers_listing.txt");
    ctx.write_dir_listing("/var/log/pods", "runtime/containers/kubelet_var_log_pods_listing.txt");

    let runtime_root_seen = !docker_data_roots_found.is_empty()
        || ctx.resolve_src("/var/lib/containerd").is_dir()
        || ctx.resolve_src("/var/lib/containers/storage").is_dir()
        || ctx.resolve_src("/run/containerd").is_dir()
        || ctx.resolve_src("/etc/docker").is_dir()
        || sockets.values().any(|v| v.as_bool().unwrap_or(false));

    let note = if docker_data_roots_found.is_empty() {
        "No Docker data-root present; checked containerd/Podman/CRI paths and sockets (no socket API or CLI exec used)"
    } else if summary_containers.is_empty() && !docker_containers_root_unreadable.is_empty() {
        "Docker data-root exists but containers directory unreadable under current privileges (CAP_MISSING)"
    } else {
        "Read directly from /var/lib/docker/containers (and custom data-root) config.v2.json/hostconfig.json without docker/containerd CLI or socket API; config.v2.json and container logs are flagged contains_secrets=true (Env/log content may hold credentials); logs copied whole-file under LOG_BUDGET without mid-file truncation"
    };

    let _ = ctx.write_json("runtime/containers_summary.json", &json!({
        "collection_method": "passive_filesystem_zero_exec_no_socket_api",
        "docker_data_roots_checked": data_roots,
        "docker_data_roots_found": docker_data_roots_found,
        "docker_containers_root_unreadable": docker_containers_root_unreadable,
        "docker_container_dirs_seen": summary_containers.len(),
        "docker_containers_with_config_v2_copied": copied_config_v2,
        "config_files_copied_with_secrets_flag": copied_config_v2,
        "docker_hostconfig_copied": copied_hostconfig,
        "docker_image_repositories_copied": image_repos_copied,
        "container_logs_copied": log_files_copied,
        "container_log_bytes_copied": total_log_bytes,
        "container_logs_skipped_by_log_budget_count": log_files_skipped_budget.len(),
        "container_logs_skipped_by_log_budget": log_files_skipped_budget,
        "log_budget_bytes_total": LOG_TOTAL_BUDGET,
        "log_budget_bytes_per_container": LOG_CONTAINER_CAP,
        "sockets_present": Value::Object(sockets),
        "containerd_meta_db_present": containerd_meta_present,
        "containerd_run_dir": containerd_meta_paths[1],
        "containerd_runtime_dir_present": ctx.resolve_src(containerd_meta_paths[1]).is_dir(),
        "containerd_running_tasks": containerd_running_tasks,
        "podman_overlay_containers_count": podman_containers.len(),
        "podman_containers": podman_containers,
        "cri_var_log_containers_entries": cri_log_links.len(),
        "containers": summary_containers,
        "note": note,
    }), Some("/var/lib/docker/containers"), true);

    if summary_containers.is_empty() && !runtime_root_seen && containerd_running_tasks.is_empty() && podman_containers.is_empty() {
        ctx.emit_job_status(ArtifactStatus::NotApplicable, Some("NOT_APPLICABLE"), Some("no Docker/Podman/containerd data root, socket, or config found"));
    } else if summary_containers.is_empty() && !docker_containers_root_unreadable.is_empty() && copied_config_v2 == 0 {
        ctx.emit_job_status(ArtifactStatus::NotApplicable, Some("CAP_MISSING"), Some("Docker data root exists but container configs unreadable in current privilege context"));
    }
}

pub fn kubernetes(ctx: &mut CollectorContext) {
    let kube = ctx.resolve_src("/etc/kubernetes");
    let manifests = ctx.resolve_src("/etc/kubernetes/manifests");
    let kubelet_var_present = ctx.resolve_src("/var/lib/kubelet").is_dir();
    let rancher_etc_present = ctx.resolve_src("/etc/rancher").is_dir();
    let rancher_var_present = ctx.resolve_src("/var/lib/rancher").is_dir();
    if !kube.exists() && !kubelet_var_present && !rancher_etc_present && !rancher_var_present {
        ctx.emit_job_status(ArtifactStatus::NotApplicable, Some("NOT_APPLICABLE"), Some("no /etc/kubernetes, /var/lib/kubelet or rancher/k3s directories found"));
        return;
    }

    ctx.mirror_into("/etc/kubernetes/manifests", "raw", 16 << 20, u64::MAX, false, None);
    ctx.copy_logical("/var/lib/kubelet/config.yaml", 4 << 20, false, false).ok();

    for manifest_dir in [
        "/var/lib/rancher/k3s/server/static/manifests",
        "/var/lib/rancher/k3s/server/manifests",
        "/var/lib/rancher/k3s/agent/pod-manifests",
    ] {
        if ctx.resolve_src(manifest_dir).is_dir() {
            ctx.mirror_into(manifest_dir, "raw", 32 << 20, u64::MAX, false, None);
        }
    }
    for cfg in ["/etc/rancher/k3s/config.yaml", "/etc/rancher/rke2/config.yaml"] {
        if ctx.resolve_src(cfg).is_file() {
            ctx.copy_logical(cfg, 4 << 20, false, false).ok();
        }
    }

    let kubeconfig_paths = [
        "/etc/kubernetes/kubelet.conf",
        "/etc/kubernetes/admin.conf",
        "/etc/kubernetes/controller-manager.conf",
        "/etc/kubernetes/scheduler.conf",
        "/var/lib/kubelet/kubeconfig",
        "/var/lib/kubelet/kubelet.conf",
        "/etc/rancher/k3s/k3s.yaml",
        "/etc/rancher/rke2/rke2.yaml",
    ];
    let mut kubeconfigs_meta = Vec::new();
    for logical in kubeconfig_paths {
        let resolved = ctx.resolve_src(logical);
        if resolved.is_file() {
            let meta = std::fs::metadata(&resolved).ok();
            let copied = if ctx.sensitive_full() {
                ctx.copy_logical(logical, 16 << 20, false, true).is_ok()
            } else {
                false
            };
            if !copied {
                ctx.degrade(format!("{logical} contains kubeconfig credentials; recorded metadata only (use --sensitive full to include content)"), "CONFIG", Some(logical));
            }
            kubeconfigs_meta.push(json!({
                "path": logical,
                "size": meta.as_ref().map(|m| m.len()),
                "mtime_secs": meta.and_then(|m| m.modified().ok()).and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs()),
                "content_collected": copied,
            }));
        }
    }

    let sa_dir_logical = "/var/run/secrets/kubernetes.io/serviceaccount";
    let sa_dir = ctx.resolve_src(sa_dir_logical);
    let mut serviceaccount_host_present = false;
    if sa_dir.is_dir() {
        serviceaccount_host_present = true;
        for sub in ["namespace", "ca.crt"] {
            let lg = format!("{sa_dir_logical}/{sub}");
            if ctx.resolve_src(&lg).is_file() {
                ctx.copy_logical(&lg, 1 << 20, false, false).ok();
            }
        }
        let tok_lg = format!("{sa_dir_logical}/token");
        let tok_exists = ctx.resolve_src(&tok_lg).is_file();
        if tok_exists && ctx.sensitive_full() {
            ctx.copy_logical(&tok_lg, 1 << 20, false, true).ok();
        }
    }

    let mut pki_entries = Vec::new();
    fn walk_pki(base: &Path, cur: &Path, out: &mut Vec<Value>, depth: usize) {
        if depth > 8 { return; }
        if let Ok(rd) = std::fs::read_dir(cur) {
            for e in rd.flatten() {
                let p = e.path();
                let name = e.file_name().to_string_lossy().into_owned();
                if p.is_dir() { walk_pki(base, &p, out, depth + 1); continue; }
                let is_key = name.contains("key") || name.ends_with(".key") || name.ends_with(".p12");
                let rel = p.strip_prefix(base).unwrap_or(&p).to_string_lossy().replace('\\', "/");
                let m = e.metadata().ok();
                out.push(json!({
                    "relative_path": rel,
                    "size": m.as_ref().map(|m| m.len()),
                    "is_private_key": is_key,
                    "content_collected": false,
                }));
            }
        }
    }
    let pki_root = ctx.resolve_src("/etc/kubernetes/pki");
    if pki_root.is_dir() {
        walk_pki(&pki_root, &pki_root, &mut pki_entries, 0);
        if ctx.sensitive_full() {
            for e in &pki_entries {
                if let Some(rel) = e.get("relative_path").and_then(|x| x.as_str()) {
                    ctx.copy_logical(&format!("/etc/kubernetes/pki/{rel}"), 16 << 20, false, true).ok();
                }
            }
        }
    }

    let manifests_count = std::fs::read_dir(&manifests).map(|r| r.count()).unwrap_or(0);
    let _ = ctx.write_json("runtime/kubernetes_summary.json", &json!({
        "static_pod_manifests_count": manifests_count,
        "pki_file_count": pki_entries.len(),
        "kubeconfigs": kubeconfigs_meta,
        "kubelet_var_present": kubelet_var_present,
        "rancher_or_k3s_present": rancher_etc_present || rancher_var_present,
        "serviceaccount_dir_present": serviceaccount_host_present,
        "sensitive_policy": if ctx.sensitive_full() { "full" } else { "metadata-only" },
        "pki_inventory": pki_entries,
    }), Some("/etc/kubernetes"), false);
}
