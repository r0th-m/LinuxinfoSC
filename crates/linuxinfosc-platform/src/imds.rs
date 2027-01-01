//! Read-only IMDS (instance metadata service) probe over raw TCP/HTTP/1.0.
//!
//! Safety boundaries:
//! - Direct `TcpStream::connect_timeout` to literal IPv4 addresses only: no DNS lookups, no HTTP proxy env honored.
//! - Strict per-request timeouts and one overall wall-clock budget deadline.
//! - Never fetches `user-data` / `customData` or OAuth token endpoints (`/token`, `oauth2/token`).
//! - In metadata-only mode role credential responses keep only `AccessKeyId` and `Expiration`
//!   (for CloudTrail/ActionTrail correlation) and record whether secret fields were present.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use serde_json::{json, Map, Value};

pub struct ImdsOutcome {
    pub report: Value,
    pub full_secrets: Vec<(String, Value)>,
}

const SENSITIVE_JSON_KEYS: &[&str] = &[
    "accesskeysecret", "secretaccesskey", "securitytoken", "token", "secret",
    "userdata", "customdata", "password", "privatekey",
];

fn strip_sensitive_fields(v: &mut Value, redacted_counter: &mut usize) {
    match v {
        Value::Object(map) => {
            let keys: Vec<String> = map.keys().cloned().collect();
            for k in keys {
                let kl = k.to_ascii_lowercase();
                if SENSITIVE_JSON_KEYS.contains(&kl.as_str()) || kl.contains("secret") || kl.contains("privatekey") {
                    map.remove(&k);
                    *redacted_counter += 1;
                } else if let Some(val) = map.get_mut(&k) {
                    strip_sensitive_fields(val, redacted_counter);
                }
            }
        }
        Value::Array(arr) => {
            for it in arr.iter_mut() {
                strip_sensitive_fields(it, redacted_counter);
            }
        }
        _ => {}
    }
}

pub fn redact_role_credentials(raw: &str) -> Value {
    let parsed: Value = serde_json::from_str(raw).unwrap_or(Value::Null);
    let Some(obj) = parsed.as_object() else {
        return json!({"parse_ok": false, "raw_len": raw.len()});
    };
    let pick = |name: &str| obj.get(name).and_then(|v| v.as_str()).map(|s| s.to_string());
    let secret_present = ["AccessKeySecret", "SecretAccessKey", "SecurityToken"]
        .iter()
        .any(|k| obj.get(*k).map(|v| !v.is_null() && v.as_str().map(|s| !s.is_empty()).unwrap_or(true)).unwrap_or(false));
    json!({
        "parse_ok": true,
        "Code": pick("Code"),
        "AccessKeyId": pick("AccessKeyId"),
        "Expiration": pick("Expiration"),
        "LastUpdated": pick("LastUpdated"),
        "Type": pick("Type"),
        "secret_fields_present_redacted": secret_present,
    })
}

fn decode_chunked(body: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < body.len() {
        let Some(rel) = body[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Err("incomplete chunk size line".to_string());
        };
        let line = std::str::from_utf8(&body[pos..pos + rel]).map_err(|e| e.to_string())?;
        let hex_part = line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(hex_part, 16).map_err(|e| format!("bad chunk size {hex_part}: {e}"))?;
        pos += rel + 2;
        if size == 0 {
            return Ok(out);
        }
        if pos + size + 2 > body.len() {
            return Err("incomplete chunk data".to_string());
        }
        out.extend_from_slice(&body[pos..pos + size]);
        pos += size + 2;
    }
    Ok(out)
}

fn parse_http_head(head: &[u8]) -> Result<(u16, BTreeMap<String, String>), String> {
    let text = std::str::from_utf8(head).map_err(|e| e.to_string())?;
    let mut lines = text.split("\r\n");
    let status_line = lines.next().ok_or_else(|| "empty status line".to_string())?;
    let code: u16 = status_line.split_whitespace().nth(1).ok_or_else(|| "bad status line".to_string())?
        .parse().map_err(|_| "non-numeric status".to_string())?;
    let mut headers = BTreeMap::new();
    for l in lines {
        if l.is_empty() { continue; }
        if let Some((k, v)) = l.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    Ok((code, headers))
}

fn read_http_response(stream: &mut TcpStream, max_body: usize) -> Result<(u16, Vec<u8>), String> {
    let mut buf = Vec::with_capacity(8192);
    let mut tmp = [0u8; 8192];
    let head_end;
    loop {
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            head_end = p + 4;
            break;
        }
        if buf.len() > 32 * 1024 {
            return Err("http response headers exceed 32KB".to_string());
        }
        let n = stream.read(&mut tmp).map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("eof before http headers complete".to_string());
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let (code, headers) = parse_http_head(&buf[..head_end - 4])?;
    let is_chunked = headers.get("transfer-encoding").map(|v| v.to_ascii_lowercase().contains("chunked")).unwrap_or(false);
    let content_len = headers.get("content-length").and_then(|v| v.parse::<usize>().ok()).map(|n| n.min(max_body));
    let read_limit = content_len.unwrap_or(max_body).saturating_add(4096).min(max_body + 64 * 1024);
    loop {
        if buf.len() - head_end >= read_limit {
            break;
        }
        if let Some(cl) = content_len {
            if buf.len() - head_end >= cl {
                break;
            }
        } else if is_chunked {
            let body_so_far = &buf[head_end..];
            if decode_chunked(body_so_far).is_ok() {
                break;
            }
        }
        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(e) => {
                let kind = e.kind();
                if (kind == std::io::ErrorKind::WouldBlock || kind == std::io::ErrorKind::TimedOut) && !is_chunked {
                    if let Some(cl) = content_len {
                        if buf.len() - head_end < cl { return Err(format!("body timeout: got {} of {cl}", buf.len() - head_end)); }
                    }
                    break;
                }
                if (kind == std::io::ErrorKind::WouldBlock || kind == std::io::ErrorKind::TimedOut) && is_chunked {
                    if let Ok(dec) = decode_chunked(&buf[head_end..]) {
                        if !dec.is_empty() { return Ok((code, dec)); }
                    }
                    return Err("chunked body timeout".to_string());
                }
                return Err(e.to_string());
            }
        }
    }
    let raw_body = &buf[head_end..];
    if is_chunked {
        return match decode_chunked(raw_body) {
            Ok(dec) => Ok((code, dec.into_iter().take(max_body).collect())),
            Err(_) if !raw_body.is_empty() => Ok((code, Vec::new())),
            Err(e) => Err(e),
        };
    }
    let take_n = raw_body.len().min(content_len.unwrap_or(max_body)).min(max_body);
    Ok((code, raw_body[..take_n].to_vec()))
}

fn http_req(
    addr: SocketAddr,
    method: &str,
    path: &str,
    host_hdr: &str,
    extra_headers: &[(&str, &str)],
    connect_to: Duration,
    io_to: Duration,
    max_body: usize,
) -> Result<(u16, Vec<u8>), String> {
    if !path.starts_with('/') || path.contains('\r') || path.contains('\n') || host_hdr.contains('\r') || host_hdr.contains('\n') {
        return Err("unsafe request target/header".to_string());
    }
    for (k, v) in extra_headers {
        if k.contains(['\r', '\n']) || v.contains(['\r', '\n']) {
            return Err("unsafe header".to_string());
        }
    }
    let mut stream = TcpStream::connect_timeout(&addr, connect_to).map_err(|e| e.to_string())?;
    stream.set_read_timeout(Some(io_to)).map_err(|e| e.to_string())?;
    stream.set_write_timeout(Some(io_to)).map_err(|e| e.to_string())?;
    stream.set_nodelay(true).ok();
    let mut req = format!("{method} {path} HTTP/1.0\r\nHost: {host_hdr}\r\nAccept: */*\r\nUser-Agent: LinuxInfoSC\r\nConnection: close\r\n");
    if method == "PUT" {
        req.push_str("Content-Length: 0\r\n");
    }
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    read_http_response(&mut stream, max_body)
}

fn clean_segment(s: &str) -> Option<String> {
    let s = s.trim().trim_matches('/').trim();
    if s.is_empty() || s.len() > 128 { return None; }
    if !s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '+' | '=' | ',' | '@')) {
        return None;
    }
    Some(s.to_string())
}

pub fn probe_imds(full_sensitive: bool, budget_ms: u64) -> ImdsOutcome {
    let start = Instant::now();
    let budget_ms = budget_ms.clamp(200, 5000);
    let deadline = start + Duration::from_millis(budget_ms);
    let mut budget_exhausted = false;
    let mut probes_log: Vec<Value> = Vec::new();

    let mut do_req = |ip: Ipv4Addr, method: &str, path: &str, host_hdr: &str, extra: &[(&str, &str)], max_body: usize, connect_cap_ms: u64, io_cap_ms: u64| -> Option<(u16, Vec<u8>)> {
        if budget_exhausted { return None; }
        let now = Instant::now();
        if now >= deadline || deadline.duration_since(now) < Duration::from_millis(40) {
            budget_exhausted = true;
            return None;
        }
        let left = deadline.duration_since(now);
        let ct = Duration::from_millis(connect_cap_ms).min(left);
        let io = Duration::from_millis(io_cap_ms).min(left);
        let t0 = Instant::now();
        let addr = SocketAddr::new(std::net::IpAddr::V4(ip), 80);
        match http_req(addr, method, path, host_hdr, extra, ct, io, max_body) {
            Ok((code, body)) => {
                if probes_log.len() < 96 {
                    probes_log.push(json!({"target": ip.to_string(), "method": method, "path": path, "status": code, "ms": t0.elapsed().as_millis() as u64}));
                }
                Some((code, body))
            }
            Err(e) => {
                if probes_log.len() < 96 {
                    probes_log.push(json!({"target": ip.to_string(), "method": method, "path": path, "error": e.chars().take(120).collect::<String>(), "ms": t0.elapsed().as_millis() as u64}));
                }
                None
            }
        }
    };

    let mut identity: Option<Value> = None;
    let mut full_secrets: Vec<(String, Value)> = Vec::new();

    let meta_ip = Ipv4Addr::new(169, 254, 169, 254);
    let mut token_hdr: Option<(String, String)> = None;
    if let Some((200, body)) = do_req(meta_ip, "PUT", "/latest/api/token", "169.254.169.254", &[("X-aws-ec2-metadata-token-ttl-seconds", "60")], 4096, 180, 250) {
        if let Ok(tok) = String::from_utf8(body) {
            let tok = tok.trim().to_string();
            if !tok.is_empty() && tok.len() < 512 && tok.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' || c == '=') {
                token_hdr = Some(("X-aws-ec2-metadata-token".to_string(), tok));
            }
        }
    }

    let get_ec2_text = |path: &str, connect_cap_ms: u64, io_cap_ms: u64, dreq: &mut dyn FnMut(Ipv4Addr, &str, &str, &str, &[(&str, &str)], usize, u64, u64) -> Option<(u16, Vec<u8>)>| -> Option<String> {
        let owned_headers: Vec<(&str, &str)> = token_hdr.as_ref().map(|(k, v)| vec![(k.as_str(), v.as_str())]).unwrap_or_default();
        match dreq(meta_ip, "GET", path, "169.254.169.254", &owned_headers, 64 * 1024, connect_cap_ms, io_cap_ms) {
            Some((200, body)) => {
                let s = String::from_utf8_lossy(&body).trim().to_string();
                if s.is_empty() || s.starts_with('<') || s.len() > 4096 { None } else { Some(s) }
            }
            _ => None,
        }
    };

    if let Some(instance_id) = get_ec2_text("/latest/meta-data/instance-id", 180, 250, &mut do_req).and_then(|s| clean_segment(&s)) {
        let mut fields = Map::new();
        fields.insert("instance_id".to_string(), json!(instance_id));

        let mut vendor = "ec2_compatible".to_string();
        let region_id = get_ec2_text("/latest/meta-data/region-id", 120, 200, &mut do_req);
        if let Some(r) = region_id.clone() { fields.insert("region_id".to_string(), json!(r)); }
        let az = get_ec2_text("/latest/meta-data/placement/availability-zone", 120, 200, &mut do_req)
            .or_else(|| get_ec2_text("/latest/meta-data/zone-id", 120, 200, &mut do_req));
        if let Some(z) = az { fields.insert("availability_zone".to_string(), json!(z)); }
        let region = get_ec2_text("/latest/meta-data/placement/region", 120, 200, &mut do_req).or(region_id.clone());
        if let Some(r) = region { fields.insert("region".to_string(), json!(r)); }

        for (key, path) in [
            ("instance_type", "/latest/meta-data/instance-type"),
            ("vpc_id", "/latest/meta-data/vpc-id"),
            ("local_ipv4", "/latest/meta-data/local-ipv4"),
            ("public_ipv4", "/latest/meta-data/public-ipv4"),
            ("local_hostname", "/latest/meta-data/local-hostname"),
            ("mac", "/latest/meta-data/mac"),
        ] {
            if let Some(v) = get_ec2_text(path, 120, 180, &mut do_req) {
                fields.insert(key.to_string(), json!(v));
            }
        }
        if let Some(sgs) = get_ec2_text("/latest/meta-data/security-groups", 120, 180, &mut do_req) {
            fields.insert("security_groups".to_string(), json!(sgs.lines().map(|l| l.trim()).filter(|l| !l.is_empty()).take(64).collect::<Vec<_>>()));
        }

        let mut role_info: Option<(&'static str, String)> = None; // (source_label, role_name)
        if let Some(r) = get_ec2_text("/latest/meta-data/ram/security-credentials/", 120, 180, &mut do_req).and_then(|s| clean_segment(s.lines().next().unwrap_or(""))) {
            vendor = "aliyun".to_string();
            role_info = Some(("aliyun_ram", r));
        } else if let Some(r) = get_ec2_text("/latest/meta-data/iam/security-credentials/", 120, 180, &mut do_req).and_then(|s| clean_segment(s.lines().next().unwrap_or(""))) {
            if vendor == "ec2_compatible" { vendor = "aws".to_string(); }
            role_info = Some(("aws_iam", r));
        }
        if vendor == "ec2_compatible" && region_id.is_some() {
            vendor = "aliyun".to_string();
        }

        if let Some((label, role)) = role_info {
            fields.insert("instance_role_name".to_string(), json!(role));
            let cred_path = if label == "aliyun_ram" {
                format!("/latest/meta-data/ram/security-credentials/{role}")
            } else {
                format!("/latest/meta-data/iam/security-credentials/{role}")
            };
            let owned_headers: Vec<(&str, &str)> = token_hdr.as_ref().map(|(k, v)| vec![(k.as_str(), v.as_str())]).unwrap_or_default();
            if let Some((200, body)) = do_req(meta_ip, "GET", &cred_path, "169.254.169.254", &owned_headers, 64 * 1024, 120, 200) {
                if let Ok(raw_txt) = String::from_utf8(body) {
                    let red = redact_role_credentials(&raw_txt);
                    fields.insert("sts_credential_metadata".to_string(), red);
                    if full_sensitive {
                        if let Ok(full_v) = serde_json::from_str::<Value>(&raw_txt) {
                            full_secrets.push((format!("imds_{label}_credentials_full.json"), full_v));
                        }
                    }
                }
            }
        }

        fields.insert("vendor".to_string(), json!(vendor));
        fields.insert("endpoint_ip".to_string(), json!("169.254.169.254"));
        identity = Some(Value::Object(fields));
    } else {
        // Azure instance document on 169.254.169.254 (Metadata: true header; no token endpoints touched)
        if let Some((200, body)) = do_req(meta_ip, "GET", "/metadata/instance?api-version=2021-02-01", "169.254.169.254", &[("Metadata", "true")], 256 * 1024, 200, 300) {
            if let Ok(mut v) = serde_json::from_str::<Value>(std::str::from_utf8(&body).unwrap_or("{}")) {
                if v.get("compute").is_some() {
                    let mut redacted = 0usize;
                    strip_sensitive_fields(&mut v, &mut redacted);
                    let comp = v.get("compute").cloned().unwrap_or(json!({}));
                    identity = Some(json!({
                        "vendor": "azure",
                        "endpoint_ip": "169.254.169.254",
                        "instance_id": comp.get("vmId").cloned().unwrap_or(Value::Null),
                        "region": comp.get("location").cloned().unwrap_or(Value::Null),
                        "instance_type": comp.get("vmSize").cloned().unwrap_or(Value::Null),
                        "azure_compute_metadata_redacted": v,
                        "azure_userdata_fields_stripped_count": redacted,
                        "managed_identity_token_probed": false,
                    }));
                }
            }
        }

        // Alibaba secondary endpoint 100.100.100.200
        if identity.is_none() {
            let alt_ip = Ipv4Addr::new(100, 100, 100, 200);
            if let Some((200, body)) = do_req(alt_ip, "GET", "/latest/meta-data/instance-id", "100.100.100.200", &[], 4096, 150, 200) {
                let iid = String::from_utf8_lossy(&body).trim().to_string();
                if let Some(iid) = clean_segment(&iid) {
                    let mut f = Map::new();
                    f.insert("vendor".to_string(), json!("aliyun"));
                    f.insert("endpoint_ip".to_string(), json!("100.100.100.200"));
                    f.insert("instance_id".to_string(), json!(iid));
                    if let Some((200, rb)) = do_req(alt_ip, "GET", "/latest/meta-data/region-id", "100.100.100.200", &[], 4096, 120, 180) {
                        f.insert("region_id".to_string(), json!(String::from_utf8_lossy(&rb).trim()));
                    }
                    if let Some((200, cb)) = do_req(alt_ip, "GET", "/latest/meta-data/ram/security-credentials/", "100.100.100.200", &[], 4096, 120, 180) {
                        let rtxt = String::from_utf8_lossy(&cb).to_string();
                        if let Some(role) = rtxt.lines().next().and_then(clean_segment) {
                            f.insert("instance_role_name".to_string(), json!(role));
                            let cp = format!("/latest/meta-data/ram/security-credentials/{role}");
                            if let Some((200, credb)) = do_req(alt_ip, "GET", &cp, "100.100.100.200", &[], 64 * 1024, 120, 200) {
                                if let Ok(raw) = String::from_utf8(credb) {
                                    f.insert("sts_credential_metadata".to_string(), redact_role_credentials(&raw));
                                    if full_sensitive {
                                        if let Ok(fv) = serde_json::from_str::<Value>(&raw) {
                                            full_secrets.push(("imds_aliyun_credentials_full.json".to_string(), fv));
                                        }
                                    }
                                }
                            }
                        }
                    }
                    identity = Some(Value::Object(f));
                }
            }
        }

        // GCP metadata on 169.254.169.254 with Metadata-Flavor: Google (never fetch /token)
        if identity.is_none() {
            let gh = [("Metadata-Flavor", "Google")];
            if let Some((200, body)) = do_req(meta_ip, "GET", "/computeMetadata/v1/instance/id", "metadata.google.internal", &gh, 4096, 150, 200) {
                let gid = String::from_utf8_lossy(&body).trim().to_string();
                if !gid.is_empty() && gid.chars().all(|c| c.is_ascii_digit()) {
                    let mut f = Map::new();
                    f.insert("vendor".to_string(), json!("gcp"));
                    f.insert("endpoint_ip".to_string(), json!("169.254.169.254"));
                    f.insert("instance_id".to_string(), json!(gid));
                    for (key, p) in [
                        ("project_id", "/computeMetadata/v1/project/project-id"),
                        ("zone_full", "/computeMetadata/v1/instance/zone"),
                        ("machine_type_full", "/computeMetadata/v1/instance/machine-type"),
                        ("service_accounts", "/computeMetadata/v1/instance/service-accounts/"),
                    ] {
                        if let Some((200, b)) = do_req(meta_ip, "GET", p, "metadata.google.internal", &gh, 8192, 120, 180) {
                            let s = String::from_utf8_lossy(&b).trim().to_string();
                            if key == "service_accounts" {
                                f.insert(key.to_string(), json!(s.lines().map(|l| l.trim()).filter(|l| !l.is_empty()).take(32).collect::<Vec<_>>()));
                            } else {
                                f.insert(key.to_string(), json!(s.rsplit('/').next().unwrap_or(&s)));
                            }
                        }
                    }
                    identity = Some(Value::Object(f));
                }
            }
        }
    }

    let report = json!({
        "imds_mode": "auto",
        "reachable_cloud_instance": identity.is_some(),
        "total_budget_ms": budget_ms,
        "total_elapsed_ms": start.elapsed().as_millis() as u64,
        "budget_exhausted": budget_exhausted,
        "identity": identity,
        "full_secret_content_saved_to_separate_files": !full_secrets.is_empty(),
        "notes": [
            "Read-only link-local IMDS queries over raw TCP sockets; bypasses HTTP proxy env and target shell/tools",
            "Never requests user-data/customData or OAuth token endpoints; metadata-only keeps only STS AccessKeyId and Expiration for audit-log correlation",
            "Guest OS has no built-in history log of past IMDS queries by processes; check web access logs for 169.254.169.254/metadata.google.internal probes"
        ],
        "probes": probes_log,
    });

    ImdsOutcome { report, full_secrets }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    #[test]
    fn redact_role_credentials_drops_all_secret_material() {
        let raw = r#"{"Code":"Success","AccessKeyId":"STS.NTExample123","AccessKeySecret":"TOPSECRET_DO_NOT_SAVE","SecurityToken":"LONGTOKEN_DONOTSAVE","Expiration":"2027-01-01T12:00:00Z"}"#;
        let red = redact_role_credentials(raw);
        let s = serde_json::to_string(&red).unwrap();
        assert!(s.contains("STS.NTExample123"));
        assert!(s.contains("2027-01-01T12:00:00Z"));
        assert!(!s.contains("TOPSECRET_DO_NOT_SAVE"));
        assert!(!s.contains("LONGTOKEN_DONOTSAVE"));
        assert_eq!(red["secret_fields_present_redacted"], true);
    }

    #[test]
    fn strip_sensitive_fields_removes_nested_userdata_and_tokens() {
        let mut v = json!({"compute": {"vmId": "abc", "userData": "c2VjcmV0", "nested": [{"customData": "x", "ok": 1}]}, "token": "t"});
        let mut n = 0;
        strip_sensitive_fields(&mut v, &mut n);
        assert_eq!(n, 3);
        assert_eq!(v["compute"]["vmId"], "abc");
        assert_eq!(v["compute"]["nested"][0]["ok"], 1);
        assert!(v.get("token").is_none());
    }

    #[test]
    fn http_req_parses_content_length_and_chunked_via_local_listener() {
        for (mode, response) in [
            ("cl", b"HTTP/1.0 200 OK\r\nContent-Length: 12\r\n\r\nhello-world!".to_vec()),
            ("chunked", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n7\r\n-world!\r\n0\r\n\r\n".to_vec()),
        ] {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = match listener.local_addr().unwrap() {
                std::net::SocketAddr::V4(v4) => v4,
                _ => unreachable!(),
            };
            let h = thread::spawn(move || {
                if let Ok((mut s, _)) = listener.accept() {
                    let mut b = [0u8; 1024];
                    let _ = s.read(&mut b);
                    let _ = s.write_all(&response);
                    let _ = s.flush();
                }
            });
            let res = http_req(SocketAddr::V4(addr), "GET", "/test", "127.0.0.1", &[], Duration::from_millis(500), Duration::from_millis(800), 4096);
            h.join().unwrap();
            let (code, body) = res.unwrap();
            assert_eq!(code, 200);
            assert_eq!(body, b"hello-world!", "mode {mode}");
        }
    }
}
