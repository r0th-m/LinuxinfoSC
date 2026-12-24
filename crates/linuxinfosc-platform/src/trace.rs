use std::net::{Ipv4Addr, Ipv6Addr};

use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[repr(C)]
pub struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

pub fn dns_classic_bpf() -> Vec<SockFilter> {
    // Indices:
    // 0: ldh [12]
    // 1: jeq 0x0800 jt=1 (->3) jf=7 (->9 ret0)
    // 2: jmp +6 (->9 ret0)
    // 3: ldb [23]
    // 4: jeq 17 jt=2 (->7 load dport) jf=0 (->5)
    // 5: jeq 6 jt=1 (->7 load dport) jf=3 (->9 ret0)
    // 6: jmp +3 (->10 guard ret0)
    // 7: ldh [36] dport
    // 8: jeq 53 jt=0 (->9? need accept at 9) jf=1 (->10 ret0)
    // 9: ret 65535 (accept)
    // 10: ret 0 (drop)
    vec![
        SockFilter { code: 0x28, jt: 0, jf: 0, k: 12 },        // 0
        SockFilter { code: 0x15, jt: 1, jf: 8, k: 0x0800 },    // 1: eq ->3, neq ->10 drop
        SockFilter { code: 0x05, jt: 0, jf: 0, k: 7 },         // 2 ->10 drop
        SockFilter { code: 0x30, jt: 0, jf: 0, k: 23 },        // 3
        SockFilter { code: 0x15, jt: 2, jf: 0, k: 17 },        // 4 ->7 if UDP
        SockFilter { code: 0x15, jt: 1, jf: 4, k: 6 },         // 5 ->7 if TCP, jf=4 ->10 drop
        SockFilter { code: 0x05, jt: 0, jf: 0, k: 3 },         // 6 ->10 drop (unreachable)
        SockFilter { code: 0x28, jt: 0, jf: 0, k: 36 },        // 7 load dport
        SockFilter { code: 0x15, jt: 0, jf: 1, k: 53 },        // 8 ->9 accept if 53 else ->10 drop
        SockFilter { code: 0x06, jt: 0, jf: 0, k: 65535 },     // 9 accept
        SockFilter { code: 0x06, jt: 0, jf: 0, k: 0 },         // 10 drop
    ]
}

pub fn pack_sock_filter(prog: &[SockFilter]) -> Vec<u8> {
    let mut out = Vec::with_capacity(prog.len() * 8);
    for f in prog {
        out.extend_from_slice(&f.code.to_ne_bytes());
        out.push(f.jt);
        out.push(f.jf);
        out.extend_from_slice(&f.k.to_ne_bytes());
    }
    out
}

#[derive(Debug, Clone)]
pub struct DnsFrame {
    pub src_ip: String,
    pub dst_ip: String,
    pub src_port: u16,
    pub dst_port: u16,
    pub transport: &'static str,
    pub payload: Vec<u8>,
}

pub fn parse_dns_frame(frame: &[u8]) -> Option<DnsFrame> {
    if frame.len() < 14 {
        return None;
    }
    let mut l3_off = 14usize;
    let mut ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    if ethertype == 0x8100 || ethertype == 0x88a8 {
        if frame.len() < 18 { return None; }
        ethertype = u16::from_be_bytes([frame[16], frame[17]]);
        l3_off = 18;
    }
    let l3 = frame.get(l3_off..)?;
    if ethertype != 0x0800 && (l3.first()? >> 4) != 4 {
        if ethertype != 0x86dd && (l3.first()? >> 4) != 6 {
            return None;
        }
    }
    let version = l3[0] >> 4;
    if version == 4 {
        let ihl = (l3[0] & 0x0f) as usize * 4;
        if ihl < 20 || l3.len() < ihl + 8 {
            return None;
        }
        let total = u16::from_be_bytes([l3[2], l3[3]]) as usize;
        let end = if total >= ihl { l3.len().min(ihl + total - ihl) } else { l3.len() };
        let end = end.min(l3.len());
        let frag = u16::from_be_bytes([l3[6], l3[7]]);
        if frag & 0x1fff != 0 {
            return None; // non-first fragment has no transport header
        }
        let proto = l3[9];
        let src_ip = Ipv4Addr::new(l3[12], l3[13], l3[14], l3[15]).to_string();
        let dst_ip = Ipv4Addr::new(l3[16], l3[17], l3[18], l3[19]).to_string();
        transport_ports_payload(proto, &l3[ihl..end], &src_ip, &dst_ip)
    } else if version == 6 {
        if l3.len() < 40 { return None; }
        let mut next = l3[6];
        let mut off = 40usize;
        let payload_len = u16::from_be_bytes([l3[4], l3[5]]) as usize;
        let l4_limit = (40 + payload_len).min(l3.len());
        for _ in 0..8 {
            match next {
                0 | 43 | 60 => {
                    if off + 2 > l4_limit { return None; }
                    let hdr_ext_len = (l3[off + 1] as usize + 1) * 8;
                    next = l3[off];
                    off += hdr_ext_len;
                }
                44 => {
                    if off + 8 > l4_limit { return None; }
                    let foff = u16::from_be_bytes([l3[off + 2], l3[off + 3]]) & 0xfff8;
                    if foff != 0 { return None; }
                    next = l3[off];
                    off += 8;
                }
                _ => break,
            }
        }
        if off > l4_limit { return None; }
        let src = Ipv6Addr::from(<[u8; 16]>::try_from(&l3[8..24]).ok()?);
        let dst = Ipv6Addr::from(<[u8; 16]>::try_from(&l3[24..40]).ok()?);
        transport_ports_payload(next, &l3[off..l4_limit], &src.to_string(), &dst.to_string())
    } else {
        None
    }
}

fn transport_ports_payload(proto: u8, t: &[u8], src_ip: &str, dst_ip: &str) -> Option<DnsFrame> {
    if t.len() < 8 {
        return None;
    }
    let sport = u16::from_be_bytes([t[0], t[1]]);
    let dport = u16::from_be_bytes([t[2], t[3]]);
    if dport != 53 {
        return None;
    }
    match proto {
        17 => {
            if t.len() < 8 { return None; }
            let ulen = u16::from_be_bytes([t[4], t[5]]) as usize;
            let end = if ulen >= 8 { t.len().min(ulen) } else { t.len() };
            Some(DnsFrame { src_ip: src_ip.into(), dst_ip: dst_ip.into(), src_port: sport, dst_port: dport, transport: "udp", payload: t[8..end.min(t.len())].to_vec() })
        }
        6 => {
            if t.len() < 20 { return None; }
            let data_off = (t[12] >> 4) as usize * 4;
            if data_off < 20 || data_off > t.len() { return None; }
            Some(DnsFrame { src_ip: src_ip.into(), dst_ip: dst_ip.into(), src_port: sport, dst_port: dport, transport: "tcp", payload: t[data_off..].to_vec() })
        }
        _ => None,
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct DnsQuestion {
    pub qname: String,
    pub qtype: u16,
    pub qclass: u16,
}

#[derive(Debug, Clone, Serialize)]
pub struct DnsDecoded {
    pub id: u16,
    pub qr: u8,
    pub opcode: u8,
    pub questions: Vec<DnsQuestion>,
}

pub fn decode_dns_name(msg: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut pos = start;
    let mut consumed = 0usize;
    let mut jumped = false;
    let mut seen_offsets = Vec::new();
    let mut total_label_bytes = 0usize;

    loop {
        if seen_offsets.len() > 64 {
            return None;
        }
        let b = *msg.get(pos)?;
        if b == 0 {
            if !jumped {
                consumed += 1;
            }
            return Some((labels.join("."), consumed));
        }
        if b & 0xC0 == 0xC0 {
            let b2 = *msg.get(pos + 1)?;
            let ptr = (((b as usize & 0x3f) << 8) | b2 as usize) & 0x3fff;
            if ptr >= msg.len() || seen_offsets.contains(&ptr) {
                return None;
            }
            seen_offsets.push(pos);
            if !jumped {
                consumed += 2;
            }
            pos = ptr;
            jumped = true;
            continue;
        }
        if b & 0xC0 != 0 || b > 63 {
            return None;
        }
        let len = b as usize;
        total_label_bytes += len + 1;
        if total_label_bytes > 254 {
            return None;
        }
        let s = *msg.get(pos + 1 + len - 1)?;
        let _ = s;
        let label = &msg[pos + 1..pos + 1 + len];
        labels.push(String::from_utf8_lossy(label).into_owned());
        pos += len + 1;
        if !jumped {
            consumed += len + 1;
        }
    }
}

pub fn decode_dns_message(payload: &[u8]) -> Option<DnsDecoded> {
    if payload.len() < 12 {
        return None;
    }
    let id = u16::from_be_bytes([payload[0], payload[1]]);
    let flags = u16::from_be_bytes([payload[2], payload[3]]);
    let qdcount = u16::from_be_bytes([payload[4], payload[5]]) as usize;
    if qdcount > 64 {
        return None;
    }
    let mut pos = 12usize;
    let mut questions = Vec::new();
    for _ in 0..qdcount {
        let (qname, used) = decode_dns_name(payload, pos)?;
        pos += used;
        let qtype = u16::from_be_bytes(payload.get(pos..pos + 2)?.try_into().ok()?);
        let qclass = u16::from_be_bytes(payload.get(pos + 2..pos + 4)?.try_into().ok()?);
        pos += 4;
        questions.push(DnsQuestion { qname, qtype, qclass });
    }
    Some(DnsDecoded { id, qr: ((flags >> 15) & 1) as u8, opcode: ((flags >> 11) & 0x0f) as u8, questions })
}

#[cfg(target_os = "linux")]
pub mod sys {
    use std::collections::{BTreeSet, HashMap};
    use std::fs::{File, OpenOptions};
    use std::io::{BufWriter, Write};
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant};

    use linuxinfosc_core::{CollectError, Result};
    use serde_json::{json, Value};

    use super::*;
    use crate::netlink;

    #[derive(Debug, Clone, Default)]
    pub struct DnsTraceOpts {
        pub duration_secs: u64,
        pub iface_index: u32, // 0 = all interfaces
        pub max_events: u64,
        pub max_bytes_out: u64,
        pub refresh_owner_ms: u64,
    }

    #[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
    pub struct SockOwner {
        pub pid: u32,
        pub comm: String,
        pub cmdline: String,
    }

    fn build_udp_owner_cache() -> (HashMap<u16, Vec<u64>>, HashMap<u64, SockOwner>, bool) {
        let mut port_inodes: HashMap<u16, Vec<u64>> = HashMap::new();
        let mut wanted_inodes = BTreeSet::new();
        if let Ok(mut sock) = netlink::sys::NlSocket::open(netlink::NETLINK_SOCK_DIAG) {
            for (fam, proto) in [(2u8, 17u8), (10u8, 17u8)] {
                let req = netlink::parse_inet_diag_req_bytes(fam, proto, 0xffff_ffff);
                if let Ok((msgs, _)) = sock.dump(netlink::SOCK_DIAG_BY_FAMILY, &req, Duration::from_secs(2)) {
                    for (_, body) in msgs {
                        if let Some(s) = netlink::parse_inet_diag_msg(&body) {
                            if s.inode > 0 {
                                port_inodes.entry(s.local_port).or_default().push(s.inode);
                                wanted_inodes.insert(s.inode);
                            }
                        }
                    }
                }
            }
        }

        let mut inode_owner: HashMap<u64, SockOwner> = HashMap::new();
        let mut complete = true;
        let start = Instant::now();
        if let Ok(rd) = std::fs::read_dir("/proc") {
            for ent in rd.flatten() {
                if start.elapsed() > Duration::from_millis(400) {
                    complete = false;
                    break;
                }
                let pid: u32 = match ent.file_name().to_string_lossy().parse() {
                    Ok(v) => v,
                    Err(_) => continue,
                };
                let fd_dir = ent.path().join("fd");
                let Ok(fds) = std::fs::read_dir(&fd_dir) else { continue };
                for fd in fds.flatten() {
                    let Ok(link) = std::fs::read_link(fd.path()) else { continue };
                    let ls = link.to_string_lossy();
                    let Some(rest) = ls.strip_prefix("socket:[") else { continue };
                    let Some(num) = rest.strip_suffix(']') else { continue };
                    let Ok(ino) = num.parse::<u64>() else { continue };
                    if wanted_inodes.contains(&ino) && !inode_owner.contains_key(&ino) {
                        let comm = std::fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default().trim().to_string();
                        let cmd = std::fs::read(format!("/proc/{pid}/cmdline")).ok()
                            .map(|b| crate::proc_parse::parse_cmdline(&b).join(" ")).unwrap_or_default();
                        inode_owner.insert(ino, SockOwner { pid, comm, cmdline: cmd });
                    }
                }
            }
        }
        (port_inodes, inode_owner, complete)
    }

    pub fn run_dns_packet_trace(opts: &DnsTraceOpts, cancel: &linuxinfosc_core::CancelToken, out_dir: &Path) -> Result<Value> {
        std::fs::create_dir_all(out_dir)?;
        unsafe {
            let proto = (3u16).to_be(); // ETH_P_ALL
            let fd = libc::socket(libc::AF_PACKET, libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC, proto as libc::c_int);
            if fd < 0 {
                return Err(CollectError::io("socket(AF_PACKET)", &std::io::Error::last_os_error()));
            }
            struct Guard(libc::c_int);
            impl Drop for Guard { fn drop(&mut self) { unsafe { libc::close(self.0); } } }
            let _g = Guard(fd);

            let rcv: libc::c_int = 32 * 1024 * 1024;
            libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_RCVBUF, &rcv as *const _ as *const libc::c_void, 4);
            let mut actual_rcv: libc::c_int = 0;
            let mut glen = std::mem::size_of::<libc::c_int>() as u32;
            libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_RCVBUF, &mut actual_rcv as *mut _ as *mut libc::c_void, &mut glen);

            if opts.iface_index > 0 {
                let mut sll: libc::sockaddr_ll = std::mem::zeroed();
                sll.sll_family = libc::AF_PACKET as u16;
                sll.sll_protocol = (3u16).to_be();
                sll.sll_ifindex = opts.iface_index as i32;
                if libc::bind(fd, &sll as *const _ as *const libc::sockaddr, std::mem::size_of::<libc::sockaddr_ll>() as u32) < 0 {
                    return Err(CollectError::io("bind(AF_PACKET)", &std::io::Error::last_os_error()));
                }
            }

            let prog = dns_classic_bpf();
            let raw_bpf = pack_sock_filter(&prog);
            let fprog_len = prog.len() as u16;
            let fprog_ptr = raw_bpf.as_ptr();
            // struct sock_fprog { unsigned short len; /* 6 bytes pad on 64-bit */ struct sock_filter *filter; }
            let mut fp_bytes = vec![0u8; 16];
            fp_bytes[0..2].copy_from_slice(&fprog_len.to_ne_bytes());
            let ptr_val = fprog_ptr as usize as u64;
            fp_bytes[8..16].copy_from_slice(&ptr_val.to_ne_bytes());
            if libc::setsockopt(fd, libc::SOL_SOCKET, 26, fp_bytes.as_ptr() as *const libc::c_void, fp_bytes.len() as u32) < 0 {
                return Err(CollectError::io("setsockopt(SO_ATTACH_FILTER)", &std::io::Error::last_os_error()));
            }

            let out_file = OpenOptions::new().create(true).append(true).open(out_dir.join("dns_events.jsonl"))?;
            let mut bw = BufWriter::with_capacity(64 * 1024, out_file);

            let (mut port_inodes, mut inode_owner, mut map_complete) = build_udp_owner_cache();
            let mut last_map_refresh = Instant::now();
            let mut seen_dedupe: HashMap<String, Instant> = HashMap::new();

            let start = Instant::now();
            let dur = if opts.duration_secs == 0 { Duration::from_secs(86400) } else { Duration::from_secs(opts.duration_secs) };
            let mut count = 0u64;
            let mut dropped_loop = 0u64;
            let mut bytes_written = 0u64;
            let mut frames_seen = 0u64;
            

            loop {
                if cancel.is_cancelled() || start.elapsed() >= dur {
                    break;
                }
                if opts.max_events > 0 && count >= opts.max_events {
                    break;
                }
                if opts.max_bytes_out > 0 && bytes_written >= opts.max_bytes_out {
                    break;
                }
                let refresh_ms = if opts.refresh_owner_ms == 0 { 2000 } else { opts.refresh_owner_ms };
                if last_map_refresh.elapsed() >= Duration::from_millis(refresh_ms) {
                    let (p, o, c) = build_udp_owner_cache();
                    port_inodes = p;
                    inode_owner = o;
                    map_complete = c;
                    last_map_refresh = Instant::now();
                }

                let mut pfd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
                let pr = libc::poll(&mut pfd, 1, 200);
                if pr <= 0 {
                    continue;
                }
                let mut pkt = [0u8; 65536];
                let mut sll: libc::sockaddr_ll = std::mem::zeroed();
                let mut slen = std::mem::size_of::<libc::sockaddr_ll>() as u32;
                let n = libc::recvfrom(fd, pkt.as_mut_ptr() as *mut libc::c_void, pkt.len(), libc::MSG_DONTWAIT, &mut sll as *mut _ as *mut libc::sockaddr, &mut slen);
                if n < 14 {
                    continue;
                }
                let frame = &pkt[..n as usize];
                frames_seen += 1;
                let Some(df) = parse_dns_frame(frame) else { continue };

                let now = Instant::now();
                let dedupe_key = format!("{}:{}-{}:{}-{}", df.src_ip, df.src_port, df.dst_ip, df.dst_port, df.payload.get(0..4).map(|b| hex(b)).unwrap_or_default());
                if let Some(prev) = seen_dedupe.get(&dedupe_key) {
                    if now.duration_since(*prev).as_millis() < 200 {
                        dropped_loop += 1;
                        continue;
                    }
                }
                seen_dedupe.insert(dedupe_key, now);
                if seen_dedupe.len() > 50_000 {
                    seen_dedupe.retain(|_, t| now.duration_since(*t).as_millis() < 5000);
                }

                let (owner, attribution, method_note) = if let Some(inos) = port_inodes.get(&df.src_port) {
                    let found = inos.iter().find_map(|i| inode_owner.get(i));
                    if let Some(o) = found {
                        (Some(o.clone()), "src_port_correlation".to_string(), None)
                    } else if df.dst_ip.starts_with("127.") || df.dst_ip == "::1" {
                        (None, "local_stub_forwarder".to_string(), Some("loopback packet src_port owner not resolved".to_string()))
                    } else {
                        (None, "unattributed".to_string(), Some("source port owner not in fd map".to_string()))
                    }
                } else {
                    (None, "unattributed".to_string(), None)
                };

                let decoded = decode_dns_message(&df.payload);
                let qname_best = decoded.as_ref().and_then(|d| d.questions.first().map(|q| q.qname.clone()));
                let ts_ns = linuxinfosc_core::time::now_unix_ns();
                let line = json!({
                    "ts_unix_ns": ts_ns,
                    "ifindex": sll.sll_ifindex,
                    "transport": df.transport,
                    "src_ip": df.src_ip,
                    "src_port": df.src_port,
                    "dst_ip": df.dst_ip,
                    "dst_port": df.dst_port,
                    "attribution": attribution,
                    "attribution_note": method_note,
                    "pid": owner.as_ref().map(|o| o.pid),
                    "comm": owner.as_ref().map(|o| o.comm.clone()),
                    "cmdline": owner.as_ref().map(|o| o.cmdline.clone()),
                    "qname_best_effort": qname_best,
                    "payload_hex": linuxinfosc_core::hash::hex_lower(&df.payload),
                    "owner_map_complete": map_complete,
                }).to_string() + "\n";
                bw.write_all(line.as_bytes())?;
                bw.flush()?;
                bytes_written += line.len() as u64;
                count += 1;
            }

            bw.flush()?;
            // Read packet stats for drops
            let mut st = [0u32; 2];
            let mut slen = 8u32;
            let gr = libc::getsockopt(fd, 263, 6, st.as_mut_ptr() as *mut libc::c_void, &mut slen); // SOL_PACKET=263, PACKET_STATISTICS=6
            let _ = gr;
            let ok = cancel.is_cancelled() || start.elapsed() >= dur || (opts.max_events > 0 && count >= opts.max_events) || (opts.max_bytes_out > 0 && bytes_written >= opts.max_bytes_out);
            let meta = json!({
                "backend": "af_packet_cbpf",
                "started_utc": linuxinfosc_core::time::rfc3339_utc((linuxinfosc_core::time::now_unix_ns() - (start.elapsed().as_nanos() as i64)) / 1_000_000_000),
                "ended_utc": linuxinfosc_core::time::rfc3339_utc(linuxinfosc_core::time::now_unix_secs()),
                "duration_ms": start.elapsed().as_millis() as u64,
                "frames_seen": frames_seen,
                "dns_events_written": count,
                "deduplicated_loop_copies": dropped_loop,
                "tp_packets_socket_stats": st[0],
                "tp_drops_socket_stats": st[1],
                "requested_rcvbuf_bytes": 32 * 1024 * 1024,
                "effective_rcvbuf_bytes": actual_rcv,
                "bytes_written": bytes_written,
                "stopped_cleanly": ok,
                "owner_map_complete_last_refresh": map_complete,
            });
            std::fs::write(out_dir.join("trace_meta.json"), serde_json::to_vec_pretty(&meta)?)?;
            Ok(meta)
        }
    }

    fn hex(b: &[u8]) -> String {
        linuxinfosc_core::hash::hex_lower(b)
    }

    // ---- tracefs instance backend ----

    fn find_tracefs() -> Option<PathBuf> {
        for p in ["/sys/kernel/tracing", "/sys/kernel/debug/tracing"] {
            let pb = PathBuf::from(p);
            if pb.join("events").is_dir() {
                return Some(pb);
            }
        }
        None
    }

    struct TracefsInstance {
        root: PathBuf,
        dir: PathBuf,
        enabled_paths: Vec<PathBuf>,
    }

    impl TracefsInstance {
        fn create(tracefs: &Path) -> std::io::Result<Self> {
            let dir = tracefs.join("instances").join(format!("linuxinfosc_{}", std::process::id()));
            if dir.exists() {
                let c = std::ffi::CString::new(dir.to_string_lossy().as_bytes()).unwrap();
                unsafe { libc::rmdir(c.as_ptr()); }
            }
            std::fs::create_dir(&dir)?;
            Ok(Self { root: tracefs.to_path_buf(), dir, enabled_paths: Vec::new() })
        }

        fn enable_events(&mut self, wanted: &[&str]) -> (Vec<String>, Vec<String>) {
            let mut enabled = Vec::new();
            let mut missing = Vec::new();
            for ev in wanted {
                let ep = self.dir.join("events").join(ev).join("enable");
                if ep.exists() {
                    if std::fs::write(&ep, b"1").is_ok() {
                        self.enabled_paths.push(ep);
                        enabled.push(ev.to_string());
                        continue;
                    }
                }
                missing.push(ev.to_string());
            }
            if enabled.is_empty() {
                let _ = &self.root;
            }
            enabled
                .sort();
            (enabled, missing)
        }

        fn set_tracing_on(&self, on: bool) {
            let _ = std::fs::write(self.dir.join("tracing_on"), if on { b"1" } else { b"0" });
        }

        fn cleanup(&mut self) -> bool {
            self.set_tracing_on(false);
            for ep in &self.enabled_paths {
                let _ = std::fs::write(ep, b"0");
            }
            self.enabled_paths.clear();
            if let Ok(c) = std::ffi::CString::new(self.dir.to_string_lossy().as_bytes()) {
                unsafe { libc::rmdir(c.as_ptr()); }
            }
            !self.dir.exists()
        }
    }

    impl Drop for TracefsInstance {
        fn drop(&mut self) {
            let _ = self.cleanup();
        }
    }

    fn cleanup_orphan_tracefs_instances(tfs: &Path) {
        let self_pid = std::process::id();
        if let Ok(rd) = std::fs::read_dir(tfs.join("instances")) {
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().into_owned();
                let Some(pid_str) = name.strip_prefix("linuxinfosc_") else { continue };
                let Ok(pid) = pid_str.parse::<u32>() else { continue };
                if pid == self_pid { continue; }
                if std::path::Path::new(&format!("/proc/{pid}")).exists() { continue; }
                // Disable common event enables in stale instance, then rmdir
                let ep_root = e.path().join("events");
                let _ = std::fs::write(e.path().join("tracing_on"), b"0");
                if let Ok(groups) = std::fs::read_dir(&ep_root) {
                    for g in groups.flatten() {
                        if let Ok(evs) = std::fs::read_dir(g.path()) {
                            for ev in evs.flatten() {
                                let _ = std::fs::write(ev.path().join("enable"), b"0");
                            }
                        }
                    }
                }
                if let Ok(c) = std::ffi::CString::new(e.path().to_string_lossy().as_bytes()) {
                    unsafe { libc::rmdir(c.as_ptr()); }
                }
            }
        }
    }

    pub fn run_tracefs_trace(events: &[String], duration_secs: u64, max_bytes: u64, cancel: &linuxinfosc_core::CancelToken, out_dir: &Path) -> Result<Value> {
        let Some(tfs) = find_tracefs() else {
            return Err(CollectError::new("CAP_MISSING", "TRACE", "tracefs not mounted or not readable at /sys/kernel/tracing"));
        };
        let mut want: Vec<&str> = Vec::new();
        for e in events {
            match e.as_str() {
                "exec" => { want.push("syscalls/sys_enter_execve"); want.push("sched/sched_process_exec"); }
                "exit" => { want.push("sched/sched_process_exit"); }
                "net" => { want.push("syscalls/sys_enter_connect"); want.push("inet/inet_sock_set_state"); }
                _ => {}
            }
        }
        want.sort();
        want.dedup();

        std::fs::create_dir_all(out_dir)?;
        cleanup_orphan_tracefs_instances(&tfs);
        let mut inst = TracefsInstance::create(&tfs).map_err(|e| CollectError::io("create tracefs instance", &e))?;
        let (enabled, missing) = inst.enable_events(&want);
        inst.set_tracing_on(true);

        let trace_pipe = inst.dir.join("trace_pipe");
        let cpath = std::ffi::CString::new(trace_pipe.to_string_lossy().as_bytes()).unwrap();
        let fd = unsafe { libc::open(cpath.as_ptr(), libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC) };
        if fd < 0 {
            inst.cleanup();
            return Err(CollectError::io("open instance trace_pipe", &std::io::Error::last_os_error()));
        }

        let out_path = out_dir.join("trace_tracefs.log");
        let mut f = File::create(&out_path)?;
        let start = Instant::now();
        let dur = if duration_secs == 0 { Duration::from_secs(86400) } else { Duration::from_secs(duration_secs) };
        let mut total_bytes = 0u64;
        let mut lines = 0u64;

        loop {
            if cancel.is_cancelled() || start.elapsed() >= dur || (max_bytes > 0 && total_bytes >= max_bytes) {
                break;
            }
            let mut pfd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
            let pr = unsafe { libc::poll(&mut pfd, 1, 200) };
            if pr < 0 {
                break;
            }
            if pr == 0 {
                continue;
            }
            let mut buf = vec![0u8; 256 * 1024];
            let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
            if n <= 0 {
                continue;
            }
            buf.truncate(n as usize);
            total_bytes += n as u64;
            lines += buf.iter().filter(|&&b| b == b'\n').count() as u64;
            f.write_all(&buf)?;
            f.flush()?;
        }
        unsafe { libc::close(fd); }
        f.flush()?;
        drop(f);

        // Drain once more after disabling tracing
        inst.set_tracing_on(false);
        for ep in &inst.enabled_paths {
            let _ = std::fs::write(ep, b"0");
        }
        let dir_for_drop = inst.dir.clone();
        let cleanup_ok = inst.cleanup();
        let meta = json!({
            "backend": "tracefs_instance",
            "tracefs_root": tfs,
            "instance_dir": dir_for_drop,
            "events_requested": events,
            "events_enabled": enabled,
            "events_missing_or_unavailable": missing,
            "started_duration_ms": start.elapsed().as_millis() as u64,
            "duration_requested_secs": duration_secs,
            "bytes_written": total_bytes,
            "lines_written": lines,
            "file": out_path,
            "cleanup_verified": cleanup_ok,
        });
        std::fs::write(out_dir.join("trace_meta.json"), serde_json::to_vec_pretty(&meta)?)?;
        Ok(meta)
    }

    #[test]
    fn live_trace_dns_packet_and_tracefs_exec() {
        let base = std::env::temp_dir().join(format!("lisc-trace-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let cancel = linuxinfosc_core::CancelToken::new();

        // 1. DNS AF_PACKET trace: send UDP query to 127.0.0.1:53 from a thread
        let dns_dir = base.join("dns");
        let dns_dir_c = dns_dir.clone();
        let cancel_c = cancel.clone();
        let handle = std::thread::spawn(move || {
            run_dns_packet_trace(&DnsTraceOpts { duration_secs: 3, iface_index: 0, max_events: 4, max_bytes_out: 0, refresh_owner_ms: 1000 }, &cancel_c, &dns_dir_c)
        });
        std::thread::sleep(Duration::from_millis(500));
        let u = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let my_src_port = u.local_addr().unwrap().port();
        let mut q = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        for part in "target.example.com".split('.') { q.push(part.len() as u8); q.extend_from_slice(part.as_bytes()); }
        q.extend_from_slice(&[0, 0, 1, 0, 1]);
        u.send_to(&q, "127.0.0.1:53").unwrap();
        std::thread::sleep(Duration::from_millis(300));
        cancel.cancel();
        let meta = handle.join().unwrap().unwrap();
        assert!(meta["dns_events_written"].as_u64().unwrap() >= 1, "expected captured dns event: {meta}");
        assert_eq!(meta["stopped_cleanly"].as_bool(), Some(true));
        let lines = std::fs::read_to_string(dns_dir.join("dns_events.jsonl")).unwrap();
        let mut matched_port = false;
        for l in lines.lines() {
            if l.contains(&format!("\"src_port\":{my_src_port}")) {
                matched_port = true;
                assert!(l.contains("target.example.com"));
            }
        }
        assert!(matched_port, "expected our source port {my_src_port} in dns events: {lines}");

        // 2. tracefs exec trace
        let exec_dir = base.join("exec");
        let cancel2 = linuxinfosc_core::CancelToken::new();
        let exec_dir_c = exec_dir.clone();
        let c2 = cancel2.clone();
        let h2 = std::thread::spawn(move || {
            run_tracefs_trace(&["exec".to_string()], 4, 64 * 1024 * 1024, &c2, &exec_dir_c)
        });
        std::thread::sleep(Duration::from_millis(600));
        let _ = std::process::Command::new("/usr/bin/true").status();
        std::thread::sleep(Duration::from_millis(400));
        cancel2.cancel();
        match h2.join().unwrap() {
            Ok(meta) => {
                assert_eq!(meta["cleanup_verified"].as_bool(), Some(true), "tracefs instance must be removed: {meta}");
                let log = std::fs::read_to_string(exec_dir.join("trace_tracefs.log")).unwrap();
                assert!(log.contains("/usr/bin/true") || log.contains("execve"), "expected execve trace line: {}...", &log[..log.len().min(400)]);
            }
            Err(e) => {
                eprintln!("tracefs unavailable (skip if CAP_MISSING): {e}");
                assert_eq!(e.reason_code, "CAP_MISSING");
            }
        }
        let _ = std::fs::remove_dir_all(&base);
    }

}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_query() -> Vec<u8> {
        let mut v = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        for part in "target.example.com".split('.') {
            v.push(part.len() as u8);
            v.extend_from_slice(part.as_bytes());
        }
        v.extend_from_slice(&[0, 0, 1, 0, 1]);
        v
    }

    fn sim_bpf(prog: &[SockFilter], pkt: &[u8]) -> u32 {
        let mut a: u32 = 0;
        let mut pc = 0usize;
        for _ in 0..64 {
            let ins = prog[pc];
            match ins.code {
                0x28 => {
                    let k = ins.k as usize;
                    a = ((pkt.get(k).copied().unwrap_or(0) as u32) << 8) | pkt.get(k + 1).copied().unwrap_or(0) as u32;
                    pc += 1;
                }
                0x30 => { a = pkt.get(ins.k as usize).copied().unwrap_or(0) as u32; pc += 1; }
                0x15 => { pc += if a == ins.k { ins.jt as usize + 1 } else { ins.jf as usize + 1 }; }
                0x05 => { pc = pc + 1 + ins.k as usize; }
                0x06 => { return ins.k; }
                other => panic!("unhandled cBPF code {other:#x}"),
            }
            assert!(pc < prog.len(), "pc escaped program bounds: {pc}");
        }
        0
    }

    #[test]
    fn cbpf_filter_accepts_53_drops_others() {
        let prog = dns_classic_bpf();
        let make = |eth: u16, proto: u8, dport: u16| -> Vec<u8> {
            let mut f = vec![0u8; 42];
            f[12..14].copy_from_slice(&eth.to_be_bytes());
            f[14] = 0x45;
            f[23] = proto;
            f[36..38].copy_from_slice(&dport.to_be_bytes());
            f
        };
        assert!(sim_bpf(&prog, &make(0x0800, 17, 53)) > 0, "udp 53 accepted");
        assert!(sim_bpf(&prog, &make(0x0800, 6, 53)) > 0, "tcp 53 accepted");
        assert_eq!(sim_bpf(&prog, &make(0x0800, 17, 5354)), 0, "udp 5354 dropped");
        assert_eq!(sim_bpf(&prog, &make(0x0800, 6, 443)), 0, "tcp 443 dropped");
        assert_eq!(sim_bpf(&prog, &make(0x86dd, 17, 53)), 0, "ipv6 dropped cleanly");
        assert_eq!(sim_bpf(&prog, &make(0x0806, 17, 53)), 0, "arp dropped cleanly");
    }

    #[test]
    fn dns_compression_and_loop_safety() {
        let msg = sample_query();
        let d = decode_dns_message(&msg).unwrap();
        assert_eq!(d.questions[0].qname, "target.example.com");

        let looped: Vec<u8> = (0..12).map(|_| 0u8).chain(vec![0xc0, 0x0c, 0, 1, 0, 1]).collect();
        assert!(decode_dns_name(&looped, 12).is_none());
        // corrupted label length near end must not panic or loop
        assert!(decode_dns_name(&msg[..14], 12).is_none());
    }

    #[test]
    fn ethernet_ipv4_udp_dns_frame_parse() {
        let q = sample_query();
        let mut f = vec![0u8; 14 + 20 + 8];
        f[12] = 0x08; f[13] = 0x00;
        f[14] = 0x45;
        f[23] = 17;
        let total = (20 + 8 + q.len()) as u16;
        f[16..18].copy_from_slice(&total.to_be_bytes());
        f[26..30].copy_from_slice(&[192, 168, 1, 50]);
        f[30..34].copy_from_slice(&[8, 8, 8, 8]);
        let off = 14 + 20;
        f[off..off + 2].copy_from_slice(&50000u16.to_be_bytes());
        f[off + 2..off + 4].copy_from_slice(&53u16.to_be_bytes());
        let mut frame = f;
        frame.extend_from_slice(&q);
        let df = parse_dns_frame(&frame).unwrap();
        assert_eq!(df.src_ip, "192.168.1.50");
        assert_eq!(df.dst_ip, "8.8.8.8");
        assert_eq!(df.src_port, 50000);
        assert_eq!(df.dst_port, 53);
        assert_eq!(decode_dns_message(&df.payload).unwrap().questions[0].qname, "target.example.com");
    }
}
