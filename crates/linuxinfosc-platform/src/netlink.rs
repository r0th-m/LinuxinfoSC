use std::net::{Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::net_parse::{tcp_state_str, NetEntry};

pub const NLM_F_REQUEST: u16 = 0x01;
pub const NLM_F_MULTI: u16 = 0x02;
pub const NLM_F_ACK: u16 = 0x04;
pub const NLM_F_ROOT: u16 = 0x100;
pub const NLM_F_MATCH: u16 = 0x200;
pub const NLM_F_DUMP: u16 = 0x300;
pub const NLM_F_DUMP_INTR: u16 = 0x10;

pub const NLMSG_NOOP: u16 = 1;
pub const NLMSG_ERROR: u16 = 2;
pub const NLMSG_DONE: u16 = 3;

pub const NLA_TYPE_MASK: u16 = 0x3fff;

pub const SOCK_DIAG_BY_FAMILY: u16 = 20;
pub const NETLINK_SOCK_DIAG: i32 = 4;
pub const NETLINK_ROUTE: i32 = 0;
pub const NETLINK_AUDIT: i32 = 9;

pub const AUDIT_GET: u16 = 1000;
pub const AUDIT_LIST_RULES: u16 = 1013;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NlHeader {
    pub len: u32,
    pub msg_type: u16,
    pub flags: u16,
    pub seq: u32,
    pub pid: u32,
}

pub fn align4(n: usize) -> usize {
    (n + 3) & !3
}

pub fn build_nlmsg(msg_type: u16, flags: u16, seq: u32, payload: &[u8]) -> Vec<u8> {
    let total = 16 + payload.len();
    let padded = align4(total);
    let mut out = Vec::with_capacity(padded);
    out.extend_from_slice(&(total as u32).to_ne_bytes());
    out.extend_from_slice(&msg_type.to_ne_bytes());
    out.extend_from_slice(&flags.to_ne_bytes());
    out.extend_from_slice(&seq.to_ne_bytes());
    out.extend_from_slice(&0u32.to_ne_bytes());
    out.extend_from_slice(payload);
    out.resize(padded, 0);
    out
}

pub fn parse_nlheaders(mut buf: &[u8]) -> Vec<(NlHeader, Vec<u8>)> {
    let mut out = Vec::new();
    while buf.len() >= 16 {
        let len = u32::from_ne_bytes(buf[0..4].try_into().unwrap()) as usize;
        if len < 16 || len > buf.len() {
            break;
        }
        let h = NlHeader {
            len: len as u32,
            msg_type: u16::from_ne_bytes(buf[4..6].try_into().unwrap()),
            flags: u16::from_ne_bytes(buf[6..8].try_into().unwrap()),
            seq: u32::from_ne_bytes(buf[8..12].try_into().unwrap()),
            pid: u32::from_ne_bytes(buf[12..16].try_into().unwrap()),
        };
        out.push((h, buf[16..len].to_vec()));
        let step = align4(len);
        if step > buf.len() {
            break;
        }
        buf = &buf[step..];
    }
    out
}

pub fn append_nla(out: &mut Vec<u8>, kind: u16, data: &[u8]) {
    let len = 4 + data.len();
    out.extend_from_slice(&(len as u16).to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(data);
    while out.len() % 4 != 0 {
        out.push(0);
    }
}

pub fn parse_nlas(mut buf: &[u8]) -> (Vec<(u16, Vec<u8>)>, bool) {
    let mut out = Vec::new();
    let mut malformed = false;
    while buf.len() >= 4 {
        let len = u16::from_ne_bytes(buf[0..2].try_into().unwrap()) as usize;
        let kind = u16::from_ne_bytes(buf[2..4].try_into().unwrap()) & NLA_TYPE_MASK;
        if len < 4 || len > buf.len() {
            malformed = true;
            break;
        }
        out.push((kind, buf[4..len].to_vec()));
        let step = align4(len);
        if step > buf.len() {
            if step - buf.len() > 3 {
                malformed = true;
            }
            break;
        }
        buf = &buf[step..];
    }
    (out, malformed)
}

pub fn cstr_bytes(b: &[u8]) -> String {
    let end = b.iter().position(|&x| x == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).into_owned()
}

pub fn parse_inet_diag_req_bytes(family: u8, proto: u8, states: u32) -> Vec<u8> {
    let mut p = vec![0u8; 56];
    p[0] = family;
    p[1] = proto;
    p[2] = 0;
    p[3] = 0;
    p[4..8].copy_from_slice(&states.to_ne_bytes());
    p
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InetDiagSock {
    pub family: u8,
    pub state_code: u8,
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: String,
    pub remote_port: u16,
    pub ifindex: u32,
    pub expires: u32,
    pub rx_queue: u32,
    pub tx_queue: u32,
    pub uid: u32,
    pub inode: u64,
    pub cookie: [u32; 2],
}

pub fn parse_inet_diag_msg(p: &[u8]) -> Option<InetDiagSock> {
    if p.len() < 72 {
        return None;
    }
    let fam = p[0];
    let rd_u32 = |off: usize| u32::from_ne_bytes(p[off..off + 4].try_into().unwrap());
    let ip = |off: usize| -> String {
        if fam == 2 {
            Ipv4Addr::new(p[off], p[off + 1], p[off + 2], p[off + 3]).to_string()
        } else {
            let mut a = [0u8; 16];
            a.copy_from_slice(&p[off..off + 16]);
            Ipv6Addr::from(a).to_string()
        }
    };
    Some(InetDiagSock {
        family: fam,
        state_code: p[1],
        local_addr: ip(4),
        remote_addr: ip(20),
        local_port: u16::from_be_bytes([p[36], p[37]]),
        remote_port: u16::from_be_bytes([p[38], p[39]]),
        ifindex: rd_u32(40),
        cookie: [rd_u32(44), rd_u32(48)],
        expires: rd_u32(52),
        rx_queue: rd_u32(56),
        tx_queue: rd_u32(60),
        uid: rd_u32(64),
        inode: rd_u32(68) as u64,
    })
}

impl InetDiagSock {
    pub fn to_net_entry(&self, proto_base: &str) -> NetEntry {
        let proto = if self.family == 10 { format!("{proto_base}6") } else { proto_base.to_string() };
        let state = tcp_state_str(&format!("{:02x}", self.state_code), &proto);
        NetEntry {
            proto,
            local_addr: self.local_addr.clone(),
            local_port: self.local_port,
            remote_addr: self.remote_addr.clone(),
            remote_port: self.remote_port,
            state,
            uid: self.uid,
            inode: self.inode,
            tx_queue: self.tx_queue,
            rx_queue: self.rx_queue,
            retrans: 0,
        }
    }
}

pub fn build_unix_diag_req() -> Vec<u8> {
    let mut p = vec![0u8; 24];
    p[0] = 1; // AF_UNIX
    p[4..8].copy_from_slice(&0xffff_ffffu32.to_ne_bytes());
    p[12..16].copy_from_slice(&17u32.to_ne_bytes()); // UDIAG_SHOW_NAME | UDIAG_SHOW_RQLEN
    p
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnixDiagSock {
    pub state: u8,
    pub inode: u64,
    pub name: String,
    pub rqueue: u32,
    pub wqueue: u32,
}

pub fn parse_unix_diag_msg(payload: &[u8]) -> Option<UnixDiagSock> {
    if payload.len() < 16 {
        return None;
    }
    let inode = u32::from_ne_bytes(payload[4..8].try_into().ok()?) as u64;
    let (attrs, _) = parse_nlas(&payload[16..]);
    let mut out = UnixDiagSock { state: payload[2], inode, name: String::new(), rqueue: 0, wqueue: 0 };
    for (kind, data) in attrs {
        match kind {
            1 => out.name = cstr_bytes(&data),
            5 if data.len() >= 8 => {
                out.rqueue = u32::from_ne_bytes(data[0..4].try_into().unwrap());
                out.wqueue = u32::from_ne_bytes(data[4..8].try_into().unwrap());
            }
            _ => {}
        }
    }
    Some(out)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditStatusInfo {
    pub mask: u32,
    pub enabled: u32,
    pub failure: u32,
    pub pid: u32,
    pub rate_limit: u32,
    pub backlog_limit: u32,
    pub lost: u32,
    pub backlog: u32,
    pub feature_bitmap: u32,
    pub backlog_wait_time: u32,
}

pub fn parse_audit_status(p: &[u8]) -> Option<AuditStatusInfo> {
    if p.len() < 36 {
        return None;
    }
    let f: Vec<u32> = (0..9).map(|i| u32::from_ne_bytes(p[i * 4..i * 4 + 4].try_into().unwrap())).collect();
    Some(AuditStatusInfo {
        mask: f[0], enabled: f[1], failure: f[2], pid: f[3], rate_limit: f[4],
        backlog_limit: f[5], lost: f[6], backlog: f[7], feature_bitmap: f[8],
        backlog_wait_time: if p.len() >= 40 { u32::from_ne_bytes(p[36..40].try_into().unwrap()) } else { 0 },
    })
}

// ---- rtnetlink decoders (pure) ----

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetLinkIf {
    pub index: u32,
    pub name: String,
    pub flags: u32,
    pub mac: Option<String>,
    pub mtu: Option<u32>,
    pub operstate: Option<u32>,
    pub xdp_prog_id: Option<u32>,
    pub xdp_attached: Option<u8>,
}

pub fn parse_ifinfomsg(payload: &[u8]) -> Option<NetLinkIf> {
    if payload.len() < 16 {
        return None;
    }
    let family = payload[0];
    let _ = family;
    let index = i32::from_ne_bytes(payload[4..8].try_into().unwrap()) as u32;
    let flags = u32::from_ne_bytes(payload[8..12].try_into().unwrap());
    let (attrs, _) = parse_nlas(&payload[16..]);
    let mut out = NetLinkIf { index, name: String::new(), flags, mac: None, mtu: None, operstate: None, xdp_prog_id: None, xdp_attached: None };
    for (k, d) in attrs {
        match k {
            1 if d.len() == 6 => {
                out.mac = Some(format!("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}", d[0], d[1], d[2], d[3], d[4], d[5]));
            }
            3 => out.name = cstr_bytes(&d),
            4 if d.len() >= 4 => out.mtu = Some(u32::from_ne_bytes(d[0..4].try_into().unwrap())),
            16 if d.len() >= 1 => out.operstate = Some(d[0] as u32),
            43 => {
                let (sub, _) = parse_nlas(&d);
                for (sk, sd) in sub {
                    if sk == 5 && sd.len() >= 4 {
                        out.xdp_prog_id = Some(u32::from_ne_bytes(sd[0..4].try_into().unwrap()));
                    } else if sk == 2 && !sd.is_empty() {
                        out.xdp_attached = Some(sd[0]);
                    }
                }
            }
            _ => {}
        }
    }
    Some(out)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetAddr {
    pub family: u8,
    pub prefix_len: u8,
    pub scope: u8,
    pub index: u32,
    pub ip: String,
}

pub fn parse_ifaddrmsg(payload: &[u8]) -> Option<NetAddr> {
    if payload.len() < 8 {
        return None;
    }
    let fam = payload[0];
    let plen = payload[1];
    let scope = payload[3];
    let index = u32::from_ne_bytes(payload[4..8].try_into().unwrap());
    let (attrs, _) = parse_nlas(&payload[8..]);
    let mut ip_bytes: Option<Vec<u8>> = None;
    for (k, d) in attrs {
        if k == 2 || (k == 1 && ip_bytes.is_none()) {
            ip_bytes = Some(d);
        }
    }
    let b = ip_bytes?;
    let ip = if fam == 2 && b.len() >= 4 {
        Ipv4Addr::new(b[0], b[1], b[2], b[3]).to_string()
    } else if fam == 10 && b.len() >= 16 {
        let mut a = [0u8; 16];
        a.copy_from_slice(&b[..16]);
        Ipv6Addr::from(a).to_string()
    } else {
        return None;
    };
    Some(NetAddr { family: fam, prefix_len: plen, scope, index, ip })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetNeigh {
    pub family: u8,
    pub state: u16,
    pub ifindex: u32,
    pub ip: Option<String>,
    pub mac: Option<String>,
}

pub fn parse_ndmsg(payload: &[u8]) -> Option<NetNeigh> {
    if payload.len() < 12 {
        return None;
    }
    let fam = payload[0];
    let ifindex = i32::from_ne_bytes(payload[4..8].try_into().unwrap()) as u32;
    let state = u16::from_ne_bytes(payload[8..10].try_into().unwrap());
    let (attrs, _) = parse_nlas(&payload[12..]);
    let mut ip = None;
    let mut mac = None;
    for (k, d) in attrs {
        if k == 1 {
            if fam == 2 && d.len() >= 4 {
                ip = Some(Ipv4Addr::new(d[0], d[1], d[2], d[3]).to_string());
            } else if fam == 10 && d.len() >= 16 {
                let mut a = [0u8; 16];
                a.copy_from_slice(&d[..16]);
                ip = Some(Ipv6Addr::from(a).to_string());
            }
        } else if k == 2 && d.len() >= 6 {
            mac = Some(format!("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}", d[0], d[1], d[2], d[3], d[4], d[5]));
        }
    }
    Some(NetNeigh { family: fam, state, ifindex, ip, mac })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetRoute {
    pub family: u8,
    pub dst: Option<String>,
    pub dst_len: u8,
    pub table: u8,
    pub protocol: u8,
    pub scope: u8,
    pub kind: u8,
    pub oif: Option<u32>,
    pub gateway: Option<String>,
}

pub fn parse_rtmsg(payload: &[u8]) -> Option<NetRoute> {
    if payload.len() < 12 {
        return None;
    }
    let fam = payload[0];
    let mut out = NetRoute {
        family: fam, dst: None, dst_len: payload[1], table: payload[4], protocol: payload[5],
        scope: payload[6], kind: payload[7], oif: None, gateway: None,
    };
    let (attrs, _) = parse_nlas(&payload[12..]);
    for (k, d) in attrs {
        if k == 1 || k == 5 {
            let s = if fam == 2 && d.len() >= 4 {
                Some(Ipv4Addr::new(d[0], d[1], d[2], d[3]).to_string())
            } else if fam == 10 && d.len() >= 16 {
                let mut a = [0u8; 16];
                a.copy_from_slice(&d[..16]);
                Some(Ipv6Addr::from(a).to_string())
            } else { None };
            if k == 1 { out.dst = s; } else { out.gateway = s; }
        } else if k == 4 && d.len() >= 4 {
            out.oif = Some(u32::from_ne_bytes(d[0..4].try_into().unwrap()));
        }
    }
    Some(out)
}

#[cfg(target_os = "linux")]
pub mod sys {
    use std::time::{Duration, Instant};

    use linuxinfosc_core::{CollectError, Result};

    use super::*;

    pub struct NlSocket {
        fd: libc::c_int,
        pub protocol: i32,
        seq: u32,
        pub pid: u32,
    }

    impl NlSocket {
        pub fn open(protocol: i32) -> Result<Self> {
            unsafe {
                let fd = libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, protocol);
                if fd < 0 {
                    return Err(CollectError::io("socket(AF_NETLINK)", &std::io::Error::last_os_error()));
                }
                let rcv: libc::c_int = 8 * 1024 * 1024;
                libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_RCVBUF, &rcv as *const _ as *const libc::c_void, 4);
                let mut addr: libc::sockaddr_nl = std::mem::zeroed();
                addr.nl_family = libc::AF_NETLINK as u16;
                addr.nl_pid = 0;
                addr.nl_groups = 0;
                if libc::bind(fd, &addr as *const _ as *const libc::sockaddr, std::mem::size_of::<libc::sockaddr_nl>() as u32) < 0 {
                    let e = std::io::Error::last_os_error();
                    libc::close(fd);
                    return Err(CollectError::io("bind(AF_NETLINK)", &e));
                }
                let mut got: libc::sockaddr_nl = std::mem::zeroed();
                let mut glen = std::mem::size_of::<libc::sockaddr_nl>() as u32;
                libc::getsockname(fd, &mut got as *mut _ as *mut libc::sockaddr, &mut glen);
                Ok(Self { fd, protocol, seq: (linuxinfosc_core::time::now_unix_secs() & 0x7fff_ffff) as u32, pid: got.nl_pid })
            }
        }

        fn transact(&mut self, msg_type: u16, flags: u16, payload: &[u8], is_dump: bool, timeout: Duration) -> Result<(Vec<(u16, Vec<u8>)>, bool)> {
            self.seq = self.seq.wrapping_add(1);
            let seq = self.seq;
            let req = build_nlmsg(msg_type, flags, seq, payload);
            let dest: libc::sockaddr_nl = unsafe {
                let mut a: libc::sockaddr_nl = std::mem::zeroed();
                a.nl_family = libc::AF_NETLINK as u16;
                a
            };
            let n = unsafe {
                libc::sendto(self.fd, req.as_ptr() as *const libc::c_void, req.len(), 0, &dest as *const _ as *const libc::sockaddr, std::mem::size_of::<libc::sockaddr_nl>() as u32)
            };
            if n < 0 {
                return Err(CollectError::io("netlink sendto", &std::io::Error::last_os_error()));
            }

            let deadline = Instant::now() + timeout;
            let mut out: Vec<(u16, Vec<u8>)> = Vec::new();
            let mut interrupted = false;
            let mut buf = vec![0u8; 1 << 20];

            loop {
                let now = Instant::now();
                if now >= deadline {
                    break;
                }
                let ms = (deadline - now).as_millis().min(1000) as libc::c_int;
                let mut pfd = libc::pollfd { fd: self.fd, events: libc::POLLIN, revents: 0 };
                let pr = unsafe { libc::poll(&mut pfd, 1, ms) };
                if pr < 0 {
                    let e = std::io::Error::last_os_error();
                    if e.raw_os_error() == Some(libc::EINTR) {
                        continue;
                    }
                    return Err(CollectError::io("netlink poll", &e));
                }
                if pr == 0 {
                    break;
                }
                let r = unsafe { libc::recv(self.fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
                if r < 0 {
                    let e = std::io::Error::last_os_error();
                    if matches!(e.raw_os_error(), Some(libc::EINTR) | Some(libc::EAGAIN)) {
                        continue;
                    }
                    if e.raw_os_error() == Some(libc::ENOBUFS) {
                        interrupted = true;
                        break;
                    }
                    return Err(CollectError::io("netlink recv", &e));
                }
                let msgs = parse_nlheaders(&buf[..r as usize]);
                if msgs.is_empty() {
                    continue;
                }
                let mut done = false;
                let mut saw_payload = false;
                for (h, body) in msgs {
                    if h.seq != seq {
                        continue;
                    }
                    if h.msg_type == NLMSG_DONE {
                        if h.flags & NLM_F_DUMP_INTR != 0 {
                            interrupted = true;
                        }
                        done = true;
                        break;
                    } else if h.msg_type == NLMSG_ERROR {
                        if body.len() >= 4 {
                            let err = i32::from_ne_bytes(body[0..4].try_into().unwrap());
                            if err != 0 {
                                return Err(CollectError {
                                    reason_code: if err == -1 || err == -13 { "PRIVILEGE".into() } else { "NETLINK".into() },
                                    category: "NETLINK".into(),
                                    message: format!("netlink NLMSG_ERROR for type {}: errno {}", msg_type, -err),
                                    errno: Some(-err),
                                });
                            }
                        }
                        if !is_dump {
                            done = true;
                            break;
                        }
                    } else if h.msg_type == NLMSG_NOOP {
                        continue;
                    } else {
                        saw_payload = true;
                        out.push((h.msg_type, body));
                    }
                }
                if done || (!is_dump && (saw_payload || !out.is_empty())) {
                    break;
                }
            }
            Ok((out, interrupted))
        }

        pub fn dump(&mut self, msg_type: u16, payload: &[u8], timeout: Duration) -> Result<(Vec<(u16, Vec<u8>)>, bool)> {
            self.transact(msg_type, NLM_F_REQUEST | NLM_F_DUMP, payload, true, timeout)
        }

        pub fn send_dump(&mut self, msg_type: u16, payload: &[u8]) -> Result<(Vec<(u16, Vec<u8>)>, bool)> {
            self.dump(msg_type, payload, Duration::from_secs(5))
        }

        pub fn query(&mut self, msg_type: u16, payload: &[u8], timeout: Duration) -> Result<(Vec<(u16, Vec<u8>)>, bool)> {
            self.transact(msg_type, NLM_F_REQUEST, payload, false, timeout)
        }

        pub fn audit_rules_dump(&mut self) -> Result<(Vec<(u16, Vec<u8>)>, bool)> {
            self.transact(AUDIT_LIST_RULES, NLM_F_REQUEST | NLM_F_DUMP, &[], true, Duration::from_secs(5))
        }
    }

    impl Drop for NlSocket {
        fn drop(&mut self) {
            unsafe { libc::close(self.fd); }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn framing_and_attrs() {
        let mut payload = Vec::new();
        append_nla(&mut payload, 3, b"eth0\0");
        append_nla(&mut payload, 4 | 0x8000, &[1, 0, 0, 0]);
        let msg = build_nlmsg(18, NLM_F_REQUEST | NLM_F_DUMP, 42, &payload);
        let hdrs = parse_nlheaders(&msg);
        assert_eq!(hdrs.len(), 1);
        assert_eq!(hdrs[0].0.seq, 42);
        let (attrs, bad) = parse_nlas(&hdrs[0].1);
        assert!(!bad);
        assert_eq!(attrs.len(), 2);
        assert_eq!(attrs[1].0, 4);
        assert_eq!(cstr_bytes(&attrs[0].1), "eth0");
    }

    #[test]
    fn inet_diag_parse() {
        let mut p = vec![0u8; 72];
        p[0] = 2;
        p[1] = 0x0a;
        p[4..8].copy_from_slice(&[127, 0, 0, 1]);
        p[36..38].copy_from_slice(&8080u16.to_be_bytes());
        p[68..72].copy_from_slice(&777u32.to_ne_bytes());
        let s = parse_inet_diag_msg(&p).unwrap();
        assert_eq!(s.local_addr, "127.0.0.1");
        assert_eq!(s.local_port, 8080);
        assert_eq!(s.inode, 777);
        assert_eq!(s.to_net_entry("tcp").state, "LISTEN");
    }
}
