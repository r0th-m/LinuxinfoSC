use std::net::{Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetEntry {
    pub proto: String,
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: String,
    pub remote_port: u16,
    pub state: String,
    pub uid: u32,
    pub inode: u64,
    pub tx_queue: u32,
    pub rx_queue: u32,
    pub retrans: u32,
}

pub fn parse_hex_ip_port(s: &str, v6: bool) -> Option<(String, u16)> {
    let (ah, ph) = s.split_once(':')?;
    let port = u16::from_str_radix(ph, 16).ok()?;
    let raw: Vec<u8> = (0..ah.len() / 2)
        .map(|i| u8::from_str_radix(&ah[i * 2..i * 2 + 2], 16).ok())
        .collect::<Option<Vec<_>>>()?;
    if !v6 {
        if raw.len() != 4 {
            return None;
        }
        Some((Ipv4Addr::new(raw[3], raw[2], raw[1], raw[0]).to_string(), port))
    } else {
        if raw.len() != 16 {
            return None;
        }
        let mut b = [0u8; 16];
        for k in 0..4 {
            b[k * 4] = raw[k * 4 + 3];
            b[k * 4 + 1] = raw[k * 4 + 2];
            b[k * 4 + 2] = raw[k * 4 + 1];
            b[k * 4 + 3] = raw[k * 4];
        }
        Some((Ipv6Addr::from(b).to_string(), port))
    }
}

pub fn tcp_state_str(hex: &str, proto: &str) -> String {
    if !proto.starts_with("tcp") {
        return hex.to_string();
    }
    match u8::from_str_radix(hex, 16).unwrap_or(0) {
        0x01 => "ESTABLISHED".into(),
        0x02 => "SYN_SENT".into(),
        0x03 => "SYN_RECV".into(),
        0x04 => "FIN_WAIT1".into(),
        0x05 => "FIN_WAIT2".into(),
        0x06 => "TIME_WAIT".into(),
        0x07 => "CLOSE".into(),
        0x08 => "CLOSE_WAIT".into(),
        0x09 => "LAST_ACK".into(),
        0x0a => "LISTEN".into(),
        0x0b => "CLOSING".into(),
        other => format!("0x{other:02x}"),
    }
}

pub fn parse_proc_net_tcp(text: &str, proto: &str, v6: bool) -> Vec<NetEntry> {
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if i == 0 || line.trim().is_empty() {
            continue;
        }
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 10 {
            continue;
        }
        let Some((la, lp)) = parse_hex_ip_port(f[1], v6) else { continue };
        let (ra, rp) = parse_hex_ip_port(f[2], v6).unwrap_or((String::new(), 0));
        let (mut tx, mut rx) = (0u32, 0u32);
        if let Some((t, r)) = f[4].split_once(':') {
            tx = u32::from_str_radix(t, 16).unwrap_or(0);
            rx = u32::from_str_radix(r, 16).unwrap_or(0);
        }
        out.push(NetEntry {
            proto: proto.to_string(),
            local_addr: la,
            local_port: lp,
            remote_addr: ra,
            remote_port: rp,
            state: tcp_state_str(f[3], proto),
            uid: f[7].parse().unwrap_or(0),
            inode: f[9].parse().unwrap_or(0),
            tx_queue: tx,
            rx_queue: rx,
            retrans: u32::from_str_radix(f[6], 16).unwrap_or(0),
        });
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnixSock {
    pub state: String,
    pub inode: u64,
    pub path: String,
}

pub fn parse_proc_net_unix(text: &str) -> Vec<UnixSock> {
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if i == 0 {
            continue;
        }
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 7 {
            continue;
        }
        out.push(UnixSock {
            state: f[5].to_string(),
            inode: f[6].parse().unwrap_or(0),
            path: f.get(7).copied().unwrap_or("").to_string(),
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_and_state() {
        assert_eq!(parse_hex_ip_port("0100007F:0035", false), Some(("127.0.0.1".into(), 53)));
        let txt = "  sl  local_address rem_address   st tx_queue:rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1\n";
        let v = parse_proc_net_tcp(txt, "tcp", false);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].local_port, 8080);
        assert_eq!(v[0].state, "LISTEN");
        assert_eq!(v[0].inode, 12345);
    }
}
