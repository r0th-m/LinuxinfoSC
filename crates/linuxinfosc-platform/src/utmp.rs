use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UtmpEvent {
    pub kind: String,
    pub user: String,
    pub line: String,
    pub host: String,
    pub ip: String,
    pub pid: i32,
    pub time_ns: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UtmpReport {
    pub format_assumed: String,
    pub record_size: usize,
    pub total_records: u64,
    pub skipped_records: u64,
    pub events: Vec<UtmpEvent>,
}

fn cstr(b: &[u8]) -> String {
    let end = b.iter().position(|&x| x == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).into_owned()
}

pub fn is_remote_source(host: &str) -> bool {
    !matches!(host, "" | "localhost" | "localhost.localdomain" | "127.0.0.1" | "::1")
        && !host.starts_with(':')
}

pub fn parse_utmp_384(data: &[u8], is_btmp: bool) -> UtmpReport {
    const RS: usize = 384;
    let mut rep = UtmpReport { format_assumed: "glibc_utmp_384_le".into(), record_size: RS, ..Default::default() };
    if data.len() % RS != 0 {
        rep.skipped_records += 1;
    }
    let mut off = 0;
    while off + RS <= data.len() {
        let rec = &data[off..off + RS];
        off += RS;
        rep.total_records += 1;
        let ut_type = i16::from_le_bytes([rec[0], rec[1]]);
        let pid = i32::from_le_bytes([rec[4], rec[5], rec[6], rec[7]]);
        let line = cstr(&rec[8..40]);
        let user = cstr(&rec[44..76]);
        let host = cstr(&rec[76..332]);
        let sec = i32::from_le_bytes(rec[340..344].try_into().unwrap()) as i64;
        let usec = i32::from_le_bytes(rec[344..348].try_into().unwrap()) as i64;
        let a = &rec[348..352];
        let ip = if a[0] | a[1] | a[2] | a[3] != 0 {
            format!("{}.{}.{}.{}", a[0], a[1], a[2], a[3])
        } else {
            String::new()
        };
        if sec <= 0 || sec > 4_102_444_800 {
            continue;
        }
        let (kind, keep) = if is_btmp {
            ("FAILED".to_string(), true)
        } else {
            match ut_type {
                2 => ("BOOT_TIME".to_string(), true),
                7 if !user.is_empty() => ("USER_PROCESS".to_string(), true),
                8 => ("DEAD_PROCESS".to_string(), false),
                _ => (format!("TYPE_{ut_type}"), false),
            }
        };
        if keep {
            rep.events.push(UtmpEvent {
                kind,
                user,
                line,
                host,
                ip,
                pid,
                time_ns: sec * 1_000_000_000 + usec * 1_000,
            });
        }
    }
    rep
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn synthetic_utmp() {
        let mut buf = vec![0u8; 384 * 2];
        buf[0] = 7;
        buf[4..8].copy_from_slice(&1234i32.to_le_bytes());
        buf[44..48].copy_from_slice(b"root");
        buf[76..84].copy_from_slice(b"1.2.3.4\0");
        buf[340..344].copy_from_slice(&1_700_000_000i32.to_le_bytes());
        buf[348..352].copy_from_slice(&[1, 2, 3, 4]);
        let base = 384;
        buf[base + 0] = 2;
        buf[base + 340] = 0;
        let rep = parse_utmp_384(&buf, false);
        assert_eq!(rep.events.len(), 1);
        assert_eq!(rep.events[0].ip, "1.2.3.4");
        assert!(is_remote_source(&rep.events[0].host));
    }
}
