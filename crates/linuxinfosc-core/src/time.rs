use std::time::{SystemTime, UNIX_EPOCH};

pub fn now_unix_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0)
}

pub fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year, m as u32, d as u32)
}

fn parts(epoch_secs: i64) -> (i64, u32, u32, u32, u32, u32, u32) {
    let days = epoch_secs.div_euclid(86400);
    let rem = epoch_secs.rem_euclid(86400);
    let (y, m, d) = civil_from_days(days);
    let hh = (rem / 3600) as u32;
    let mm = ((rem % 3600) / 60) as u32;
    let ss = (rem % 60) as u32;
    let wd = ((days + 4).rem_euclid(7)) as u32;
    (y, m, d, hh, mm, ss, wd)
}

const WEEKDAYS: [&str; 7] = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];

pub fn rfc3339_utc_ns(ns: i64) -> String {
    let secs = ns.div_euclid(1_000_000_000);
    let frac = ns.rem_euclid(1_000_000_000);
    let (y, m, d, hh, mm, ss, _) = parts(secs);
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}.{frac:09}Z")
}

pub fn rfc3339_utc(secs: i64) -> String {
    rfc3339_utc_ns(secs * 1_000_000_000)
}

pub fn local_fmt(epoch_secs: i64, offset_secs: i64) -> String {
    let (y, m, d, hh, mm, ss, _) = parts(epoch_secs + offset_secs);
    format!("{y:04}-{m:02}-{d:02} {hh:02}:{mm:02}:{ss:02}")
}

pub fn win_collection_started_fmt(epoch_secs: i64, offset_secs: i64) -> String {
    let (y, m, d, hh, mm, ss, wd) = parts(epoch_secs + offset_secs);
    format!("{y:04}/{m:02}/{d:02} {} {hh:02}:{mm:02}:{ss:02}", WEEKDAYS[wd as usize])
}

pub fn format_tz_offset(offset_secs: i64) -> String {
    let sign = if offset_secs < 0 { '-' } else { '+' };
    let v = offset_secs.abs();
    format!("{sign}{:02}{:02}", v / 3600, (v % 3600) / 60)
}

pub fn local_offset_secs_now() -> i64 {
    #[cfg(target_os = "linux")]
    {
        unsafe {
            let now = libc::time(std::ptr::null_mut());
            let mut tm: libc::tm = std::mem::zeroed();
            if libc::localtime_r(&now, &mut tm).is_null() {
                return 0;
            }
            return tm.tm_gmtoff as i64;
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

pub fn local_timezone_name() -> String {
    #[cfg(target_os = "linux")]
    {
        if let Ok(s) = std::fs::read_to_string("/etc/timezone") {
            let t = s.trim();
            if !t.is_empty() {
                return t.to_string();
            }
        }
        if let Ok(link) = std::fs::read_link("/etc/localtime") {
            let ls = link.to_string_lossy();
            if let Some(i) = ls.find("zoneinfo/") {
                return ls[i + "zoneinfo/".len()..].to_string();
            }
        }
    }
    "UTC".to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epoch_format() {
        assert_eq!(rfc3339_utc(0), "1970-01-01T00:00:00.000000000Z");
        assert_eq!(local_fmt(0, 8 * 3600), "1970-01-01 08:00:00");
        assert_eq!(win_collection_started_fmt(0, 0), "1970/01/01 Thursday 00:00:00");
        assert_eq!(format_tz_offset(8 * 3600), "+0800");
    }
}
