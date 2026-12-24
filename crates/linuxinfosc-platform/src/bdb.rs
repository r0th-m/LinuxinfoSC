use std::collections::BTreeSet;

use linuxinfosc_core::{CollectError, Result};

const BDB_MAGIC: u32 = 0x0006_1561;
const PAGE_HEADER_SIZE: usize = 26;
const PAGE_HASH_METADATA: u8 = 8;
const PAGE_HASH_UNSORTED: u8 = 2;
const PAGE_HASH_SORTED: u8 = 13;
const PAGE_OVERFLOW: u8 = 7;
const H_KEYDATA: u8 = 1;
const H_OFFPAGE: u8 = 3;

#[derive(Debug, Clone, Copy)]
pub struct BdbMeta {
    pub page_size: usize,
    pub last_pgno: u32,
    pub big_endian: bool,
}

fn rd_u16(b: &[u8], be: bool) -> u16 {
    if be { u16::from_be_bytes([b[0], b[1]]) } else { u16::from_le_bytes([b[0], b[1]]) }
}

fn rd_u32(b: &[u8], be: bool) -> u32 {
    if be {
        u32::from_be_bytes([b[0], b[1], b[2], b[3]])
    } else {
        u32::from_le_bytes([b[0], b[1], b[2], b[3]])
    }
}

pub fn parse_bdb_meta(data: &[u8]) -> Result<BdbMeta> {
    if data.len() < 64 {
        return Err(CollectError::new("PACKAGE", "PACKAGE", "BDB file shorter than metadata header"));
    }
    let be = if rd_u32(&data[12..16], false) == BDB_MAGIC {
        false
    } else if rd_u32(&data[12..16], true) == BDB_MAGIC {
        true
    } else {
        return Err(CollectError::new("PACKAGE", "PACKAGE", "not a Berkeley DB Hash file (bad magic)"));
    };
    if data[25] != PAGE_HASH_METADATA {
        return Err(CollectError::new("PACKAGE", "PACKAGE", format!("unexpected BDB metadata page type {}", data[25])));
    }
    let ps = rd_u32(&data[20..24], be) as usize;
    if !matches!(ps, 512 | 1024 | 2048 | 4096 | 8192 | 16384 | 32768 | 65536) {
        return Err(CollectError::new("PACKAGE", "PACKAGE", format!("unsupported BDB page size {ps}")));
    }
    let last_pgno = rd_u32(&data[32..36], be);
    Ok(BdbMeta { page_size: ps, last_pgno, big_endian: be })
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct BdbStats {
    pub pages_scanned: u64,
    pub raw_values: u64,
    pub inline_values: u64,
    pub overflow_values: u64,
    pub corrupt_items: u64,
}

pub fn extract_bdb_values(data: &[u8], mut cb: impl FnMut(&[u8])) -> Result<BdbStats> {
    let meta = parse_bdb_meta(data)?;
    let be = meta.big_endian;
    let ps = meta.page_size;
    let mut st = BdbStats::default();
    let max_pages = ((data.len() / ps) as u64).min(meta.last_pgno as u64 + 1);

    for pno in 0..max_pages {
        let base = pno as usize * ps;
        if base + ps > data.len() {
            break;
        }
        let page = &data[base..base + ps];
        st.pages_scanned += 1;
        if page[25] != PAGE_HASH_UNSORTED && page[25] != PAGE_HASH_SORTED {
            continue;
        }
        let nent = rd_u16(&page[20..22], be) as usize;
        if nent % 2 != 0 || PAGE_HEADER_SIZE + nent * 2 > ps {
            st.corrupt_items += 1;
            continue;
        }
        let mut inp = Vec::with_capacity(nent);
        for i in 0..nent {
            let pos = PAGE_HEADER_SIZE + i * 2;
            inp.push(rd_u16(&page[pos..pos + 2], be) as usize);
        }
        for idx in (1..nent).step_by(2) {
            let st_off = inp[idx];
            let en_off = if idx == 0 { ps } else { inp[idx - 1] };
            if st_off >= en_off || en_off > ps {
                st.corrupt_items += 1;
                continue;
            }
            let kind = page[st_off];
            if kind == H_KEYDATA {
                st.raw_values += 1;
                st.inline_values += 1;
                cb(&page[st_off + 1..en_off]);
            } else if kind == H_OFFPAGE {
                if st_off + 12 > ps {
                    st.corrupt_items += 1;
                    continue;
                }
                let mut pg = rd_u32(&page[st_off + 4..st_off + 8], be);
                let tlen = rd_u32(&page[st_off + 8..st_off + 12], be) as usize;
                if tlen == 0 || tlen > 256 * 1024 * 1024 {
                    st.corrupt_items += 1;
                    continue;
                }
                let mut buf = Vec::with_capacity(tlen.min(ps * 4));
                let mut visited = BTreeSet::new();
                let mut valid = true;
                while pg != 0 && buf.len() < tlen {
                    if !visited.insert(pg) {
                        valid = false;
                        break;
                    }
                    let off = pg as u64 * ps as u64;
                    if off + ps as u64 > data.len() as u64 {
                        valid = false;
                        break;
                    }
                    let cp = &data[off as usize..off as usize + ps];
                    if cp[25] != PAGE_OVERFLOW {
                        valid = false;
                        break;
                    }
                    let next = rd_u32(&cp[16..20], be);
                    let free = rd_u16(&cp[22..24], be) as usize;
                    let take_end = if next == 0 {
                        (PAGE_HEADER_SIZE + free).min(ps)
                    } else {
                        ps
                    };
                    if take_end <= PAGE_HEADER_SIZE {
                        valid = false;
                        break;
                    }
                    buf.extend_from_slice(&cp[PAGE_HEADER_SIZE..take_end]);
                    pg = next;
                }
                if valid && !buf.is_empty() {
                    buf.truncate(tlen);
                    st.raw_values += 1;
                    st.overflow_values += 1;
                    cb(&buf);
                } else {
                    st.corrupt_items += 1;
                }
            }
        }
    }
    Ok(st)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pkg_parse::parse_rpm_header;

    #[test]
    fn real_fixture_libuuid_and_extended() {
        let data = include_bytes!("../testdata/Packages");
        let mut blobs = Vec::new();
        let st = extract_bdb_values(data, |b| blobs.push(b.to_vec())).unwrap();
        assert_eq!(st.raw_values, 2);
        let pkgs: Vec<_> = blobs.iter().filter_map(|b| parse_rpm_header(b).ok()).collect();
        assert_eq!(pkgs.len(), 1, "libuuid package parsed");
        assert_eq!(pkgs[0].name, "libuuid");
        assert!(pkgs[0].files.iter().any(|f| !f.digest.is_empty()), "has file digests");

        let Ok(cache) = std::env::var("LISC_RPMDB_FIXTURE_DIR") else { return };
        for (sub, file, min_pkgs) in [("centos5-plain", "Packages", 50), ("centos7-plain", "Packages", 50), ("ubi8-s390x", "Packages", 50)] {
            let full = std::path::PathBuf::from(&cache).join(sub).join(file);
            let Ok(d) = std::fs::read(&full) else { continue };
            let mut cnt = 0;
            let mut with_files = 0;
            extract_bdb_values(&d, |b| {
                if let Ok(pkg) = parse_rpm_header(b) {
                    if !pkg.name.is_empty() {
                        cnt += 1;
                        if pkg.files.iter().any(|f| !f.digest.is_empty()) {
                            with_files += 1;
                        }
                    }
                }
            }).unwrap();
            assert!(cnt >= min_pkgs, "{sub}: expected >= {min_pkgs} pkgs, got {cnt}");
            assert!(with_files >= min_pkgs / 2, "{sub}: files with digests {with_files}");
        }
    }
}
