use std::collections::BTreeSet;

use linuxinfosc_core::{CollectError, Result};

#[derive(Debug, Clone, PartialEq)]
pub enum SqlValue {
    Null,
    Int(i64),
    Float(f64),
    Text(String),
    Blob(Vec<u8>),
}

pub struct SqliteReader<'a> {
    data: &'a [u8],
    page_size: usize,
    usable: usize,
    pub page_count: usize,
}

fn rd_u16_be(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}

fn rd_u32_be(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

fn varint(buf: &[u8]) -> Option<(u64, usize)> {
    let mut v: u64 = 0;
    for i in 0..9 {
        let b = *buf.get(i)?;
        if i == 8 {
            v = (v << 8) | b as u64;
            return Some((v, 9));
        }
        v = (v << 7) | (b & 0x7f) as u64;
        if b & 0x80 == 0 {
            return Some((v, i + 1));
        }
    }
    None
}

impl<'a> SqliteReader<'a> {
    pub fn open(data: &'a [u8]) -> Result<Self> {
        if data.len() < 100 || &data[..16] != b"SQLite format 3\0" {
            return Err(CollectError::new("PACKAGE", "PACKAGE", "not a SQLite 3 database"));
        }
        let raw_ps = rd_u16_be(&data[16..18]) as usize;
        let page_size = if raw_ps == 1 { 65536 } else { raw_ps };
        if !(512..=65536).contains(&page_size) || !page_size.is_power_of_two() {
            return Err(CollectError::new("PACKAGE", "PACKAGE", format!("bad sqlite page_size {page_size}")));
        }
        let reserved = data[20] as usize;
        if reserved >= page_size {
            return Err(CollectError::new("PACKAGE", "PACKAGE", "reserved bytes >= page size"));
        }
        let usable = page_size - reserved;
        let header_pages = rd_u32_be(&data[28..32]) as usize;
        let _ = header_pages;
        let page_count = data.len() / page_size;
        Ok(Self { data, page_size, usable, page_count })
    }

    fn page(&self, pageno: u32) -> Result<&'a [u8]> {
        if pageno == 0 || pageno as usize > self.page_count {
            return Err(CollectError::new("PACKAGE", "PACKAGE", format!("sqlite page {pageno} out of range")));
        }
        let off = (pageno as usize - 1) * self.page_size;
        let end = off + self.page_size;
        if end > self.data.len() {
            return Err(CollectError::new("PACKAGE", "PACKAGE", "sqlite page read past EOF"));
        }
        Ok(&self.data[off..end])
    }

    fn read_payload(&self, local: &[u8], payload_size: u64) -> Result<Vec<u8>> {
        let u = self.usable as u64;
        let x = u - 35;
        if payload_size <= x {
            let n = (payload_size as usize).min(local.len());
            return Ok(local[..n].to_vec());
        }
        let m = ((u - 12) * 32 / 255) - 23;
        let k = m + ((payload_size - m) % (u - 4));
        let local_n = if k <= x { k } else { m } as usize;
        if local_n > local.len() {
            return Err(CollectError::new("PACKAGE", "PACKAGE", "local overflow pointer beyond cell"));
        }
        let mut out = Vec::with_capacity(payload_size as usize);
        out.extend_from_slice(&local[..local_n]);
        let mut remain = payload_size as usize - local_n;
        if remain == 0 {
            return Ok(out);
        }
        let mut next_pg = rd_u32_be(local.get(local_n..local_n + 4).ok_or_else(|| CollectError::new("PACKAGE", "PACKAGE", "missing overflow ptr"))?);
        let mut visited = BTreeSet::new();
        while remain > 0 && next_pg != 0 {
            if !visited.insert(next_pg) || visited.len() > self.page_count + 1 {
                return Err(CollectError::new("PACKAGE", "PACKAGE", "overflow chain cycle"));
            }
            let pg = self.page(next_pg)?;
            let ptr = rd_u32_be(&pg[0..4]);
            let avail = self.usable - 4;
            let take = remain.min(avail);
            let end = 4 + take;
            if end > pg.len() {
                return Err(CollectError::new("PACKAGE", "PACKAGE", "overflow page truncated"));
            }
            out.extend_from_slice(&pg[4..end]);
            remain -= take;
            next_pg = ptr;
        }
        if remain != 0 {
            return Err(CollectError::new("PACKAGE", "PACKAGE", "overflow chain ended early"));
        }
        Ok(out)
    }

    fn parse_record(&self, payload: &[u8]) -> Result<Vec<SqlValue>> {
        let (hdr_size, hdr_used) = varint(payload).ok_or_else(|| CollectError::new("PACKAGE", "PACKAGE", "bad record header varint"))?;
        let hdr_size = hdr_size as usize;
        if hdr_size < hdr_used || hdr_size > payload.len() {
            return Err(CollectError::new("PACKAGE", "PACKAGE", "bad record header size"));
        }
        let mut pos = hdr_used;
        let mut types = Vec::new();
        while pos < hdr_size {
            let (t, used) = varint(&payload[pos..hdr_size]).ok_or_else(|| CollectError::new("PACKAGE", "PACKAGE", "bad serial type"))?;
            pos += used;
            types.push(t);
        }
        let mut body = hdr_size;
        let mut vals = Vec::with_capacity(types.len());
        for t in types {
            match t {
                0 => vals.push(SqlValue::Null),
                1 | 2 | 3 | 4 | 5 | 6 => {
                    let n = match t { 1 => 1, 2 => 2, 3 => 3, 4 => 4, 5 => 6, _ => 8 };
                    let s = payload.get(body..body + n).ok_or_else(|| CollectError::new("PACKAGE", "PACKAGE", "int serial truncated"))?;
                    let mut v: i64 = if s[0] & 0x80 != 0 { -1 } else { 0 };
                    for &b in s {
                        v = (v << 8) | b as i64;
                    }
                    vals.push(SqlValue::Int(v));
                    body += n;
                }
                7 => {
                    let s = payload.get(body..body + 8).ok_or_else(|| CollectError::new("PACKAGE", "PACKAGE", "float truncated"))?;
                    let f = f64::from_bits(u64::from_be_bytes(s.try_into().unwrap()));
                    vals.push(SqlValue::Float(f));
                    body += 8;
                }
                8 => vals.push(SqlValue::Int(0)),
                9 => vals.push(SqlValue::Int(1)),
                n if n >= 12 => {
                    let len = if n % 2 == 0 { ((n - 12) / 2) as usize } else { ((n - 13) / 2) as usize };
                    let s = payload.get(body..body + len).ok_or_else(|| CollectError::new("PACKAGE", "PACKAGE", "blob/text truncated"))?;
                    if n % 2 == 0 {
                        vals.push(SqlValue::Blob(s.to_vec()));
                    } else {
                        vals.push(SqlValue::Text(String::from_utf8_lossy(s).into_owned()));
                    }
                    body += len;
                }
                _ => return Err(CollectError::new("PACKAGE", "PACKAGE", "reserved serial type")),
            }
        }
        Ok(vals)
    }

    pub fn read_table(&self, root_page: u32) -> Result<Vec<Vec<SqlValue>>> {
        let mut out = Vec::new();
        let mut stack = vec![root_page];
        let mut visited = BTreeSet::new();
        while let Some(pgno) = stack.pop() {
            if !visited.insert(pgno) {
                return Err(CollectError::new("PACKAGE", "PACKAGE", "b-tree page cycle"));
            }
            if visited.len() > self.page_count + 1 {
                return Err(CollectError::new("PACKAGE", "PACKAGE", "b-tree pages exceed file"));
            }
            let page = self.page(pgno)?;
            let hdr_off = if pgno == 1 { 100 } else { 0 };
            let ptype = *page.get(hdr_off).ok_or_else(|| CollectError::new("PACKAGE", "PACKAGE", "short page header"))?;
            let ncells = rd_u16_be(&page[hdr_off + 3..hdr_off + 5]) as usize;
            let cell_ptr_arr = hdr_off + if ptype == 5 { 12 } else { 8 };
            match ptype {
                5 => {
                    for i in 0..ncells {
                        let cp = rd_u16_be(page.get(cell_ptr_arr + i * 2..cell_ptr_arr + i * 2 + 2).ok_or_else(|| CollectError::new("PACKAGE", "PACKAGE", "cell ptr array out of bounds"))?) as usize;
                        if cp + 4 > page.len() {
                            continue;
                        }
                        let child = rd_u32_be(&page[cp..cp + 4]);
                        stack.push(child);
                    }
                    let right = rd_u32_be(&page[hdr_off + 8..hdr_off + 12]);
                    stack.push(right);
                }
                13 => {
                    for i in 0..ncells {
                        let cp = rd_u16_be(page.get(cell_ptr_arr + i * 2..cell_ptr_arr + i * 2 + 2).ok_or_else(|| CollectError::new("PACKAGE", "PACKAGE", "leaf ptr array oob"))?) as usize;
                        let rest = match page.get(cp..) {
                            Some(r) => r,
                            None => continue,
                        };
                        let Some((psz, u1)) = varint(rest) else { continue };
                        let Some((_rowid, u2)) = varint(&rest[u1..]) else { continue };
                        let lstart = u1 + u2;
                        if lstart > rest.len() {
                            continue;
                        }
                        let full = self.read_payload(&rest[lstart..], psz)?;
                        out.push(self.parse_record(&full)?);
                    }
                }
                other => {
                    return Err(CollectError::new("PACKAGE", "PACKAGE", format!("unexpected table btree page type {other}")));
                }
            }
        }
        Ok(out)
    }

    pub fn find_table(&self, name: &str) -> Result<Option<(u32, String)>> {
        for row in self.read_table(1)? {
            if row.len() < 5 {
                continue;
            }
            let typ = match &row[0] { SqlValue::Text(s) => s.as_str(), _ => "" };
            let tname = match &row[1] { SqlValue::Text(s) => s.as_str(), _ => "" };
            let root = match &row[3] { SqlValue::Int(v) => *v as u32, _ => 0 };
            let sql = match &row[4] { SqlValue::Text(s) => s.clone(), _ => String::new() };
            if typ == "table" && tname == name && root > 0 {
                return Ok(Some((root, sql)));
            }
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pkg_parse::parse_rpm_header;

    #[test]
    fn reads_python_sqlite_fixture() {
        let data = include_bytes!("../testdata/sample.sqlite");
        let db = SqliteReader::open(data).unwrap();
        let (root, sql) = db.find_table("Packages").unwrap().expect("Packages table exists");
        assert!(sql.contains("blob"));
        let rows = db.read_table(root).unwrap();
        assert_eq!(rows.len(), 250);
        let big_blobs: Vec<&Vec<u8>> = rows.iter().filter_map(|r| {
            match &r[1] { SqlValue::Blob(b) if b.len() > 40000 => Some(b), _ => None }
        }).collect();
        assert_eq!(big_blobs.len(), 1, "large overflow blob roundtrips");
        assert_eq!(big_blobs[0][0], 0xab);
        let mut ok_pkgs = 0;
        for r in &rows {
            if let SqlValue::Blob(b) = &r[2] {
                if let Ok(pkg) = parse_rpm_header(b) {
                    if pkg.name.starts_with("pkg-") {
                        ok_pkgs += 1;
                    }
                }
            }
        }
        assert_eq!(ok_pkgs, 249, "all 249 rpm header blobs parsed from sqlite b-tree");
    }
}
