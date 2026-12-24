use std::path::{Component, Path, PathBuf};

pub fn safe_join_under(base: &Path, rel: &str) -> Option<PathBuf> {
    let p = Path::new(rel);
    if p.is_absolute() || rel.starts_with('\\') || rel.starts_with('/') {
        return None;
    }
    for c in p.components() {
        match c {
            Component::Normal(s) => {
                let txt = s.to_string_lossy();
                if txt == ".." || txt.contains(':') {
                    return None;
                }
            }
            _ => return None,
        }
    }
    Some(base.join(p))
}

pub fn to_posix_rel(rel: &Path) -> String {
    rel.components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

pub fn sanitize_name(raw: &str, max_len: usize) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        let ok = ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.' | '@');
        out.push(if ok { ch } else { '_' });
        if out.len() >= max_len {
            break;
        }
    }
    while out.contains("..") {
        out = out.replace("..", "_");
    }
    if out.is_empty() { "unknown".to_string() } else { out }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_guard() {
        let base = Path::new("/tmp/evd");
        assert!(safe_join_under(base, "a/b.txt").is_some());
        assert!(safe_join_under(base, "../x").is_none());
        assert!(safe_join_under(base, "a/../../x").is_none());
        assert!(safe_join_under(base, "/abs").is_none());
        assert_eq!(sanitize_name("bad/name\nx", 32), "bad_name_x");
    }
}
