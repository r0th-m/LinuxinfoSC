use std::collections::VecDeque;
use std::ffi::CString;
use std::fs::File;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::os::unix::io::{AsRawFd, FromRawFd, RawFd};
use std::path::{Path, PathBuf};

const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
const RESOLVE_IN_ROOT: u64 = 0x10;

#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

pub fn open_root_contained(root: &Path, logical: &Path, no_atime: bool) -> io::Result<(File, bool, String)> {
    if std::env::var_os("LISC_FORCE_USERSPACE_ROOTFS").is_some() {
        return open_root_contained_userspace(root, logical, no_atime);
    }
    match try_openat2(root, logical, no_atime) {
        Ok(v) => Ok(v),
        Err(e) if e.raw_os_error() == Some(libc::ENOSYS) => open_root_contained_userspace(root, logical, no_atime),
        Err(e) => Err(e),
    }
}

fn openat2_file(root: &Path, rel_c: &CString, no_atime: bool) -> io::Result<(File, bool)> {
    let dir_fd = open_dir_simple(root.as_os_str().as_bytes())?;
    let mut flags = (libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NONBLOCK) as u64;
    let used_noatime = no_atime;
    if no_atime {
        flags |= libc::O_NOATIME as u64;
    }
    let how = OpenHow {
        flags,
        mode: 0,
        resolve: RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS,
    };
    unsafe {
        let ret = libc::syscall(
            libc::SYS_openat2,
            dir_fd.as_raw_fd(),
            rel_c.as_ptr(),
            &how as *const OpenHow,
            std::mem::size_of::<OpenHow>(),
        );
        if ret < 0 {
            let err = io::Error::last_os_error();
            if no_atime && err.raw_os_error() == Some(libc::EPERM) {
                let how2 = OpenHow {
                    flags: how.flags & !(libc::O_NOATIME as u64),
                    ..how
                };
                let ret2 = libc::syscall(
                    libc::SYS_openat2,
                    dir_fd.as_raw_fd(),
                    rel_c.as_ptr(),
                    &how2 as *const OpenHow,
                    std::mem::size_of::<OpenHow>(),
                );
                if ret2 >= 0 {
                    let f = File::from_raw_fd(ret2 as RawFd);
                    finish_regular_file(f, false).map(|f| (f, false))
                } else {
                    Err(io::Error::last_os_error())
                }
            } else {
                Err(err)
            }
        } else {
            let f = File::from_raw_fd(ret as RawFd);
            finish_regular_file(f, used_noatime).map(|f| (f, used_noatime))
        }
    }
}

fn try_openat2(root: &Path, logical: &Path, no_atime: bool) -> io::Result<(File, bool, String)> {
    let logical_str = logical.to_string_lossy();
    let rel_trim = logical_str.trim_start_matches('/');
    let rel_open = if rel_trim.is_empty() { "." } else { rel_trim };
    let rel_c = CString::new(rel_open.as_bytes()).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
    let (f, used_noatime) = openat2_file(root, &rel_c, no_atime)?;
    let resolved_logical = procfd_logical_path(&f, root).unwrap_or_else(|| format!("/{}", rel_trim.replace('\\', "/")));
    Ok((f, used_noatime, resolved_logical))
}

fn procfd_logical_path(f: &File, root: &Path) -> Option<String> {
    let p = PathBuf::from(format!("/proc/self/fd/{}", f.as_raw_fd()));
    let target = std::fs::read_link(p).ok()?;
    if let Ok(stripped) = target.strip_prefix(root) {
        let s = stripped.to_string_lossy().replace('\\', "/");
        return Some(format!("/{}", s.trim_start_matches('/')));
    }
    None
}

fn open_dir_simple(name_bytes: &[u8]) -> io::Result<File> {
    let c = CString::new(name_bytes).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
    unsafe {
        let fd = libc::open(c.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW);
        if fd < 0 { Err(io::Error::last_os_error()) } else { Ok(File::from_raw_fd(fd)) }
    }
}

fn openat_dir_at(dir_fd: RawFd, name: &[u8]) -> io::Result<File> {
    let c = CString::new(name).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
    unsafe {
        let fd = libc::openat(dir_fd, c.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW);
        if fd < 0 { Err(io::Error::last_os_error()) } else { Ok(File::from_raw_fd(fd)) }
    }
}

fn finish_regular_file(f: File, _used_noatime: bool) -> io::Result<File> {
    unsafe {
        let fl = libc::fcntl(f.as_raw_fd(), libc::F_GETFL);
        if fl >= 0 {
            libc::fcntl(f.as_raw_fd(), libc::F_SETFL, fl & !libc::O_NONBLOCK);
        }
    }
    let st = f.metadata()?;
    if st.mode() & libc::S_IFMT != libc::S_IFREG {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("not a regular file (mode {:o})", st.mode())));
    }
    Ok(f)
}

fn open_regular_at(dir_fd: RawFd, name: &[u8], no_atime: bool) -> io::Result<(File, bool)> {
    let c = CString::new(name).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
    unsafe {
        let mut flags = libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NONBLOCK | libc::O_NOFOLLOW;
        let mut used = no_atime;
        if no_atime { flags |= libc::O_NOATIME; }
        let mut fd = libc::openat(dir_fd, c.as_ptr(), flags);
        if fd < 0 {
            let err = io::Error::last_os_error();
            if no_atime && err.raw_os_error() == Some(libc::EPERM) {
                flags &= !libc::O_NOATIME;
                fd = libc::openat(dir_fd, c.as_ptr(), flags);
                used = false;
            }
        }
        if fd < 0 { return Err(io::Error::last_os_error()); }
        let f = File::from_raw_fd(fd);
        finish_regular_file(f, used).map(|f| (f, used))
    }
}

fn fstatat_nofollow(dir_fd: RawFd, name: &[u8]) -> io::Result<libc::stat> {
    let c = CString::new(name).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
    unsafe {
        let mut st: libc::stat = std::mem::zeroed();
        if libc::fstatat(dir_fd, c.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(st)
        }
    }
}

fn readlink_at(dir_fd: RawFd, name: &[u8]) -> io::Result<Vec<u8>> {
    let c = CString::new(name).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
    unsafe {
        let mut buf = vec![0u8; 4096];
        let n = libc::readlinkat(dir_fd, c.as_ptr(), buf.as_mut_ptr() as *mut libc::c_char, buf.len());
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            buf.truncate(n as usize);
            Ok(buf)
        }
    }
}

fn push_front_components(queue: &mut VecDeque<Vec<u8>>, target: &[u8]) {
    let mut parts: Vec<Vec<u8>> = target
        .split(|b| *b == b'/')
        .filter(|p| !p.is_empty())
        .map(|p| p.to_vec())
        .collect();
    parts.reverse();
    for p in parts {
        queue.push_front(p);
    }
}

pub fn open_root_contained_userspace(root: &Path, logical: &Path, no_atime: bool) -> io::Result<(File, bool, String)> {
    let root_file = open_dir_simple(root.as_os_str().as_bytes())?;
    let mut cur_dir = openat_dir_at(root_file.as_raw_fd(), b".")?;
    let mut resolved_stack: Vec<Vec<u8>> = Vec::new();
    let mut queue: VecDeque<Vec<u8>> = VecDeque::new();
    let logical_bytes = logical.as_os_str().as_bytes();
    for part in logical_bytes.split(|b| *b == b'/') {
        if !part.is_empty() {
            queue.push_back(part.to_vec());
        }
    }

    let mut hops = 0u32;
    loop {
        while let Some(front) = queue.front() {
            if front.is_empty() || front.as_slice() == b"." {
                queue.pop_front();
            } else {
                break;
            }
        }
        if queue.is_empty() {
            return Err(io::Error::from_raw_os_error(libc::EISDIR));
        }
        let comp = queue.pop_front().unwrap();

        if comp.as_slice() == b".." {
            if resolved_stack.is_empty() {
                cur_dir = openat_dir_at(root_file.as_raw_fd(), b".")?;
            } else {
                cur_dir = openat_dir_at(cur_dir.as_raw_fd(), b"..")?;
                resolved_stack.pop();
            }
            continue;
        }

        let has_more = queue.iter().any(|p| !p.is_empty() && p.as_slice() != b".");

        if !has_more {
            let st = fstatat_nofollow(cur_dir.as_raw_fd(), &comp)?;
            if st.st_mode & libc::S_IFMT == libc::S_IFLNK {
                hops += 1;
                if hops > 40 {
                    return Err(io::Error::from_raw_os_error(libc::ELOOP));
                }
                let target = readlink_at(cur_dir.as_raw_fd(), &comp)?;
                if target.first() == Some(&b'/') {
                    cur_dir = openat_dir_at(root_file.as_raw_fd(), b".")?;
                    resolved_stack.clear();
                }
                push_front_components(&mut queue, &target);
                if queue.is_empty() {
                    return Err(io::Error::from_raw_os_error(libc::EISDIR));
                }
                continue;
            }
            match open_regular_at(cur_dir.as_raw_fd(), &comp, no_atime) {
                Ok((f, used)) => {
                    let mut logical_path = resolved_stack.clone();
                    logical_path.push(comp.clone());
                    let path_str = logical_path
                        .iter()
                        .map(|c| String::from_utf8_lossy(c).into_owned())
                        .collect::<Vec<_>>()
                        .join("/");
                    return Ok((f, used, format!("/{path_str}")));
                }
                Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
                    queue.push_front(comp);
                    hops += 1;
                    if hops > 40 { return Err(e); }
                    continue;
                }
                Err(e) => return Err(e),
            }
        } else {
            let st = fstatat_nofollow(cur_dir.as_raw_fd(), &comp)?;
            if st.st_mode & libc::S_IFMT == libc::S_IFLNK {
                hops += 1;
                if hops > 40 {
                    return Err(io::Error::from_raw_os_error(libc::ELOOP));
                }
                let target = readlink_at(cur_dir.as_raw_fd(), &comp)?;
                if target.first() == Some(&b'/') {
                    cur_dir = openat_dir_at(root_file.as_raw_fd(), b".")?;
                    resolved_stack.clear();
                }
                push_front_components(&mut queue, &target);
                continue;
            }
            cur_dir = openat_dir_at(cur_dir.as_raw_fd(), &comp)?;
            resolved_stack.push(comp);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::os::unix::fs::symlink;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn tmp_dir(tag: &str) -> PathBuf {
        let ns = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let p = std::env::temp_dir().join(format!("rootfs_test_{}_{}_{}", tag, std::process::id(), ns));
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    fn read_fd_to_str(mut f: File) -> String {
        let mut s = String::new();
        f.read_to_string(&mut s).unwrap();
        s
    }

    #[test]
    fn root_containment_blocks_escape_and_follows_internal_symlinks() {
        let base = tmp_dir("contain");
        let root = base.join("rootfs");
        let outside = base.join("outside");
        std::fs::create_dir_all(root.join("etc")).unwrap();
        std::fs::create_dir_all(root.join("usr/lib")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(root.join("usr/lib/conf.txt"), b"inside_root_data").unwrap();
        let sentinel = outside.join("sentinel_secret.txt");
        std::fs::write(&sentinel, b"HOST_SECRET_MUST_NEVER_LEAK").unwrap();

        symlink("/usr/lib/conf.txt", root.join("etc/abs_link.conf")).unwrap();
        symlink("../usr/lib/conf.txt", root.join("etc/rel_link.conf")).unwrap();
        symlink(sentinel.to_str().unwrap(), root.join("etc/abs_escape.conf")).unwrap();
        symlink("../../outside/sentinel_secret.txt", root.join("etc/rel_escape.conf")).unwrap();
        symlink("../outside/sentinel_secret.txt", root.join("etc/clamp_parent.conf")).unwrap();
        symlink("loop_b", root.join("loop_a")).unwrap();
        symlink("loop_a", root.join("loop_b")).unwrap();

        for name in ["kernel_openat2", "userspace_fallback"] {
            let run_open = |lg: &str| -> io::Result<(File, bool, String)> {
                if name == "userspace_fallback" {
                    open_root_contained_userspace(&root, Path::new(lg), true)
                } else {
                    open_root_contained(&root, Path::new(lg), true)
                }
            };

            let (f, _, rl) = run_open("/etc/abs_link.conf").unwrap();
            assert_eq!(read_fd_to_str(f), "inside_root_data");
            assert_eq!(rl, "/usr/lib/conf.txt", "{name} abs link logical");

            let (f2, _, rl2) = run_open("/etc/rel_link.conf").unwrap();
            assert_eq!(read_fd_to_str(f2), "inside_root_data");
            assert_eq!(rl2, "/usr/lib/conf.txt");

            for esc in ["/etc/abs_escape.conf", "/etc/rel_escape.conf", "/etc/clamp_parent.conf"] {
                match run_open(esc) {
                    Ok((mut f, _, _)) => {
                        let mut buf = String::new();
                        f.read_to_string(&mut buf).ok();
                        panic!("{name}: escape {esc} succeeded and read content: {buf}");
                    }
                    Err(e) => {
                        assert!(e.raw_os_error() == Some(libc::ENOENT) || e.kind() == io::ErrorKind::NotFound || e.raw_os_error() == Some(libc::ELOOP), "{name}: unexpected errno for {esc}: {e}");
                    }
                }
            }

            let t0 = std::time::Instant::now();
            assert!(run_open("/loop_a").is_err(), "{name}: loop must fail");
            assert!(t0.elapsed().as_secs() < 3, "{name}: loop resolution took too long");
        }

        let _ = std::fs::remove_dir_all(&base);
    }
}
