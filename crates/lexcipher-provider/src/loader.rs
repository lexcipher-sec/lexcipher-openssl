//! Reading `policy.bin`: open(O_NOFOLLOW|O_CLOEXEC) → fstat on the fd →
//! bounded read → close. No mmap, no path override in release builds.

use lexcipher_format::layout::MAX_FILE_LEN;
use std::ffi::CStr;

pub(crate) const POLICY_PATH: &CStr = c"/etc/lexcipher/policy.bin";

/// Every policy file the provider reads lives here (installed and staged policies).
pub(crate) const POLICY_DIR: &str = "/etc/lexcipher/";

/// The policy to load: test override (dev builds) → `policy = …` from our openssl.cnf
/// section (only below [`POLICY_DIR`]; `lexcipherctl apply` uses it for the staged policy) →
/// [`POLICY_PATH`].
pub(crate) fn policy_path(configured: Option<&str>) -> Result<std::ffi::CString, String> {
    #[cfg(feature = "test-policy-path")]
    if let Some(p) = std::env::var_os("LEXCIPHER_TEST_POLICY_PATH") {
        use std::os::unix::ffi::OsStrExt;
        if let Ok(c) = std::ffi::CString::new(p.as_bytes()) {
            return Ok(c);
        }
    }
    match configured {
        None => Ok(POLICY_PATH.to_owned()),
        Some(p) if allowed_path(p) => {
            std::ffi::CString::new(p).map_err(|_| format!("invalid policy path {p:?}"))
        }
        Some(p) => Err(format!(
            "policy path {p:?} must be a file below {POLICY_DIR}"
        )),
    }
}

fn allowed_path(p: &str) -> bool {
    p.strip_prefix(POLICY_DIR).is_some_and(|rest| {
        !rest.is_empty()
            && rest
                .split('/')
                .all(|c| !c.is_empty() && c != "." && c != "..")
    })
}

/// Returns the file bytes in a fixed buffer plus the length.
pub(crate) fn read_policy(path: &CStr) -> Result<(Box<[u8; MAX_FILE_LEN]>, usize), String> {
    let show = path.to_string_lossy();
    // SAFETY: `path` is NUL-terminated; flags are plain ints.
    let fd = unsafe {
        libc::open(
            path.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(format!(
            "cannot open {show}: {}",
            std::io::Error::last_os_error()
        ));
    }
    let res = read_fd(fd, &show);
    // SAFETY: fd is a descriptor we own.
    unsafe { libc::close(fd) };
    res
}

fn read_fd(fd: libc::c_int, show: &str) -> Result<(Box<[u8; MAX_FILE_LEN]>, usize), String> {
    // SAFETY: zeroed stat is a valid out-buffer for fstat.
    let mut st: libc::stat = unsafe { core::mem::zeroed() };
    // SAFETY: fd is open; st is a valid out-pointer.
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        return Err(format!("fstat {show}: {}", std::io::Error::last_os_error()));
    }
    if st.st_mode & libc::S_IFMT != libc::S_IFREG {
        return Err(format!("{show} is not a regular file"));
    }
    if !owner_ok(st.st_uid) {
        return Err(format!("{show} must be owned by root (uid {})", st.st_uid));
    }
    if st.st_mode & 0o022 != 0 {
        return Err(format!(
            "{show} is group/world writable (mode {:o})",
            st.st_mode & 0o7777
        ));
    }
    if st.st_size as u64 > MAX_FILE_LEN as u64 {
        return Err(format!("{show} larger than {MAX_FILE_LEN} bytes"));
    }
    let mut buf = Box::new([0u8; MAX_FILE_LEN]);
    let mut len = 0usize;
    loop {
        // SAFETY: reading into the unused tail of `buf`, bounded by its length.
        let n = unsafe { libc::read(fd, buf[len..].as_mut_ptr().cast(), MAX_FILE_LEN - len) };
        match n {
            0 => break,
            n if n < 0 => {
                let e = std::io::Error::last_os_error();
                if e.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(format!("read {show}: {e}"));
            }
            n => {
                len += n as usize;
                if len == MAX_FILE_LEN {
                    // Grew after fstat, or exactly at the limit: refuse if anything remains.
                    let mut probe = 0u8;
                    // SAFETY: one-byte read into a local.
                    if unsafe { libc::read(fd, (&mut probe as *mut u8).cast(), 1) } != 0 {
                        return Err(format!("{show} larger than {MAX_FILE_LEN} bytes"));
                    }
                    break;
                }
            }
        }
    }
    Ok((buf, len))
}

fn owner_ok(uid: libc::uid_t) -> bool {
    if uid == 0 {
        return true;
    }
    // Dev/test builds may read a policy owned by the invoking user.
    #[cfg(feature = "test-policy-path")]
    // SAFETY: geteuid has no preconditions.
    if uid == unsafe { libc::geteuid() } {
        return true;
    }
    false
}

#[cfg(test)]
mod tests {
    #[test]
    fn configured_paths() {
        use super::allowed_path as ok;
        assert!(ok("/etc/lexcipher/staging/policy.bin"));
        assert!(ok("/etc/lexcipher/policy.bin"));
        assert!(!ok("/etc/lexcipher/"));
        assert!(!ok("/etc/lexcipher/../shadow"));
        assert!(!ok("/etc/lexcipher//x"));
        assert!(!ok("/tmp/policy.bin"));
        assert!(!ok("/etc/lexcipherX/p.bin"));
    }
}
