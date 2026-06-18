//! Single-instance lock so only one daemon binds the socket / writes the DB.
//!
//! Acquired with non-blocking `flock(LOCK_EX | LOCK_NB)`. The OS releases
//! the lock automatically when the process exits — no Drop work needed.

// SAFETY: libc::flock() is safe when called with a valid file descriptor,
// which is guaranteed by the File::as_raw_fd() contract above.
#![allow(unsafe_code)]

use std::fs::OpenOptions;
use std::os::fd::AsRawFd;
use std::path::Path;

#[cfg(unix)]
pub fn acquire(path: &Path) -> std::io::Result<std::fs::File> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(path)?;
    let fd = file.as_raw_fd();
    let rc = unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        return Err(std::io::Error::new(
            std::io::ErrorKind::WouldBlock,
            format!(
                "another cryptal-daemon already holds the lock at {}: {err}",
                path.display()
            ),
        ));
    }
    Ok(file)
}

#[cfg(not(unix))]
pub fn acquire(_path: &Path) -> std::io::Result<std::fs::File> {
    Err(std::io::Error::other(
        "single-instance lock not implemented for this platform",
    ))
}
