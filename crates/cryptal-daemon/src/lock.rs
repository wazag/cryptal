//! Single-instance lock so only one daemon binds the socket / writes the DB.
//!
//! On unix: acquired with non-blocking `flock(LOCK_EX | LOCK_NB)`. The OS
//! releases the lock automatically when the process exits — no Drop needed.
//!
//! On Windows: the primary singleton guard is `ServerOptions::first_pipe_instance(true)`
//! in the named-pipe listener (it fails with ERROR_ACCESS_DENIED if another
//! daemon already owns the pipe). This function opens/creates the lock file as
//! a secondary belt-and-suspenders measure but does not flock it.

// SAFETY: libc::flock() is safe when called with a valid file descriptor,
// which is guaranteed by the File::as_raw_fd() contract above.
#![allow(unsafe_code)]

use std::fs::OpenOptions;
use std::path::Path;

#[cfg(unix)]
use std::os::fd::AsRawFd;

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

/// On Windows the real singleton guard is `first_pipe_instance(true)` in the
/// named-pipe listener. This function just opens/creates the lock file so that
/// callers can hold and drop the returned `File` without error, and for
/// belt-and-suspenders awareness that a lock path exists.
#[cfg(windows)]
pub fn acquire(path: &Path) -> std::io::Result<std::fs::File> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(path)
}
