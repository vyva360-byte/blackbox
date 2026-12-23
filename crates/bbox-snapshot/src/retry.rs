// SPDX-License-Identifier: Apache-2.0
use std::path::Path;
use std::time::Duration;

/// Default number of attempts for lock-sensitive filesystem operations.
pub const DEFAULT_FS_ATTEMPTS: u32 = 5;

/// Base backoff delay; doubles after each failed attempt.
const BASE_BACKOFF_MS: u64 = 40;
/// Maximum backoff delay between attempts.
const MAX_BACKOFF_MS: u64 = 750;

/// Returns `true` for errors that commonly happen when another process briefly
/// holds a file open (Windows sharing violations, Unix permission/busy errors).
pub fn is_transient_io_error(err: &std::io::Error) -> bool {
    if let Some(code) = err.raw_os_error() {
        #[cfg(windows)]
        {
            // ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION, ERROR_LOCK_VIOLATION
            if matches!(code, 5 | 32 | 33) {
                return true;
            }
        }
        #[cfg(unix)]
        {
            // EAGAIN, EACCES, EBUSY, ETXTBSY
            if matches!(code, 11 | 13 | 16 | 26) {
                return true;
            }
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = code;
        }
    }
    matches!(
        err.kind(),
        std::io::ErrorKind::PermissionDenied
            | std::io::ErrorKind::WouldBlock
            | std::io::ErrorKind::TimedOut
            | std::io::ErrorKind::Interrupted
    )
}

/// Returns `true` when a rename failed because source and destination are on
/// different mounts / drives (handled by a copy + delete fallback).
pub(crate) fn is_cross_device(err: &std::io::Error) -> bool {
    #[cfg(windows)]
    {
        // ERROR_NOT_SAME_DEVICE
        err.raw_os_error() == Some(17)
    }
    #[cfg(unix)]
    {
        // EXDEV
        err.raw_os_error() == Some(18)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = err;
        false
    }
}

/// Retry a filesystem operation with exponential backoff for transient lock errors.
///
/// Retries up to `attempts` times (minimum 1) with delays of 40ms, 80ms, 160ms,
/// 320ms, ... capped at 750ms. Non-transient errors fail immediately.
pub fn retry_io<T, F: FnMut() -> std::io::Result<T>>(
    mut op: F,
    attempts: u32,
) -> std::io::Result<T> {
    let max_attempts = attempts.max(1);
    let mut delay_ms = BASE_BACKOFF_MS;
    let mut last_err: Option<std::io::Error> = None;
    for attempt in 1..=max_attempts {
        match op() {
            Ok(value) => return Ok(value),
            Err(err) => {
                let transient = is_transient_io_error(&err);
                last_err = Some(err);
                if !transient || attempt == max_attempts {
                    break;
                }
                std::thread::sleep(Duration::from_millis(delay_ms));
                delay_ms = (delay_ms * 2).min(MAX_BACKOFF_MS);
            }
        }
    }
    Err(last_err.unwrap_or_else(|| std::io::Error::other("retry_io: operation was not attempted")))
}

/// Build the diagnostic used when a locked file could not be replaced.
pub(crate) fn lock_message(
    action: &str,
    path: &Path,
    attempts: u32,
    err: &std::io::Error,
) -> String {
    format!(
        "could not {action} {} after {attempts} attempts — another process may hold a lock on it (on Windows, close editors/antivirus holding the file): {err}",
        path.display()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retries_transient_errors_then_succeeds() {
        let mut calls = 0;
        let result = retry_io(
            || {
                calls += 1;
                if calls <= 2 {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "locked",
                    ))
                } else {
                    Ok(calls)
                }
            },
            5,
        )
        .expect("should succeed on third attempt");
        assert_eq!(result, 3);
        assert_eq!(calls, 3);
    }

    #[test]
    fn gives_up_after_attempts() {
        let mut calls = 0;
        let err = retry_io::<(), _>(
            || {
                calls += 1;
                Err(std::io::Error::new(std::io::ErrorKind::WouldBlock, "busy"))
            },
            3,
        )
        .expect_err("should exhaust attempts");
        assert_eq!(calls, 3);
        assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock);
    }

    #[test]
    fn non_transient_errors_fail_immediately() {
        let mut calls = 0;
        let err = retry_io::<(), _>(
            || {
                calls += 1;
                Err(std::io::Error::new(std::io::ErrorKind::NotFound, "gone"))
            },
            5,
        )
        .expect_err("not found is not retried");
        assert_eq!(calls, 1);
        assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
    }

    #[test]
    fn lock_message_names_path_and_attempts() {
        let err = std::io::Error::new(std::io::ErrorKind::PermissionDenied, "denied");
        let msg = lock_message("replace", Path::new("C:/work/file.txt"), 5, &err);
        assert!(msg.contains("C:/work/file.txt"));
        assert!(msg.contains("after 5 attempts"));
        assert!(msg.contains("lock"));
    }
}
