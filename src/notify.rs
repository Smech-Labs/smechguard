//! sd_notify, without libsystemd's helper and without a crate.
//!
//! The protocol is a datagram of newline-separated `KEY=value` to the socket in
//! `$NOTIFY_SOCKET`. That is the whole thing, so linking `sd_notify` or pulling
//! a crate for it would both be more machinery than writing it.
//!
//! Being able to say `READY=1` is what lets the unit be `Type=notify`, so
//! `systemctl start flagger` blocks until the nft table genuinely exists rather
//! than returning the moment the process forked.

use std::io;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixDatagram};
use std::time::Duration;

/// Send one notification. Silently does nothing when not run under systemd.
fn send(message: &str) {
    let Some(path) = std::env::var_os("NOTIFY_SOCKET") else {
        return;
    };
    let path = match path.into_string() {
        Ok(p) => p,
        Err(_) => return,
    };

    // A leading '@' means the abstract namespace, where the name is not a
    // filesystem path at all.
    let addr = if let Some(name) = path.strip_prefix('@') {
        SocketAddr::from_abstract_name(name.as_bytes())
    } else {
        SocketAddr::from_pathname(&path)
    };
    let Ok(addr) = addr else { return };

    let Ok(sock) = UnixDatagram::unbound() else {
        return;
    };
    // Nothing to do if this fails: the daemon's job is unaffected by whether
    // the service manager heard us.
    let _ = sock.send_to_addr(message.as_bytes(), &addr);
}

pub fn ready() {
    send("READY=1");
}

pub fn watchdog() {
    send("WATCHDOG=1");
}

pub fn stopping() {
    send("STOPPING=1");
}

pub fn status(text: &str) {
    send(&format!("STATUS={text}"));
}

/// Half of `$WATCHDOG_USEC`, which is the interval systemd expects pings at.
///
/// Returns None when the unit has no watchdog configured, or when the variable
/// is present but names another process -- systemd sets `WATCHDOG_PID` when it
/// matters.
pub fn watchdog_interval() -> Option<Duration> {
    if let Ok(pid) = std::env::var("WATCHDOG_PID") {
        if pid.parse::<u32>().ok() != Some(std::process::id()) {
            return None;
        }
    }
    let usec: u64 = std::env::var("WATCHDOG_USEC").ok()?.parse().ok()?;
    if usec == 0 {
        return None;
    }
    Some(Duration::from_micros(usec / 2))
}

/// Best-effort log line at a journal priority.
///
/// journald reads a leading `<N>` off stderr and files the line at that
/// priority, so the daemon gets real log levels without a logging crate.
/// tallow's `fprintf(stderr, ...)` landed everything at `err`.
pub fn log(level: Level, args: std::fmt::Arguments<'_>) {
    use io::Write;
    let mut err = io::stderr().lock();
    let _ = writeln!(err, "<{}>{args}", level as u8);
}

#[derive(Debug, Clone, Copy)]
#[repr(u8)]
pub enum Level {
    Err = 3,
    Warning = 4,
    Notice = 5,
    Info = 6,
}

macro_rules! logerr {
    ($($arg:tt)*) => { $crate::notify::log($crate::notify::Level::Err, format_args!($($arg)*)) };
}
macro_rules! logwarn {
    ($($arg:tt)*) => { $crate::notify::log($crate::notify::Level::Warning, format_args!($($arg)*)) };
}
macro_rules! lognotice {
    ($($arg:tt)*) => { $crate::notify::log($crate::notify::Level::Notice, format_args!($($arg)*)) };
}
macro_rules! loginfo {
    ($($arg:tt)*) => { $crate::notify::log($crate::notify::Level::Info, format_args!($($arg)*)) };
}

pub(crate) use {logerr, loginfo, lognotice, logwarn};

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    // Both watchdog tests write WATCHDOG_USEC and WATCHDOG_PID.
    static WATCHDOG_ENV: Mutex<()> = Mutex::new(());

    /// Every entry point must be a no-op outside systemd rather than a panic or
    /// a stray socket error.
    #[test]
    fn notifications_without_a_socket_are_harmless() {
        // SAFETY: single-threaded test, and the variable is process-local.
        unsafe { std::env::remove_var("NOTIFY_SOCKET") };
        ready();
        watchdog();
        stopping();
        status("test");
    }

    #[test]
    fn a_bogus_socket_path_does_not_panic() {
        unsafe { std::env::set_var("NOTIFY_SOCKET", "/nonexistent/flagger-notify") };
        ready();
        unsafe { std::env::remove_var("NOTIFY_SOCKET") };
    }

    #[test]
    fn watchdog_interval_is_half_the_advertised_period() {
        let _env = WATCHDOG_ENV.lock().unwrap_or_else(|e| e.into_inner());
        unsafe {
            std::env::set_var("WATCHDOG_USEC", "30000000");
            std::env::remove_var("WATCHDOG_PID");
        }
        assert_eq!(watchdog_interval(), Some(Duration::from_secs(15)));

        unsafe { std::env::set_var("WATCHDOG_USEC", "0") };
        assert_eq!(watchdog_interval(), None);

        unsafe { std::env::remove_var("WATCHDOG_USEC") };
        assert_eq!(watchdog_interval(), None);
    }

    /// systemd sets WATCHDOG_PID when the variables are meant for a specific
    /// process; inheriting them into a child must not start a phantom watchdog.
    #[test]
    fn watchdog_ignores_a_pid_that_is_not_ours() {
        let _env = WATCHDOG_ENV.lock().unwrap_or_else(|e| e.into_inner());
        unsafe {
            std::env::set_var("WATCHDOG_USEC", "30000000");
            std::env::set_var("WATCHDOG_PID", "1");
        }
        assert_eq!(watchdog_interval(), None);

        unsafe { std::env::set_var("WATCHDOG_PID", std::process::id().to_string()) };
        assert_eq!(watchdog_interval(), Some(Duration::from_secs(15)));

        unsafe {
            std::env::remove_var("WATCHDOG_USEC");
            std::env::remove_var("WATCHDOG_PID");
        }
    }
}
