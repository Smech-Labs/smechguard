//! Signal handling.
//!
//! Handlers do the only thing a handler is allowed to do: set an atomic flag.
//! The loop reads it. tallow did the same with a `bool`, which is technically
//! not async-signal-safe; `AtomicBool` costs nothing and is.

use std::sync::atomic::{AtomicBool, Ordering};

static EXITING: AtomicBool = AtomicBool::new(false);
static DUMP: AtomicBool = AtomicBool::new(false);

extern "C" fn on_terminate(_sig: libc::c_int) {
    EXITING.store(true, Ordering::Relaxed);
}

extern "C" fn on_dump(_sig: libc::c_int) {
    DUMP.store(true, Ordering::Relaxed);
}

fn install(sig: libc::c_int, handler: extern "C" fn(libc::c_int)) {
    // SAFETY: zeroed sigaction is a valid empty mask with no flags; `handler` is
    // an `extern "C"` fn with the right signature and lives for the program.
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = handler as libc::sighandler_t;
        libc::sigemptyset(&mut sa.sa_mask);
        libc::sigaction(sig, &sa, std::ptr::null_mut());
    }
}

/// SIGINT/SIGTERM ask the loop to tear down; SIGUSR1 asks it to dump state.
///
/// Deliberately no `SA_RESTART`: the point is for `sd_journal_wait` to be
/// interrupted so the loop notices the flag promptly rather than after its
/// whole timeout.
pub fn install_handlers() {
    install(libc::SIGINT, on_terminate);
    install(libc::SIGTERM, on_terminate);
    install(libc::SIGUSR1, on_dump);
}

pub fn exiting() -> bool {
    EXITING.load(Ordering::Relaxed)
}

/// Read and clear the dump request.
pub fn take_dump_request() -> bool {
    DUMP.swap(false, Ordering::Relaxed)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// SIGUSR1 dumps the tracking table. tallow had this too, but only behind
    /// `-DDEBUG=1`, so no shipped build ever responded to it.
    #[test]
    fn usr1_sets_and_clears_the_dump_flag() {
        install_handlers();
        assert!(!take_dump_request());

        // SAFETY: signalling our own process with a handler already installed.
        unsafe { libc::raise(libc::SIGUSR1) };

        assert!(take_dump_request(), "the handler should have set the flag");
        assert!(!take_dump_request(), "and taking it should clear it");
    }

    #[test]
    fn term_sets_the_exiting_flag() {
        install_handlers();
        // SAFETY: signalling our own process with a handler already installed.
        unsafe { libc::raise(libc::SIGTERM) };
        assert!(exiting());
    }
}
