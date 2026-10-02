//! Firewall backends.
//!
//! nft is the only one implemented. tallow carried three (nft, firewall-cmd,
//! iptables) and probed them in order, but firewalld has used the nftables
//! backend by default for years, so on a modern host the other two are paths
//! that mostly do not get taken. The `Backend` trait stays because the retry
//! wrapper and the tests both need a seam, not because a second impl is pending.
//!
//! Everything is an argv exec -- never a shell. tallow used `run_cmd()` for
//! blocks but `system()` for setup and teardown, which is why `nft_setup()` in
//! tallow.c is full of `\\;` escapes.

pub mod nft;

use std::error::Error as StdError;
use std::fmt;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

#[derive(Debug)]
pub enum Error {
    /// The binary could not be executed at all.
    Spawn { bin: PathBuf, source: io::Error },
    /// It ran and failed. tallow reported only the exit code; the stderr is
    /// almost always the thing that tells you why.
    Status { bin: PathBuf, args: String, code: Option<i32>, stderr: String },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Spawn { bin, source } => write!(f, "{}: {source}", bin.display()),
            Error::Status { bin, args, code, stderr } => {
                let code = match code {
                    Some(c) => c.to_string(),
                    None => "signal".to_string(),
                };
                write!(f, "{} {args}: exit {code}", bin.display())?;
                if !stderr.trim().is_empty() {
                    write!(f, ": {}", stderr.trim())?;
                }
                Ok(())
            }
        }
    }
}

impl StdError for Error {}

pub type Result<T> = std::result::Result<T, Error>;

/// How a backend actually runs a command.
///
/// The seam that makes a backend testable: `Recorder` collects invocations
/// instead of executing them, so the exact nft command line is asserted in
/// `cargo test` without root, without nft installed, and without touching the
/// host's firewall.
pub trait Runner {
    fn run(&mut self, bin: &Path, args: &[&str], stdin: Option<&str>) -> Result<()>;
}

/// The real one.
pub struct Exec;

impl Runner for Exec {
    fn run(&mut self, bin: &Path, args: &[&str], stdin: Option<&str>) -> Result<()> {
        let mut cmd = Command::new(bin);
        cmd.args(args)
            .stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() })
            .stdout(Stdio::null())
            .stderr(Stdio::piped());

        let mut child = cmd
            .spawn()
            .map_err(|source| Error::Spawn { bin: bin.to_path_buf(), source })?;

        // EPIPE means the child exited early; its stderr says why, and it must be reaped.
        let mut write_err = None;
        if let Some(text) = stdin {
            use std::io::Write;
            let mut pipe = child.stdin.take().expect("stdin was piped");
            write_err = pipe.write_all(text.as_bytes()).err();
            // Dropping the handle closes the pipe; nft waits for EOF.
        }

        let out = child
            .wait_with_output()
            .map_err(|source| Error::Spawn { bin: bin.to_path_buf(), source })?;

        if out.status.success() {
            return match write_err {
                None => Ok(()),
                Some(source) => Err(Error::Spawn { bin: bin.to_path_buf(), source }),
            };
        }
        Err(Error::Status {
            bin: bin.to_path_buf(),
            args: args.join(" "),
            code: out.status.code(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        })
    }
}

pub trait Backend {
    fn name(&self) -> &'static str;

    /// Is this backend usable on this host?
    fn probe(&mut self) -> bool;

    /// Create the table, sets and rules.
    fn setup(&mut self) -> Result<()>;

    /// Remove them again.
    fn teardown(&mut self) -> Result<()>;

    /// Ban one address for `ttl`.
    ///
    /// One method, not tallow's `block`/`block6` pair: `IpAddr` already carries
    /// the family, so the split belongs inside the impl.
    fn block(&mut self, ip: IpAddr, ttl: Duration) -> Result<()>;

    /// False when setup and teardown are no-ops because the admin owns the ruleset.
    fn manages_rules(&self) -> bool {
        true
    }
}

/// Retry a failed block by rebuilding the ruleset, as `block.c:block()` does.
///
/// This is what recovers from someone flushing the table out from under the
/// daemon -- a `firewall-cmd --reload` or a hand-run `nft flush ruleset`. After
/// `TRIES` rounds it gives up and the caller exits, because a backend that
/// cannot block is a daemon that is lying about what it is doing.
pub const TRIES: u32 = 3;

pub fn block_with_retry<B: Backend>(b: &mut B, ip: IpAddr, ttl: Duration) -> Result<()> {
    let mut last = match b.block(ip, ttl) {
        Ok(()) => return Ok(()),
        Err(e) => e,
    };

    for _ in 0..TRIES {
        let action = if b.manages_rules() { "re-initializing" } else { "retrying" };
        eprintln!("<4>flagger: backend {} failed, {action}: {last}", b.name());
        b.teardown()?;
        b.setup()?;
        match b.block(ip, ttl) {
            Ok(()) => return Ok(()),
            Err(e) => last = e,
        }
    }
    Err(last)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(bin: &str, args: &[&str], stdin: Option<&str>) -> Result<()> {
        Exec.run(Path::new(bin), args, stdin)
    }

    #[test]
    fn a_zero_exit_is_ok() {
        run("/bin/sh", &["-c", "exit 0"], None).expect("sh -c 'exit 0'");
    }

    #[test]
    fn stdin_reaches_the_child() {
        run("/bin/sh", &["-c", "test \"$(cat)\" = hello"], Some("hello")).expect("stdin piped");
    }

    #[test]
    fn a_nonzero_exit_carries_code_and_stderr() {
        let e = run("/bin/sh", &["-c", "cat >/dev/null; echo boom >&2; exit 3"], Some("x"))
            .unwrap_err();
        match &e {
            Error::Status { code, stderr, args, .. } => {
                assert_eq!(*code, Some(3));
                assert_eq!(stderr.trim(), "boom");
                assert!(args.starts_with("-c "), "{args}");
            }
            other => panic!("expected Status, got {other:?}"),
        }
        let shown = e.to_string();
        assert!(shown.starts_with("/bin/sh -c "), "{shown}");
        assert!(shown.ends_with(": exit 3: boom"), "{shown}");
    }

    #[test]
    fn a_silent_failure_shows_no_trailing_stderr() {
        let e = run("/bin/sh", &["-c", "exit 1"], None).unwrap_err();
        assert!(e.to_string().ends_with(": exit 1"), "{e}");
    }

    #[test]
    fn death_by_signal_is_shown_as_signal() {
        let e = run("/bin/sh", &["-c", "kill -9 $$"], None).unwrap_err();
        assert!(matches!(e, Error::Status { code: None, .. }), "{e:?}");
        assert!(e.to_string().contains("exit signal"), "{e}");
    }

    #[test]
    fn a_missing_binary_is_a_spawn_error() {
        let e = run("/nonexistent/flagger-no-such-bin", &[], None).unwrap_err();
        assert!(matches!(e, Error::Spawn { .. }), "{e:?}");
        assert!(e.to_string().starts_with("/nonexistent/flagger-no-such-bin: "), "{e}");
    }

    #[test]
    fn a_child_that_ignores_its_stdin_reports_its_own_failure() {
        let big = "x".repeat(4 << 20);
        let e = run("/bin/sh", &["-c", "echo boom >&2; exit 3"], Some(&big)).unwrap_err();
        match e {
            Error::Status { code, stderr, .. } => {
                assert_eq!(code, Some(3));
                assert_eq!(stderr.trim(), "boom");
            }
            other => panic!("expected Status, got {other:?}"),
        }
    }

    #[test]
    fn an_unread_stdin_on_success_is_still_an_error() {
        let big = "x".repeat(4 << 20);
        let e = run("/bin/sh", &["-c", "exit 0"], Some(&big)).unwrap_err();
        assert!(matches!(e, Error::Spawn { .. }), "{e:?}");
    }
}

#[cfg(test)]
pub mod testing {
    use super::*;

    /// A `Runner` that records instead of executing.
    #[derive(Default)]
    pub struct Recorder {
        pub calls: Vec<Call>,
        /// Commands whose first argument matches one of these fail once each.
        pub fail_next: Vec<String>,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Call {
        pub bin: PathBuf,
        pub args: Vec<String>,
        pub stdin: Option<String>,
    }

    impl Recorder {
        pub fn args_of(&self, i: usize) -> String {
            self.calls[i].args.join(" ")
        }

        /// The stdin of the i-th call, which for `nft -f -` is the batch script.
        pub fn stdin_of(&self, i: usize) -> &str {
            self.calls[i].stdin.as_deref().unwrap_or("")
        }
    }

    impl Runner for Recorder {
        fn run(&mut self, bin: &Path, args: &[&str], stdin: Option<&str>) -> Result<()> {
            self.calls.push(Call {
                bin: bin.to_path_buf(),
                args: args.iter().map(|s| s.to_string()).collect(),
                stdin: stdin.map(|s| s.to_string()),
            });

            if let Some(first) = args.first() {
                if let Some(pos) = self.fail_next.iter().position(|f| f == first) {
                    self.fail_next.remove(pos);
                    return Err(Error::Status {
                        bin: bin.to_path_buf(),
                        args: args.join(" "),
                        code: Some(1),
                        stderr: "injected failure".to_string(),
                    });
                }
            }
            Ok(())
        }
    }
}
