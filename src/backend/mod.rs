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

        if let Some(text) = stdin {
            use std::io::Write;
            let mut pipe = child.stdin.take().expect("stdin was piped");
            pipe.write_all(text.as_bytes())
                .map_err(|source| Error::Spawn { bin: bin.to_path_buf(), source })?;
            // Dropping the handle closes the pipe; nft waits for EOF.
        }

        let out = child
            .wait_with_output()
            .map_err(|source| Error::Spawn { bin: bin.to_path_buf(), source })?;

        if out.status.success() {
            return Ok(());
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
        eprintln!("<4>flagger: backend {} failed, re-initializing: {last}", b.name());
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
