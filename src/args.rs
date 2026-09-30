//! Command-line parsing.
//!
//! tallow had no arguments at all: the daemon read `/etc/tallow.conf` and that
//! was the entire interface. The two additions that justify a parser here are
//! `--check` and `--test`, which validate configuration and exercise rules
//! without root, without a journal and without a firewall -- see `--test` in
//! flagger(8).

use std::path::PathBuf;

use lexopt::prelude::*;

pub const USAGE: &str = "\
flagger scores journal messages and bans repeat offenders

USAGE:
    flagger [--config PATH] [--rules-dir DIR]... [--dry-run]
    flagger --check   [--config PATH] [--rules-dir DIR]...
    flagger --test LINE [--rules-dir DIR]...

MODES:
    (default)   Run the daemon: tail the journal, score, ban.
    --check     Parse the config and every rule file, report, exit. Needs no
                privileges.
    --test LINE Report which rules match LINE and what address they extract.
                Needs no privileges. Exits 0 if a rule matched and yielded an
                address, 1 if nothing matched, 2 if a rule matched but its
                pattern captured something that is not an address.

OPTIONS:
    --config PATH     Config file (default /etc/flagger/flagger.toml).
    --rules-dir DIR   Rule directory; repeatable, later wins on basename
                      collision. Default /usr/share/flagger/rules.d then
                      /etc/flagger/rules.d.
    --dry-run         Score and log decisions, never touch the firewall.
    -V, --version     Print version and exit.
    -h, --help        Show this help.
";

pub const DEFAULT_CONFIG: &str = "/etc/flagger/flagger.toml";
pub const DEFAULT_RULES_DIRS: [&str; 2] =
    ["/usr/share/flagger/rules.d", "/etc/flagger/rules.d"];

#[derive(Debug, PartialEq, Eq)]
pub enum Mode {
    Run,
    Check,
    Test(String),
    Help,
    Version,
}

#[derive(Debug)]
pub struct Args {
    pub mode: Mode,
    pub config: PathBuf,
    /// True when `--config` named it. An absent default config is fine; an
    /// absent one the admin asked for by name is an error.
    pub config_explicit: bool,
    /// Searched in order; a basename in a later directory replaces the same
    /// basename from an earlier one, so /etc overrides /usr/share.
    pub rules_dirs: Vec<PathBuf>,
    /// True when `--rules-dir` named them, in which case a missing one is an
    /// error rather than a directory that simply has not been created yet.
    pub rules_dirs_explicit: bool,
    pub dry_run: bool,
}

impl Args {
    pub fn parse() -> Result<Args, lexopt::Error> {
        Args::from(std::env::args_os().skip(1))
    }

    pub fn from<I>(argv: I) -> Result<Args, lexopt::Error>
    where
        I: IntoIterator,
        I::Item: Into<std::ffi::OsString>,
    {
        let mut mode = Mode::Run;
        let mut config = None;
        let mut rules_dirs = Vec::new();
        let mut dry_run = false;

        // from_args, not from_iter: the latter treats the first element as the
        // program name and drops it.
        let mut parser = lexopt::Parser::from_args(argv);
        while let Some(arg) = parser.next()? {
            match arg {
                Long("check") => mode = Mode::Check,
                Long("test") => mode = Mode::Test(parser.value()?.string()?),
                Long("config") => config = Some(parser.value()?.into()),
                Long("rules-dir") => rules_dirs.push(parser.value()?.into()),
                Long("dry-run") => dry_run = true,
                Short('V') | Long("version") => mode = Mode::Version,
                Short('h') | Long("help") => mode = Mode::Help,
                _ => return Err(arg.unexpected()),
            }
        }

        let rules_dirs_explicit = !rules_dirs.is_empty();
        if rules_dirs.is_empty() {
            rules_dirs = DEFAULT_RULES_DIRS.iter().map(PathBuf::from).collect();
        }

        Ok(Args {
            mode,
            config_explicit: config.is_some(),
            rules_dirs_explicit,
            config: config.unwrap_or_else(|| PathBuf::from(DEFAULT_CONFIG)),
            rules_dirs,
            dry_run,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(argv: &[&str]) -> Args {
        Args::from(argv.iter().copied()).expect("parse")
    }

    #[test]
    fn defaults() {
        let a = parse(&[]);
        assert_eq!(a.mode, Mode::Run);
        assert_eq!(a.config, PathBuf::from(DEFAULT_CONFIG));
        assert_eq!(a.rules_dirs.len(), 2);
        assert!(!a.dry_run);
    }

    #[test]
    fn explicit_rules_dirs_replace_defaults() {
        let a = parse(&["--rules-dir", "/a", "--rules-dir", "/b"]);
        assert_eq!(a.rules_dirs, vec![PathBuf::from("/a"), PathBuf::from("/b")]);
    }

    #[test]
    fn test_mode_takes_the_line() {
        let a = parse(&["--test", "Invalid user root from 192.0.2.1"]);
        assert_eq!(a.mode, Mode::Test("Invalid user root from 192.0.2.1".into()));
    }

    /// A log line starting with `-` must not be mistaken for a flag.
    #[test]
    fn test_mode_accepts_a_leading_dash() {
        let a = parse(&["--test", "-- broken pipe from 192.0.2.1"]);
        assert_eq!(a.mode, Mode::Test("-- broken pipe from 192.0.2.1".into()));
    }

    #[test]
    fn unknown_flag_is_an_error() {
        assert!(Args::from(["--nope"]).is_err());
    }

    #[test]
    fn a_flag_missing_its_value_is_an_error() {
        for flag in ["--test", "--config", "--rules-dir"] {
            assert!(Args::from([flag]).is_err(), "{flag}");
        }
    }

    #[test]
    fn check_config_and_dry_run_are_recorded() {
        let a = parse(&["--check", "--config", "/x.toml", "--dry-run"]);
        assert_eq!(a.mode, Mode::Check);
        assert_eq!(a.config, PathBuf::from("/x.toml"));
        assert!(a.config_explicit);
        assert!(a.dry_run);
        assert!(!a.rules_dirs_explicit);
        assert!(!parse(&[]).config_explicit);
    }

    #[test]
    fn short_flags() {
        assert_eq!(parse(&["-V"]).mode, Mode::Version);
        assert_eq!(parse(&["-h"]).mode, Mode::Help);
    }
}
