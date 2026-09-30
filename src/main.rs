//! flagger tails the systemd journal, matches messages against rules, scores
//! the source address, and hands repeat offenders to a firewall set.
//!
//! It is not a security application: it reduces log clutter and wasted resources
//! at the cost of denying access to potentially valid users. It does not stop a
//! password guess that succeeds. See README.md.

mod allow;
mod atomic;
mod args;
mod backend;
mod config;
mod daemon;
mod duration;
mod journal;
mod notify;
mod rules;
mod signals;
mod state;
mod tracker;

use std::process::ExitCode;

use args::{Args, Mode};

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(e) => {
            eprintln!("flagger: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<ExitCode, Box<dyn std::error::Error>> {
    let args = Args::parse()?;

    match args.mode {
        Mode::Help => {
            print!("{}", args::USAGE);
            Ok(ExitCode::SUCCESS)
        }
        Mode::Version => {
            println!("flagger {VERSION}");
            Ok(ExitCode::SUCCESS)
        }
        Mode::Check => {
            let cfg = config::Config::load(&args.config, args.config_explicit)?;
            if let Some(w) = cfg.warning() {
                eprintln!("flagger: warning: {w}");
            }
            let rs = rules::RuleSet::load(&args.rules_dirs, args.rules_dirs_explicit)?;
            print!("{}", cfg.summary());
            print!("{}", rs.summary());
            if rs.is_empty() {
                eprintln!("flagger: warning: no rules loaded; the daemon would ban nothing");
                return Ok(ExitCode::FAILURE);
            }
            Ok(ExitCode::SUCCESS)
        }
        Mode::Test(line) => {
            let rs = rules::RuleSet::load(&args.rules_dirs, args.rules_dirs_explicit)?;
            Ok(test_line(&rs, &line))
        }
        Mode::Run => {
            let cfg = config::Config::load(&args.config, args.config_explicit)?;
            if let Some(w) = cfg.warning() {
                notify::logwarn!("flagger: {w}");
            }
            let rules = rules::RuleSet::load(&args.rules_dirs, args.rules_dirs_explicit)?;
            if rules.is_empty() {
                // An empty filter set would match the entire journal, and a
                // daemon with no rules bans nothing anyway.
                return Err("no rules loaded; nothing to match against".into());
            }

            signals::install_handlers();

            let ipv6 = cfg.ipv6.resolve();
            if !ipv6 {
                notify::logwarn!("ipv6 disabled: v6 addresses are scored but not blocked");
            }
            let nft = backend::nft::Nft::new(backend::Exec, &cfg, ipv6);

            if let Err(e) = daemon::Daemon::new(cfg, rules, nft, args.dry_run).run() {
                notify::logerr!("flagger: {e}");
                return Ok(ExitCode::FAILURE);
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

/// `--test`: report every rule that fires on one line, and what it extracts.
///
/// The one thing tallow could not do. Its only way to find out whether a new
/// pattern worked was to restart the daemon and wait for real traffic -- and a
/// pattern that failed to compile called exit(EXIT_FAILURE) at startup, taking
/// the firewall rules down with it.
fn test_line(rs: &rules::RuleSet, line: &str) -> ExitCode {
    let hits = rs.test(line);

    for h in &hits {
        let ban = match h.rule.ban {
            Some(d) => format!("ban {:<5}", duration::format(d)),
            None => "         ".to_string(),
        };
        let ip = match h.ip {
            Some(ip) => format!("ip {ip}"),
            None => "no address extracted".to_string(),
        };
        println!(
            "{}:{:<3} score {:<5} {ban} {ip}",
            h.group.name, h.rule.index, h.rule.score
        );
        // The pattern as written, so a rule that fired unexpectedly names itself
        // rather than leaving you to count [[rule]] blocks in the file.
        println!("    {}", h.rule.source_text);
    }

    println!(
        "{} of {} rule{} matched",
        hits.len(),
        rs.rule_count(),
        if rs.rule_count() == 1 { "" } else { "s" }
    );

    // Three outcomes, so a rule test suite can tell them apart: nothing matched
    // (1) is an ordinary answer about a line, but a rule that matched and then
    // captured a non-address (2) is a bug in that rule.
    if hits.iter().any(|h| h.ip.is_none()) {
        ExitCode::from(2)
    } else if hits.is_empty() {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}
