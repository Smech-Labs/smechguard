//! flagger tails the systemd journal, matches messages against rules, scores
//! the source address, and hands repeat offenders to a firewall set.
//!
//! It is not a security application: it reduces log clutter and wasted resources
//! at the cost of denying access to potentially valid users. It does not stop a
//! password guess that succeeds. See README.md.

// allow and duration are consumed by config.rs and tracker.rs as those land;
// until then only their own tests exercise them. Drop the attributes then.
#[allow(dead_code)]
mod allow;
mod args;
#[allow(dead_code)]
mod duration;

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
        Mode::Check => unimplemented!("--check lands with config.rs"),
        Mode::Test(_) => unimplemented!("--test lands with rules.rs"),
        Mode::Run => unimplemented!("the daemon lands with journal/ and main loop"),
    }
}
