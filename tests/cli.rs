//! The real binary's exit codes and output; no root, journal or firewall needed.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const SSHD_LINE: &str = "Invalid user admin from 192.0.2.10 port 55232";

fn shipped_rules() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("rules.d")
}

fn scratch(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("flagger-cli-{tag}-{}", std::process::id()));
    std::fs::remove_dir_all(&d).ok();
    std::fs::create_dir_all(&d).expect("scratch dir");
    d
}

/// A config file in `dir`, so the host's /etc/flagger never leaks in.
fn config(dir: &Path, text: &str) -> PathBuf {
    let p = dir.join("flagger.toml");
    std::fs::write(&p, text).expect("write config");
    p
}

fn flagger(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_flagger"))
        .args(args)
        .env_remove("NOTIFY_SOCKET")
        .output()
        .expect("run flagger")
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn test_line(rules: &Path, line: &str) -> Output {
    flagger(&["--test", line, "--rules-dir", rules.to_str().unwrap()])
}

#[test]
fn version_prints_the_crate_version() {
    let o = flagger(&["--version"]);
    assert_eq!(o.status.code(), Some(0));
    assert_eq!(stdout(&o), format!("flagger {}\n", env!("CARGO_PKG_VERSION")));
}

#[test]
fn help_prints_usage() {
    let o = flagger(&["--help"]);
    assert_eq!(o.status.code(), Some(0));
    assert!(stdout(&o).contains("USAGE:"), "{}", stdout(&o));
    assert!(stdout(&o).contains("--test LINE"));
}

#[test]
fn an_unknown_option_fails() {
    let o = flagger(&["--no-such-option"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).starts_with("flagger: "), "{}", stderr(&o));
}

#[test]
fn check_passes_on_the_shipped_rules() {
    let dir = scratch("check-ok");
    let cfg = config(&dir, "");
    let o = flagger(&[
        "--check",
        "--config",
        cfg.to_str().unwrap(),
        "--rules-dir",
        shipped_rules().to_str().unwrap(),
    ]);
    let out = stdout(&o);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    assert!(out.starts_with("config: "), "{out}");
    assert!(out.contains("rules: 3 files, "), "{out}");
    assert!(out.contains("sshd.toml"), "{out}");
    assert_eq!(stderr(&o), "");
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn check_fails_with_no_rules_and_warns_without_a_priority_prefix() {
    let dir = scratch("check-empty");
    let cfg = config(&dir, "allow = []\n");
    let rules = dir.join("rules.d");
    std::fs::create_dir(&rules).unwrap();
    let o = flagger(&[
        "--check",
        "--config",
        cfg.to_str().unwrap(),
        "--rules-dir",
        rules.to_str().unwrap(),
    ]);
    assert_eq!(o.status.code(), Some(1));
    let err = stderr(&o);
    assert!(err.contains("flagger: warning: allow list is empty"), "{err}");
    assert!(err.contains("flagger: warning: no rules loaded"), "{err}");
    assert!(err.lines().all(|l| !l.starts_with('<')), "{err}");
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn check_fails_on_a_missing_explicit_config() {
    let dir = scratch("check-missing");
    let missing = dir.join("absent.toml");
    let o = flagger(&["--check", "--config", missing.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).contains("absent.toml"), "{}", stderr(&o));
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn test_exits_zero_on_a_match_with_an_address() {
    let o = test_line(&shipped_rules(), SSHD_LINE);
    assert_eq!(o.status.code(), Some(0));
    let out = stdout(&o);
    assert!(out.starts_with("sshd.toml:"), "{out}");
    assert!(out.contains("ip 192.0.2.10"), "{out}");
    assert!(out.contains("Invalid user .* from %ip%"), "the pattern is named: {out}");
    assert!(out.ends_with(" rules matched\n"), "{out}");
    assert!(out.lines().last().unwrap().starts_with("1 of "), "{out}");
}

#[test]
fn test_exits_one_when_nothing_matches() {
    let o = test_line(&shipped_rules(), "nothing to see here");
    assert_eq!(o.status.code(), Some(1));
    assert!(stdout(&o).starts_with("0 of "), "{}", stdout(&o));
}

#[test]
fn test_exits_two_when_a_rule_captures_a_non_address() {
    let dir = scratch("test-nonaddr");
    std::fs::write(
        dir.join("bad.toml"),
        "[source]\nidentifier = \"x\"\n\n[[rule]]\nscore = 0.5\nregex = 'user (\\S+)'\n",
    )
    .unwrap();
    let o = test_line(&dir, "user admin");
    assert_eq!(o.status.code(), Some(2));
    let out = stdout(&o);
    assert!(out.contains("no address extracted"), "{out}");
    assert!(out.ends_with("1 of 1 rule matched\n"), "{out}");
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn run_refuses_to_start_with_no_rules() {
    let dir = scratch("run-empty");
    let cfg = config(&dir, "");
    let rules = dir.join("rules.d");
    std::fs::create_dir(&rules).unwrap();
    let o = flagger(&[
        "--dry-run",
        "--config",
        cfg.to_str().unwrap(),
        "--rules-dir",
        rules.to_str().unwrap(),
    ]);
    assert_eq!(o.status.code(), Some(1));
    assert_eq!(stderr(&o), "flagger: no rules loaded; nothing to match against\n");
    std::fs::remove_dir_all(&dir).ok();
}
