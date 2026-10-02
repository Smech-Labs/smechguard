//! The nft backend.
//!
//! Table `inet flagger`, one chain, one timeout set per family, one drop rule
//! each. Everything an admin needs to reproduce by hand is in flagger.toml(5),
//! and the batch below is what the daemon actually sends.

use std::fmt::Write as _;
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;

use super::{Backend, Result, Runner};
use crate::config::Config;
use crate::duration;

pub const TABLE: &str = "flagger";
pub const CHAIN: &str = "input";
pub const SET_V4: &str = "v4";
pub const SET_V6: &str = "v6";

pub struct Nft<R: Runner> {
    /// pub(crate) so integration-level tests can assert the exact command line.
    pub(crate) runner: R,
    bin: PathBuf,
    /// Default set timeout; per-element timeouts override it per ban.
    expires: Duration,
    ipv6: bool,
    /// False when the admin manages the ruleset, tallow's `nocreate`.
    manage: bool,
    warned_v6: bool,
}

impl<R: Runner> Nft<R> {
    pub fn new(runner: R, cfg: &Config, ipv6: bool) -> Nft<R> {
        Nft {
            runner,
            bin: cfg.paths.nft.clone(),
            expires: cfg.expires,
            ipv6,
            manage: cfg.manage_rules,
            warned_v6: false,
        }
    }

    /// The whole ruleset as one batch for `nft -f -`.
    ///
    /// Three properties tallow's five separate `system()` calls did not have.
    /// It is atomic -- nft applies a batch as a transaction, so a half-built
    /// ruleset is not a state flagger can be left in. It involves no shell, so
    /// the `\\;` escaping in `nft_setup()` is simply gone. And it is idempotent:
    /// `flush chain` before the two `add rule` lines means a restart does not
    /// stack a second copy of the drop rules, which tallow's plain `add rule`
    /// did every time it came back up.
    ///
    /// The sets are deliberately *not* flushed. Their elements are the live
    /// bans, and they carry their own timeouts, so an unclean restart leaves
    /// existing bans in force.
    pub fn batch(&self) -> String {
        let timeout = duration::secs(self.expires);
        let mut s = String::new();

        let _ = writeln!(s, "add table inet {TABLE}");
        let _ = writeln!(
            s,
            "add set inet {TABLE} {SET_V4} {{ type ipv4_addr; flags timeout; timeout {timeout}s; }}"
        );
        if self.ipv6 {
            let _ = writeln!(
                s,
                "add set inet {TABLE} {SET_V6} {{ type ipv6_addr; flags timeout; timeout {timeout}s; }}"
            );
        }
        let _ = writeln!(
            s,
            "add chain inet {TABLE} {CHAIN} {{ type filter hook input priority filter; policy accept; }}"
        );
        let _ = writeln!(s, "flush chain inet {TABLE} {CHAIN}");
        let _ = writeln!(s, "add rule inet {TABLE} {CHAIN} ip saddr @{SET_V4} drop");
        if self.ipv6 {
            let _ = writeln!(s, "add rule inet {TABLE} {CHAIN} ip6 saddr @{SET_V6} drop");
        }
        s
    }
}

impl<R: Runner> Backend for Nft<R> {
    fn name(&self) -> &'static str {
        "nft"
    }

    fn probe(&mut self) -> bool {
        self.runner.run(&self.bin, &["list", "tables"], None).is_ok()
    }

    fn setup(&mut self) -> Result<()> {
        if !self.manage {
            return Ok(());
        }
        let batch = self.batch();
        self.runner.run(&self.bin, &["-f", "-"], Some(&batch))
    }

    fn teardown(&mut self) -> Result<()> {
        if !self.manage {
            return Ok(());
        }
        self.runner
            .run(&self.bin, &["delete", "table", "inet", TABLE], None)
    }

    fn manages_rules(&self) -> bool {
        self.manage
    }

    fn block(&mut self, ip: IpAddr, ttl: Duration) -> Result<()> {
        let set = match ip {
            IpAddr::V4(_) => SET_V4,
            IpAddr::V6(_) => {
                if !self.ipv6 {
                    // tallow returned silently here, every time. Say it once.
                    if !self.warned_v6 {
                        self.warned_v6 = true;
                        eprintln!(
                            "<4>flagger: ipv6 is disabled; v6 addresses are scored but not blocked"
                        );
                    }
                    return Ok(());
                }
                SET_V6
            }
        };

        let addr = ip.to_string();
        // "timeout 0s" would be read as no per-element timeout: a ban that never ends.
        let timeout = format!("{}s", duration::secs(ttl).max(1));
        self.runner.run(
            &self.bin,
            &[
                "add", "element", "inet", TABLE, set, "{", &addr, "timeout", &timeout, "}",
            ],
            None,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::testing::Recorder;
    use crate::backend::{block_with_retry, Error};

    fn cfg() -> Config {
        Config::default()
    }

    fn nft(ipv6: bool) -> Nft<Recorder> {
        Nft::new(Recorder::default(), &cfg(), ipv6)
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().expect(s)
    }

    // --- the batch ----------------------------------------------------------

    #[test]
    fn batch_creates_table_sets_chain_and_rules() {
        let b = nft(true).batch();
        assert!(b.contains("add table inet flagger"), "{b}");
        assert!(b.contains("add set inet flagger v4 { type ipv4_addr; flags timeout;"), "{b}");
        assert!(b.contains("add set inet flagger v6 { type ipv6_addr; flags timeout;"), "{b}");
        assert!(b.contains("type filter hook input priority filter; policy accept;"), "{b}");
        assert!(b.contains("add rule inet flagger input ip saddr @v4 drop"), "{b}");
        assert!(b.contains("add rule inet flagger input ip6 saddr @v6 drop"), "{b}");
    }

    /// No shell is involved, so none of tallow's `\;` escaping should survive.
    #[test]
    fn batch_has_no_shell_escaping() {
        let b = nft(true).batch();
        assert!(!b.contains(r"\;"), "{b}");
        assert!(!b.contains(r"\{"), "{b}");
    }

    #[test]
    fn batch_omits_v6_when_disabled() {
        let b = nft(false).batch();
        assert!(!b.contains("ipv6_addr"), "{b}");
        assert!(!b.contains("ip6 saddr"), "{b}");
        assert!(b.contains("ip saddr @v4 drop"), "{b}");
    }

    /// tallow's setup used plain `add rule`, so every restart stacked another
    /// copy of the drop rules onto the chain.
    #[test]
    fn batch_flushes_the_chain_before_adding_rules() {
        let b = nft(true).batch();
        let flush = b.find("flush chain").expect("chain must be flushed");
        let rule = b.find("add rule").expect("rules must be added");
        assert!(flush < rule, "flush must precede the rules:\n{b}");
    }

    /// The sets hold the live bans and carry their own timeouts, so an unclean
    /// restart must not drop them.
    #[test]
    fn batch_never_flushes_the_sets() {
        let b = nft(true).batch();
        assert!(!b.contains("flush set"), "{b}");
        assert!(!b.contains("delete set"), "{b}");
    }

    #[test]
    fn set_timeout_follows_expires() {
        let mut c = cfg();
        c.expires = Duration::from_secs(1800);
        let b = Nft::new(Recorder::default(), &c, true).batch();
        assert!(b.contains("timeout 1800s"), "{b}");
    }

    // --- commands -----------------------------------------------------------

    #[test]
    fn setup_sends_one_batch_on_stdin() {
        let mut n = nft(true);
        n.setup().expect("setup");
        assert_eq!(n.runner.calls.len(), 1, "one process, not five");
        assert_eq!(n.runner.args_of(0), "-f -");
        assert!(n.runner.stdin_of(0).contains("add table inet flagger"));
    }

    #[test]
    fn teardown_is_one_command() {
        let mut n = nft(true);
        n.teardown().expect("teardown");
        assert_eq!(n.runner.args_of(0), "delete table inet flagger");
    }

    #[test]
    fn block_v4_names_the_v4_set_and_its_own_timeout() {
        let mut n = nft(true);
        n.block(ip("192.0.2.1"), Duration::from_secs(7200)).expect("block");
        assert_eq!(
            n.runner.args_of(0),
            "add element inet flagger v4 { 192.0.2.1 timeout 7200s }"
        );
    }

    #[test]
    fn block_v6_names_the_v6_set() {
        let mut n = nft(true);
        n.block(ip("2001:db8::1"), Duration::from_secs(3600)).expect("block");
        assert_eq!(
            n.runner.args_of(0),
            "add element inet flagger v6 { 2001:db8::1 timeout 3600s }"
        );
    }

    #[test]
    fn a_sub_second_ttl_never_renders_as_zero() {
        let mut n = nft(true);
        n.block(ip("192.0.2.1"), Duration::from_millis(500)).expect("block");
        assert!(n.runner.args_of(0).contains("timeout 1s }"), "{}", n.runner.args_of(0));
    }

    /// An escalated ban must reach the firewall with the escalated TTL, or the
    /// ladder would only exist inside flagger's own bookkeeping.
    #[test]
    fn an_escalated_ttl_reaches_the_set_element() {
        let mut n = nft(true);
        n.block(ip("192.0.2.1"), Duration::from_secs(7 * 86400)).expect("block");
        assert!(n.runner.args_of(0).contains("timeout 604800s"));
    }

    #[test]
    fn v6_blocks_are_skipped_when_ipv6_is_off() {
        let mut n = nft(false);
        n.block(ip("2001:db8::1"), Duration::from_secs(3600)).expect("block");
        assert!(n.runner.calls.is_empty(), "nothing should be sent to nft");
        // v4 still works.
        n.block(ip("192.0.2.1"), Duration::from_secs(3600)).expect("block");
        assert_eq!(n.runner.calls.len(), 1);
    }

    #[test]
    fn manage_rules_false_skips_setup_and_teardown() {
        let mut c = cfg();
        c.manage_rules = false;
        let mut n = Nft::new(Recorder::default(), &c, true);
        n.setup().expect("setup");
        n.teardown().expect("teardown");
        assert!(n.runner.calls.is_empty(), "the admin owns the ruleset");

        // Blocking still has to work -- that is the whole point of the mode.
        n.block(ip("192.0.2.1"), Duration::from_secs(60)).expect("block");
        assert_eq!(n.runner.calls.len(), 1);
    }

    #[test]
    fn probe_runs_list_tables() {
        let mut n = nft(true);
        assert!(n.probe());
        assert_eq!(n.runner.args_of(0), "list tables");
    }

    #[test]
    fn probe_fails_when_nft_does() {
        let mut n = nft(true);
        n.runner.fail_next.push("list".to_string());
        assert!(!n.probe());
    }

    // --- the retry wrapper --------------------------------------------------

    /// Someone flushed the ruleset out from under the daemon; the next block
    /// fails, the table is rebuilt, and the ban lands.
    #[test]
    fn a_failed_block_rebuilds_the_ruleset_and_retries() {
        let mut n = nft(true);
        n.runner.fail_next.push("add".to_string());

        block_with_retry(&mut n, ip("192.0.2.1"), Duration::from_secs(3600))
            .expect("the retry should succeed");

        let seq: Vec<String> = (0..n.runner.calls.len()).map(|i| n.runner.args_of(i)).collect();
        assert_eq!(seq.len(), 4, "block, teardown, setup, block: {seq:?}");
        assert!(seq[0].starts_with("add element"));
        assert!(seq[1].starts_with("delete table"));
        assert_eq!(seq[2], "-f -");
        assert!(seq[3].starts_with("add element"));
    }

    #[test]
    fn an_unmanaged_backend_still_retries_the_block() {
        let mut c = cfg();
        c.manage_rules = false;
        let mut n = Nft::new(Recorder::default(), &c, true);
        assert!(!n.manages_rules());
        n.runner.fail_next.push("add".to_string());
        n.runner.fail_next.push("add".to_string());

        block_with_retry(&mut n, ip("192.0.2.1"), Duration::from_secs(3600))
            .expect("the third block should land");

        let seq: Vec<String> = (0..n.runner.calls.len()).map(|i| n.runner.args_of(i)).collect();
        assert_eq!(seq.len(), 3, "three blocks, no teardown or setup: {seq:?}");
        assert!(seq.iter().all(|a| a.starts_with("add element")), "{seq:?}");
    }

    #[test]
    fn a_permanently_failing_backend_gives_up() {
        let mut n = nft(true);
        for _ in 0..10 {
            n.runner.fail_next.push("add".to_string());
        }
        let e = block_with_retry(&mut n, ip("192.0.2.1"), Duration::from_secs(3600))
            .expect_err("should give up");
        assert!(matches!(e, Error::Status { .. }));
    }

    /// flagger.toml(5) tells an admin running `manage_rules = false` exactly
    /// what to create by hand. If that drifts from what the daemon builds, the
    /// documented ruleset silently stops matching the one the code expects --
    /// so the page is checked against the code rather than trusted.
    #[test]
    fn the_documented_manual_setup_matches_what_we_send() {
        let page = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("man/flagger.toml.5.md"),
        )
        .expect("man page must be present");

        let documented: Vec<&str> = page
            .lines()
            .map(str::trim)
            .filter(|l| l.starts_with("add "))
            .collect();
        assert!(!documented.is_empty(), "no nft commands found in the man page");

        // The daemon additionally flushes the chain, which a hand-built ruleset
        // being created once does not need.
        let batch = nft(true).batch();
        let emitted: Vec<&str> = batch
            .lines()
            .map(str::trim)
            .filter(|l| l.starts_with("add "))
            .collect();

        assert_eq!(
            documented, emitted,
            "man/flagger.toml.5.md and Nft::batch() disagree"
        );
    }

    #[test]
    fn error_display_includes_stderr() {
        let e = Error::Status {
            bin: PathBuf::from("/usr/sbin/nft"),
            args: "add element inet flagger v4".to_string(),
            code: Some(1),
            stderr: "Error: Could not process rule: No such file or directory".to_string(),
        };
        let s = e.to_string();
        assert!(s.contains("/usr/sbin/nft"), "{s}");
        assert!(s.contains("exit 1"), "{s}");
        assert!(s.contains("No such file or directory"), "{s}");
    }
}
