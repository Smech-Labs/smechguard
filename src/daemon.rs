//! The daemon: tail the journal, score, ban.
//!
//! The direct analogue of `main()` in tallow.c, with the pieces it inlined --
//! matching, scoring, blocking -- moved behind `rules`, `tracker` and `backend`.

use std::time::{Duration, Instant};

use crate::backend::{self, Backend};
use crate::config::Config;
use crate::duration;
use crate::notify::{self, logerr, loginfo, lognotice, logwarn};
use crate::rules::RuleSet;
use crate::signals;
use crate::tracker::{Action, Tracker};

/// How long to block in `sd_journal_wait` before looking around.
///
/// Bounds how long a SIGTERM can take to be noticed, and how stale a pruned
/// record can get. tallow used the same five seconds.
const POLL: Duration = Duration::from_secs(5);

pub struct Daemon<B: Backend> {
    cfg: Config,
    rules: RuleSet,
    tracker: Tracker,
    backend: B,
    dry_run: bool,
    /// Monotonic high-water mark of `_SOURCE_REALTIME_TIMESTAMP`.
    last_timestamp: u64,
    /// Fields any group filters on, read once per entry.
    fields: Vec<String>,
    bans: u64,
}

impl<B: Backend> Daemon<B> {
    pub fn new(cfg: Config, rules: RuleSet, backend: B, dry_run: bool) -> Daemon<B> {
        let tracker = Tracker::from_config(&cfg);
        let fields = rules.fields();
        Daemon { cfg, rules, tracker, backend, dry_run, last_timestamp: 0, fields, bans: 0 }
    }

    /// Score one message. Returns the actions taken, for tests.
    ///
    /// `entry` reads a journal field off the current entry. Splitting this from
    /// the loop is what lets the whole scoring path be tested without a journal.
    pub fn process<F>(&mut self, msg: &str, timestamp: u64, entry: F, now: Instant) -> Vec<Action>
    where
        F: Fn(&str) -> Option<String>,
    {
        // Journal rotation replays entries. Without this, a rotation re-scores
        // every offender still in the buffer. Equal timestamps are kept: two
        // messages can share a microsecond.
        if timestamp > 0 {
            if timestamp < self.last_timestamp {
                return Vec::new();
            }
            self.last_timestamp = timestamp;
        }

        // Read each filtered field once, then answer every group from the cache.
        let cache: Vec<(&str, Option<String>)> = self
            .fields
            .iter()
            .map(|f| (f.as_str(), entry(f)))
            .collect();
        let lookup = |name: &str| {
            cache
                .iter()
                .find(|(n, _)| *n == name)
                .and_then(|(_, v)| v.as_deref())
        };

        let mut actions = Vec::new();
        for group in &self.rules.groups {
            if !group.source.matches_entry(lookup) {
                continue;
            }
            for i in group.matches(msg) {
                let rule = &group.rules[i];
                let Some(ip) = rule.extract(msg) else {
                    continue;
                };
                actions.push(self.tracker.observe(ip, rule.score, rule.ban, now));
            }
        }
        actions
    }

    fn apply(&mut self, action: &Action) {
        match *action {
            Action::Ignore => {}
            Action::Throttle { ip, ttl } => {
                if self.dry_run {
                    loginfo!("would throttle {ip} for {}", duration::format(ttl));
                    return;
                }
                if let Err(e) = backend::block_with_retry(&mut self.backend, ip, ttl) {
                    logerr_exit(&format!("backend permanently failed: {e}"));
                }
            }
            Action::Ban { ip, ttl, offense, prefix, neighbours } => {
                self.bans += 1;
                let ttl_s = duration::format(ttl);
                // Naming the neighbourhood is the difference between "why was
                // this banned for 8 hours on its first offense" and an answer.
                let why = match prefix {
                    Some(p) if neighbours > 0 => {
                        format!(" (offense {offense}, +{neighbours} in {p})")
                    }
                    _ => format!(" (offense {offense})"),
                };
                if self.dry_run {
                    lognotice!("would ban {ip} for {ttl_s}{why}");
                    return;
                }
                if let Err(e) = backend::block_with_retry(&mut self.backend, ip, ttl) {
                    logerr_exit(&format!("backend permanently failed: {e}"));
                }
                lognotice!("banned {ip} for {ttl_s}{why}");
            }
        }
    }

    /// Open the journal, install filters, seek to the tail, build the ruleset.
    pub fn run(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        let mut journal = crate::journal::Journal::open()?;
        journal.add_matches(&self.rules.match_groups())?;
        journal.seek_tail()?;

        if self.dry_run {
            logwarn!("dry run: scoring and logging only, the firewall is untouched");
        } else {
            if !self.backend.probe() {
                return Err(format!(
                    "backend {} is not usable on this host (is {} present and are we root?)",
                    self.backend.name(),
                    self.cfg.paths.nft.display()
                )
                .into());
            }
            self.backend.setup()?;
        }

        let watchdog = notify::watchdog_interval();
        notify::ready();
        notify::status("watching");
        loginfo!(
            "started, {} rules over {} source group(s), backend {}",
            self.rules.rule_count(),
            self.rules.groups.len(),
            if self.dry_run { "none (dry run)" } else { self.backend.name() }
        );

        let mut last_ping = Instant::now();

        loop {
            let wait = journal.wait(POLL);

            if signals::exiting() {
                break;
            }
            if signals::take_dump_request() {
                loginfo!("{}", self.tracker.dump(Instant::now()));
            }

            match wait {
                // A signal interrupts the wait; that is the point of not setting
                // SA_RESTART, and is not an error.
                Err(e) if signals::exiting() => {
                    let _ = e;
                    break;
                }
                Err(e) => return Err(e.into()),
                Ok(crate::journal::Wait::Invalidate) => {
                    // Not just rotation: sd_journal_wait reports Invalidate
                    // whenever journal files are added or removed anywhere, which
                    // on a busy host is routine. Reseek quietly rather than
                    // logging an incident several times an hour.
                    journal.seek_tail()?;
                }
                Ok(_) => {}
            }

            while journal.advance()? {
                let Some(msg) = journal.field("MESSAGE") else {
                    continue;
                };
                let ts = journal.source_timestamp();
                let now = Instant::now();

                // Borrow the journal for the field lookups, then apply outside
                // the borrow so `self` is free to mutate.
                let actions = {
                    let j = &journal;
                    self.process(&msg, ts, |f| j.field(f), now)
                };
                for a in &actions {
                    self.apply(a);
                }
            }

            self.tracker.prune(Instant::now());

            if let Some(period) = watchdog {
                if last_ping.elapsed() >= period {
                    notify::watchdog();
                    last_ping = Instant::now();
                }
            }
        }

        notify::stopping();
        loginfo!("exiting after {} ban(s), tracking {}", self.bans, self.tracker.len());

        if !self.dry_run {
            if let Err(e) = self.backend.teardown() {
                logwarn!("teardown failed, the ruleset may need cleaning by hand: {e}");
            }
        }
        Ok(())
    }
}

/// A backend that cannot block makes the daemon a liar about what it is doing,
/// so this is fatal -- the same call `block.c` makes after three failed rounds.
fn logerr_exit(msg: &str) -> ! {
    logerr!("{msg}");
    std::process::exit(1);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::testing::Recorder;
    use crate::backend::nft::Nft;
    use std::path::PathBuf;

    fn rules() -> RuleSet {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("rules.d");
        RuleSet::load(&[dir], true).expect("shipped rules")
    }

    fn daemon(dry_run: bool) -> Daemon<Nft<Recorder>> {
        let cfg = Config::default();
        let backend = Nft::new(Recorder::default(), &cfg, true);
        Daemon::new(cfg, rules(), backend, dry_run)
    }

    /// An sshd entry: the field lookup a journal would answer.
    fn sshd(field: &str) -> Option<String> {
        match field {
            "SYSLOG_IDENTIFIER" => Some("sshd".to_string()),
            _ => None,
        }
    }

    fn dovecot(field: &str) -> Option<String> {
        match field {
            "SYSLOG_IDENTIFIER" => Some("auth".to_string()),
            _ => None,
        }
    }

    #[test]
    fn a_matching_entry_is_scored() {
        let mut d = daemon(true);
        let now = Instant::now();
        let acts = d.process(
            "Invalid user admin from 192.0.2.10 port 55232",
            1000,
            sshd,
            now,
        );
        assert_eq!(acts.len(), 1);
        assert!(matches!(acts[0], Action::Throttle { .. }));
    }

    /// The fix for tallow's flattened pattern list: an sshd message must not be
    /// tested against the dovecot rules, even though both files are loaded.
    #[test]
    fn entries_are_scored_only_by_their_own_group() {
        let mut d = daemon(true);
        let now = Instant::now();

        // A dovecot-shaped message arriving with the sshd identifier scores
        // nothing, because the dovecot group does not claim the entry.
        let line = "pam_unix(dovecot:auth): authentication failure; logname= uid=0 \
                    euid=0 tty=dovecot ruser=a@b rhost=192.0.2.14";
        assert!(d.process(line, 1000, sshd, now).is_empty());

        // The same message with the right identifier does score.
        let acts = d.process(line, 2000, dovecot, now);
        assert_eq!(acts.len(), 1);
    }

    #[test]
    fn an_entry_from_an_unknown_source_is_ignored() {
        let mut d = daemon(true);
        let now = Instant::now();
        let acts = d.process(
            "Invalid user admin from 192.0.2.10 port 55232",
            1000,
            |_| Some("cron".to_string()),
            now,
        );
        assert!(acts.is_empty());
    }

    /// Rotation replays entries; without the high-water mark every offender in
    /// the buffer is re-scored.
    #[test]
    fn replayed_entries_are_discarded() {
        let mut d = daemon(true);
        let now = Instant::now();
        let line = "Invalid user admin from 192.0.2.10 port 55232";

        assert_eq!(d.process(line, 5000, sshd, now).len(), 1);
        // Older than the high-water mark: a replay.
        assert!(d.process(line, 4000, sshd, now).is_empty());
        // Newer: genuine.
        assert_eq!(d.process(line, 6000, sshd, now).len(), 1);
    }

    /// Two messages can share a microsecond, so equal timestamps are not
    /// replays. tallow's comparison had the same property.
    #[test]
    fn an_equal_timestamp_is_not_a_replay() {
        let mut d = daemon(true);
        let now = Instant::now();
        let line = "Invalid user admin from 192.0.2.10 port 55232";
        assert_eq!(d.process(line, 5000, sshd, now).len(), 1);
        assert_eq!(d.process(line, 5000, sshd, now).len(), 1);
    }

    #[test]
    fn entries_without_a_timestamp_still_score() {
        let mut d = daemon(true);
        let now = Instant::now();
        let line = "Invalid user admin from 192.0.2.10 port 55232";
        assert_eq!(d.process(line, 0, sshd, now).len(), 1);
    }

    #[test]
    fn allowlisted_sources_are_never_banned() {
        let mut d = daemon(true);
        let mut now = Instant::now();
        for i in 0..50 {
            let acts = d.process(
                "Failed password for root from 10.1.2.3 port 22 ssh2",
                1000 + i,
                sshd,
                now,
            );
            assert!(acts.iter().all(|a| *a == Action::Ignore), "{acts:?}");
            now += Duration::from_secs(1);
        }
    }

    /// The whole path, end to end: repeated failures reach the threshold, the
    /// ban is issued, and it arrives at nft with the escalated TTL.
    #[test]
    fn repeated_failures_ban_and_escalate_through_to_nft() {
        let cfg = Config::default();
        let backend = Nft::new(Recorder::default(), &cfg, true);
        let mut d = Daemon::new(cfg, rules(), backend, false);

        let mut now = Instant::now();
        let mut ts = 1000;
        let line = "Failed password for root from 192.0.2.99 port 22 ssh2";

        // score 0.5 per match, so the second one crosses 1.0.
        for _ in 0..2 {
            let acts = d.process(line, ts, sshd, now);
            for a in &acts {
                d.apply(a);
            }
            ts += 1;
        }

        let calls = &d.backend.runner.calls;
        let last = calls.last().expect("something must have reached nft");
        let args = last.args.join(" ");
        assert!(args.contains("192.0.2.99"), "{args}");
        assert!(args.contains("timeout 3600s"), "first offense is 1h: {args}");

        // Come back after the ban and re-offend: the second ban must double.
        now += Duration::from_secs(3601);
        d.tracker.prune(now);
        for _ in 0..2 {
            let acts = d.process(line, ts, sshd, now);
            for a in &acts {
                d.apply(a);
            }
            ts += 1;
        }
        let args = d.backend.runner.calls.last().unwrap().args.join(" ");
        assert!(args.contains("timeout 7200s"), "second offense is 2h: {args}");
    }

    /// One root password failure is enough in a neighbourhood that has already
    /// produced a ban, and that is deliberate: a direct SSH attempt as root is
    /// about as strong a signal of malice as a single log line carries.
    ///
    /// The arithmetic behind it, so nobody has to rediscover it: the line
    /// matches two shipped rules -- the general `Failed .* for .*` at 0.2 and
    /// the root-specific one at 0.5 -- for 0.7 raw. With one banned neighbour
    /// the multiplier is 1.5, so 0.7 becomes 1.05 and crosses on the first
    /// message rather than the second. Lowering subnet.multiplier to 0.25 is
    /// what backs this off, if a site ever wants it.
    #[test]
    fn one_root_failure_bans_outright_next_to_a_prior_offender() {
        let mut d = daemon(true);
        let now = Instant::now();
        let line = |a: &str| format!("Failed password for root from {a} port 22 ssh2");
        let mut ts = 1000;

        let count_bans = |d: &mut Daemon<Nft<Recorder>>, addr: &str, ts: u64| {
            d.process(&line(addr), ts, sshd, now)
                .into_iter()
                .filter(|a| matches!(a, Action::Ban { .. }))
                .collect::<Vec<_>>()
        };

        // A clean /24: the first host needs two lines to reach 1.0.
        assert!(count_bans(&mut d, "203.0.113.20", ts).is_empty());
        ts += 1;
        let first = count_bans(&mut d, "203.0.113.20", ts);
        assert_eq!(first.len(), 1, "two lines should ban the first host");
        ts += 1;

        // A different host in the same /24, seen for the very first time.
        let second = count_bans(&mut d, "203.0.113.21", ts);
        assert_eq!(second.len(), 1, "one line must be enough here");
        match &second[0] {
            Action::Ban { ttl, offense, neighbours, .. } => {
                assert_eq!(*offense, 1);
                assert_eq!(*neighbours, 1);
                // rung = 1 own + 1 neighbour -> 2h, not 1h.
                assert_eq!(*ttl, Duration::from_secs(7200));
            }
            other => panic!("expected a ban, got {other:?}"),
        }
    }

    #[test]
    fn dry_run_never_touches_the_backend() {
        let mut d = daemon(true);
        let mut now = Instant::now();
        let line = "Failed password for root from 192.0.2.99 port 22 ssh2";
        for i in 0..10 {
            let acts = d.process(line, 1000 + i, sshd, now);
            for a in &acts {
                d.apply(a);
            }
            now += Duration::from_secs(1);
        }
        assert!(d.bans > 0, "a ban should have been decided");
        assert!(
            d.backend.runner.calls.is_empty(),
            "but nothing may reach nft in a dry run"
        );
    }

    #[test]
    fn the_journal_filter_is_grouped_not_flattened() {
        let d = daemon(true);
        let groups = d.rules.match_groups();
        assert_eq!(groups.len(), 3);
        // Each group is its own block, to be separated by a disjunction.
        assert!(groups.iter().any(|g| g.contains(&"SYSLOG_IDENTIFIER=sshd".to_string())));
        assert!(groups.iter().all(|g| !g.is_empty()));
    }

    #[test]
    fn only_the_filtered_fields_are_read_per_entry() {
        let d = daemon(true);
        // All three shipped files filter on the same field, so exactly one read.
        assert_eq!(d.rules.fields(), vec!["SYSLOG_IDENTIFIER".to_string()]);
    }

    #[test]
    fn config_defaults_reach_the_tracker() {
        let d = daemon(true);
        assert_eq!(d.cfg.expires, Duration::from_secs(3600));
        assert!(d.tracker.is_empty());
    }
}
