//! The daemon: tail the journal, score, ban.
//!
//! The direct analogue of `main()` in tallow.c, with the pieces it inlined --
//! matching, scoring, blocking -- moved behind `rules`, `tracker` and `backend`.

use std::time::{Duration, Instant};

use crate::backend::{self, Backend};
use crate::config::Config;
use crate::duration;
use crate::journal::Source;
use crate::notify::{self, loginfo, lognotice, logwarn};
use crate::rules::RuleSet;
use crate::signals;
use crate::state;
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
    /// Fields any group filters on, read once per entry.
    fields: Vec<String>,
    bans: u64,
    /// Edge-triggered, so a host that sits permanently at the cap says so once
    /// rather than every poll.
    at_cap: bool,
}

impl<B: Backend> Daemon<B> {
    pub fn new(cfg: Config, rules: RuleSet, backend: B, dry_run: bool) -> Daemon<B> {
        let tracker = Tracker::from_config(&cfg);
        let fields = rules.fields();
        Daemon {
            cfg,
            rules,
            tracker,
            backend,
            dry_run,
            fields,
            bans: 0,
            at_cap: false,
        }
    }

    /// Score one message. Returns the actions taken, for tests.
    ///
    /// `entry` reads a journal field off the current entry. Splitting this from
    /// the loop is what lets the whole scoring path be tested without a journal.
    pub fn process<F>(&mut self, msg: &str, entry: F, now: Instant) -> Vec<Action>
    where
        F: Fn(&str) -> Option<String>,
    {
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

    /// A backend that cannot block makes the daemon a liar about what it is
    /// doing, so an error here is fatal -- the same call `block.c` makes after
    /// three failed rounds.
    fn apply(&mut self, action: &Action) -> Result<(), String> {
        let fatal = |e: backend::Error| format!("backend permanently failed: {e}");
        match *action {
            Action::Ignore => {}
            Action::Throttle { ip, ttl } => {
                if self.dry_run {
                    loginfo!("would throttle {ip} for {}", duration::format(ttl));
                    return Ok(());
                }
                backend::block_with_retry(&mut self.backend, ip, ttl).map_err(fatal)?;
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
                    return Ok(());
                }
                backend::block_with_retry(&mut self.backend, ip, ttl).map_err(fatal)?;
                lognotice!("banned {ip} for {ttl_s}{why}");
            }
        }
        Ok(())
    }

    /// Reload the state cache and put its live bans back into the firewall.
    ///
    /// The second half is not optional. A clean shutdown tears the nft table
    /// down, so a restored record that still claims to be blocked would
    /// short-circuit `observe` while nothing at all was dropping that address's
    /// packets -- the same bypass the half-life rule exists to prevent, let back
    /// in through the state file.
    fn restore(&mut self) {
        if !self.cfg.state.enabled() {
            return;
        }
        let snap = state::load_or_empty(&self.cfg.state.path);
        if snap.hosts.is_empty() && snap.subnets.is_empty() {
            return;
        }

        let now = Instant::now();
        self.tracker.restore(snap, now);
        // Apply the cap straight away: a file written under a larger limit
        // must not put the table over it for a whole poll interval, and an
        // evicted record must not then be pushed back into the firewall.
        self.tracker.prune(now);

        let live = self.tracker.active_bans(now);
        if live.is_empty() || self.dry_run {
            return;
        }
        let mut failed = 0;
        for (ip, left) in &live {
            if backend::block_with_retry(&mut self.backend, *ip, *left).is_err() {
                failed += 1;
            }
        }
        if failed > 0 {
            logwarn!("{failed} of {} restored ban(s) could not be reapplied", live.len());
        } else {
            loginfo!("reapplied {} ban(s) still in force", live.len());
        }
    }

    /// Write the state cache. Never fatal: losing it costs accuracy, not safety.
    ///
    /// `announce` is false for the periodic save, which would otherwise put a
    /// line in the journal every interval forever -- a log-noise daemon has no
    /// business being one of the noisier things in the log.
    fn save(&self, announce: bool) {
        if !self.cfg.state.enabled() {
            return;
        }
        let snap = self.tracker.snapshot(Instant::now());
        match state::save(&self.cfg.state.path, &snap) {
            Ok(()) if announce => loginfo!(
                "saved {} address(es) and {} subnet(s) to {}",
                snap.hosts.len(),
                snap.subnets.len(),
                self.cfg.state.path.display()
            ),
            Ok(()) => {}
            Err(e) => logwarn!("could not save state: {e}"),
        }
    }

    /// Open the journal, install filters, seek to the tail, build the ruleset.
    pub fn run(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        let mut journal = crate::journal::Journal::open()?;
        journal.add_matches(&self.rules.match_groups())?;
        journal.seek_tail()?;
        self.run_with(&mut journal, &signals::exiting, &signals::take_dump_request)
    }

    /// Everything after the journal is open, so tests can drive it with a script.
    fn run_with<S: Source>(
        &mut self,
        journal: &mut S,
        exiting: &dyn Fn() -> bool,
        take_dump_request: &dyn Fn() -> bool,
    ) -> Result<(), Box<dyn std::error::Error>> {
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

        // Restore before announcing readiness, so an offender that was banned
        // before the restart is still banned the moment we start filtering.
        self.restore();

        let watchdog = notify::watchdog_interval();
        notify::ready();
        notify::status("watching");
        loginfo!(
            "started, {} rules over {} source group(s), backend {}",
            self.rules.rule_count(),
            self.rules.groups.len(),
            if self.dry_run { "none (dry run)" } else { self.backend.name() }
        );

        let watched = self.watch(journal, watchdog, exiting, take_dump_request);

        notify::stopping();
        loginfo!("exiting after {} ban(s), tracking {}", self.bans, self.tracker.len());
        // On every exit path: losing the offense history resets the ladder.
        self.save(true);
        watched?;

        if !self.dry_run {
            if let Err(e) = self.backend.teardown() {
                logwarn!("teardown failed, the ruleset may need cleaning by hand: {e}");
            }
        }
        Ok(())
    }

    /// The loop proper; the signal flags are closures so tests need not share the statics.
    fn watch<S: Source>(
        &mut self,
        journal: &mut S,
        watchdog: Option<Duration>,
        exiting: &dyn Fn() -> bool,
        take_dump_request: &dyn Fn() -> bool,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let mut last_ping = Instant::now();
        let mut last_save = Instant::now();
        // The last entry read, by cursor rather than wall clock: a clock step
        // must never make flagger skip or re-read anything.
        let mut last = journal.cursor();

        loop {
            let wait = journal.wait(POLL);

            if exiting() {
                break;
            }
            if take_dump_request() {
                loginfo!("{}", self.tracker.dump(Instant::now()));
            }

            match wait {
                // A signal interrupts the wait; that is the point of not setting
                // SA_RESTART, and is not an error.
                Err(_) if exiting() => break,
                Err(e) => return Err(e.into()),
                Ok(crate::journal::Wait::Invalidate) => {
                    // Not just rotation: sd_journal_wait reports Invalidate
                    // whenever journal files are added or removed anywhere, which
                    // on a busy host is routine. Resume after the last entry read,
                    // so nothing in between goes unscored and nothing is re-read.
                    let resumed = match last.as_deref() {
                        Some(c) => journal.resume_after(c)?,
                        None => false,
                    };
                    if !resumed {
                        if last.is_some() {
                            logwarn!("journal position lost (vacuumed?); resuming at the tail");
                        }
                        journal.seek_tail()?;
                        // Else the vacuumed cursor fails again on every later Invalidate.
                        last = journal.cursor();
                    }
                }
                Ok(_) => {}
            }

            while journal.advance()? {
                last = journal.cursor().or(last);
                let Some(msg) = journal.field("MESSAGE") else {
                    continue;
                };
                let now = Instant::now();

                // Borrow the journal for the field lookups, then apply outside
                // the borrow so `self` is free to mutate.
                let actions = {
                    let j = &*journal;
                    self.process(&msg, |f| j.field(f), now)
                };
                for a in &actions {
                    self.apply(a)?;
                }
            }

            let evicted = self.tracker.prune(Instant::now());
            if evicted > 0 && !self.at_cap {
                self.at_cap = true;
                logwarn!(
                    "state.max_records ({}) reached; dropping the least valuable \
                     records first. Raise it, or shorten escalate.forget",
                    self.cfg.state.max_records
                );
            } else if evicted == 0 {
                self.at_cap = false;
            }

            if let Some(period) = watchdog {
                if last_ping.elapsed() >= period {
                    notify::watchdog();
                    last_ping = Instant::now();
                }
            }

            // Insurance against a power cut or an OOM kill, which never reach
            // the shutdown save below.
            let every = self.cfg.state.interval;
            if !every.is_zero() && last_save.elapsed() >= every {
                self.save(false);
                last_save = Instant::now();
            }
        }
        Ok(())
    }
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
        assert!(d.process(line, sshd, now).is_empty());

        // The same message with the right identifier does score.
        let acts = d.process(line, dovecot, now);
        assert_eq!(acts.len(), 1);
    }

    #[test]
    fn an_entry_from_an_unknown_source_is_ignored() {
        let mut d = daemon(true);
        let now = Instant::now();
        let acts = d.process(
            "Invalid user admin from 192.0.2.10 port 55232",
            |_| Some("cron".to_string()),
            now,
        );
        assert!(acts.is_empty());
    }

    #[test]
    fn a_v4_mapped_address_and_its_v4_form_are_one_record() {
        let mut d = daemon(true);
        let now = Instant::now();
        d.process("Invalid user admin from ::ffff:203.0.113.9 port 1", sshd, now);
        d.process("Invalid user admin from 203.0.113.9 port 1", sshd, now);
        assert_eq!(d.tracker.len(), 1);
    }

    #[test]
    fn allowlisted_sources_are_never_banned() {
        let mut d = daemon(true);
        let mut now = Instant::now();
        for _ in 0..50 {
            let acts = d.process(
                "Failed password for root from 10.1.2.3 port 22 ssh2",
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
        let line = "Failed password for root from 192.0.2.99 port 22 ssh2";

        // score 0.5 per match, so the second one crosses 1.0.
        for _ in 0..2 {
            let acts = d.process(line, sshd, now);
            for a in &acts {
                d.apply(a).unwrap();
            }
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
            let acts = d.process(line, sshd, now);
            for a in &acts {
                d.apply(a).unwrap();
            }
        }
        let args = d.backend.runner.calls.last().unwrap().args.join(" ");
        assert!(args.contains("timeout 7200s"), "second offense is 2h: {args}");
    }

    #[test]
    fn a_permanently_failing_backend_is_an_error_not_an_exit() {
        let cfg = Config::default();
        let runner = Recorder { fail_next: vec!["add".to_string(); 10], ..Default::default() };
        let backend = Nft::new(runner, &cfg, true);
        let mut d = Daemon::new(cfg, rules(), backend, false);
        let ban = Action::Ban {
            ip: "192.0.2.99".parse().unwrap(),
            ttl: Duration::from_secs(3600),
            offense: 1,
            prefix: None,
            neighbours: 0,
        };
        let e = d.apply(&ban).unwrap_err();
        assert!(e.starts_with("backend permanently failed: "), "{e}");
        assert!(e.contains("injected failure"), "{e}");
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

        let count_bans = |d: &mut Daemon<Nft<Recorder>>, addr: &str| {
            d.process(&line(addr), sshd, now)
                .into_iter()
                .filter(|a| matches!(a, Action::Ban { .. }))
                .collect::<Vec<_>>()
        };

        // A clean /24: the first host needs two lines to reach 1.0.
        assert!(count_bans(&mut d, "203.0.113.20").is_empty());
        let first = count_bans(&mut d, "203.0.113.20");
        assert_eq!(first.len(), 1, "two lines should ban the first host");

        // A different host in the same /24, seen for the very first time.
        let second = count_bans(&mut d, "203.0.113.21");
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

    // --- restart persistence ------------------------------------------------

    fn scratch(tag: &str) -> PathBuf {
        let d = std::env::temp_dir()
            .join(format!("flagger-daemon-{tag}-{}", std::process::id()));
        std::fs::remove_dir_all(&d).ok();
        d.join("state.toml")
    }

    /// Drive an address to a ban, returning the daemon so its state can be saved.
    fn banned_daemon(state_path: PathBuf) -> Daemon<Nft<Recorder>> {
        let mut cfg = Config::default();
        cfg.state.path = state_path;
        let backend = Nft::new(Recorder::default(), &cfg, true);
        let mut d = Daemon::new(cfg, rules(), backend, false);

        let now = Instant::now();
        let line = "Failed password for root from 203.0.113.50 port 22 ssh2";
        for _ in 0..2 {
            let acts = d.process(line, sshd, now);
            for a in &acts {
                d.apply(a).unwrap();
            }
        }
        assert!(d.bans > 0, "the fixture must actually ban something");
        d
    }

    /// The whole point: a restart must not hand an offender a clean slate.
    #[test]
    fn a_restart_keeps_scores_offenses_and_neighbourhoods() {
        let path = scratch("restart");
        let first = banned_daemon(path.clone());
        first.save(true);

        // A brand new daemon, as after `systemctl restart`.
        let mut cfg = Config::default();
        cfg.state.path = path.clone();
        let backend = Nft::new(Recorder::default(), &cfg, true);
        let mut second = Daemon::new(cfg, rules(), backend, false);
        second.restore();

        assert_eq!(second.tracker.len(), 1, "the offender came back");

        // And its ladder did not reset: a *different* host in the same /24 is
        // now treated as a neighbour of a known offender, which only works if
        // the subnet counter survived too.
        let now = Instant::now();
        let line = "Failed password for root from 203.0.113.51 port 22 ssh2";
        let acts = second.process(line, sshd, now);
        match acts.iter().find(|a| matches!(a, Action::Ban { .. })) {
            Some(Action::Ban { neighbours, ttl, .. }) => {
                assert_eq!(*neighbours, 1, "the /24's history survived the restart");
                assert_eq!(*ttl, Duration::from_secs(7200));
            }
            _ => panic!("expected the neighbour to be banned: {acts:?}"),
        }

        std::fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    /// A clean shutdown deletes the nft table, so restoring a record that still
    /// claims to be blocked without re-adding it to the firewall would leave the
    /// address free while flagger believed it was covered.
    #[test]
    fn restored_bans_are_pushed_back_into_the_firewall() {
        let path = scratch("reapply");
        let first = banned_daemon(path.clone());
        first.save(true);

        let mut cfg = Config::default();
        cfg.state.path = path.clone();
        let backend = Nft::new(Recorder::default(), &cfg, true);
        let mut second = Daemon::new(cfg, rules(), backend, false);
        second.restore();

        let sent: Vec<String> = second
            .backend
            .runner
            .calls
            .iter()
            .map(|c| c.args.join(" "))
            .collect();
        assert!(
            sent.iter().any(|a| a.contains("add element") && a.contains("203.0.113.50")),
            "the restored ban must reach nft: {sent:?}"
        );
        // With its *remaining* time, not a fresh full TTL.
        let el = sent.iter().find(|a| a.contains("203.0.113.50")).unwrap();
        assert!(el.contains("timeout 3"), "should be ~3599s remaining, got {el}");

        std::fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    #[test]
    fn a_dry_run_restores_state_but_still_touches_nothing() {
        let path = scratch("dryrestore");
        let first = banned_daemon(path.clone());
        first.save(true);

        let mut cfg = Config::default();
        cfg.state.path = path.clone();
        let backend = Nft::new(Recorder::default(), &cfg, true);
        let mut second = Daemon::new(cfg, rules(), backend, true);
        second.restore();

        assert_eq!(second.tracker.len(), 1);
        assert!(second.backend.runner.calls.is_empty(), "dry run must stay read-only");

        std::fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    #[test]
    fn persistence_can_be_turned_off() {
        let mut cfg = Config::default();
        cfg.state.path = PathBuf::new();
        assert!(!cfg.state.enabled());
        let backend = Nft::new(Recorder::default(), &cfg, true);
        let d = Daemon::new(cfg, rules(), backend, false);
        // Neither direction should touch the filesystem or the backend.
        d.save(true);
    }

    #[test]
    fn a_missing_cache_is_a_normal_first_start() {
        let mut cfg = Config::default();
        cfg.state.path = scratch("absent");
        let backend = Nft::new(Recorder::default(), &cfg, true);
        let mut d = Daemon::new(cfg, rules(), backend, false);
        d.restore();
        assert!(d.tracker.is_empty());
        assert!(d.backend.runner.calls.is_empty());
    }

    #[test]
    fn dry_run_never_touches_the_backend() {
        let mut d = daemon(true);
        let mut now = Instant::now();
        let line = "Failed password for root from 192.0.2.99 port 22 ssh2";
        for _ in 0..10 {
            let acts = d.process(line, sshd, now);
            for a in &acts {
                d.apply(a).unwrap();
            }
            now += Duration::from_secs(1);
        }
        assert!(d.bans > 0, "a ban should have been decided");
        assert!(
            d.backend.runner.calls.is_empty(),
            "but nothing may reach nft in a dry run"
        );
    }

    // --- the loop, over a scripted journal ---------------------------------

    use crate::journal::Wait;
    use std::collections::VecDeque;
    use std::io;

    type Entry = Vec<(&'static str, String)>;

    /// One step per wait(): its result and the entries behind it; wait() fails once it runs out.
    #[derive(Default)]
    struct Script {
        steps: VecDeque<(Wait, Vec<Entry>)>,
        batch: VecDeque<Entry>,
        current: Option<Entry>,
        read: u32,
        reseeks: u32,
        resumes: u32,
        /// The journal vacuumed every entry read so far.
        lost: bool,
        at_tail: bool,
    }

    impl Script {
        fn step(mut self, wait: Wait, entries: Vec<Entry>) -> Script {
            self.steps.push_back((wait, entries));
            self
        }
    }

    impl Source for Script {
        type Error = io::Error;
        fn wait(&mut self, _: Duration) -> io::Result<Wait> {
            let (wait, entries) =
                self.steps.pop_front().ok_or_else(|| io::Error::other("end of script"))?;
            self.batch = entries.into();
            Ok(wait)
        }
        fn advance(&mut self) -> io::Result<bool> {
            self.current = self.batch.pop_front();
            self.read += u32::from(self.current.is_some());
            self.at_tail &= self.current.is_none();
            Ok(self.current.is_some())
        }
        fn field(&self, name: &str) -> Option<String> {
            let e = self.current.as_ref()?;
            e.iter().find(|(k, _)| *k == name).map(|(_, v)| v.clone())
        }
        fn seek_tail(&mut self) -> io::Result<()> {
            self.reseeks += 1;
            self.batch.clear();
            self.at_tail = true;
            Ok(())
        }
        fn cursor(&self) -> Option<String> {
            if self.at_tail {
                return Some("tail".to_string());
            }
            (self.read > 0).then(|| self.read.to_string())
        }
        fn resume_after(&mut self, cursor: &str) -> io::Result<bool> {
            self.resumes += 1;
            Ok(!self.lost || cursor == "tail")
        }
    }

    fn sshd_entry(ip: &str) -> Entry {
        vec![
            ("MESSAGE", format!("Failed password for root from {ip} port 22 ssh2")),
            ("SYSLOG_IDENTIFIER", "sshd".to_string()),
        ]
    }

    fn watch(d: &mut Daemon<Nft<Recorder>>, script: &mut Script) -> Result<(), String> {
        d.watch(script, None, &|| false, &|| false).map_err(|e| e.to_string())
    }

    #[test]
    fn the_loop_scores_entries_and_returns_the_wait_error() {
        let mut d = daemon(false);
        let mut script = Script::default()
            .step(Wait::Append, vec![sshd_entry("192.0.2.99"), sshd_entry("192.0.2.99")])
            .step(Wait::Timeout, vec![]);
        assert_eq!(watch(&mut d, &mut script).unwrap_err(), "end of script");
        assert_eq!(d.bans, 1);
        let sent = d.backend.runner.calls.last().unwrap().args.join(" ");
        assert!(sent.contains("192.0.2.99"), "{sent}");
    }

    #[test]
    fn an_entry_without_a_message_is_skipped() {
        let mut d = daemon(true);
        let mut script = Script::default()
            .step(Wait::Append, vec![vec![("SYSLOG_IDENTIFIER", "sshd".to_string())]]);
        watch(&mut d, &mut script).unwrap_err();
        assert!(d.tracker.is_empty());
    }

    /// An Invalidate is routine; the entries behind it must still score.
    #[test]
    fn invalidate_resumes_after_the_last_entry_read() {
        let mut d = daemon(true);
        let mut script = Script::default()
            .step(Wait::Append, vec![sshd_entry("192.0.2.4")])
            .step(Wait::Invalidate, vec![sshd_entry("192.0.2.5")]);
        watch(&mut d, &mut script).unwrap_err();
        assert_eq!((script.resumes, script.reseeks), (1, 0));
        assert_eq!(d.tracker.len(), 2);
    }

    #[test]
    fn a_lost_position_falls_back_to_the_tail() {
        let mut d = daemon(true);
        let mut script = Script { lost: true, ..Script::default() }
            .step(Wait::Append, vec![sshd_entry("192.0.2.4")])
            .step(Wait::Invalidate, vec![sshd_entry("192.0.2.5")]);
        watch(&mut d, &mut script).unwrap_err();
        assert_eq!((script.resumes, script.reseeks), (1, 1));
        assert_eq!(d.tracker.len(), 1);
    }

    /// The tail becomes the new position, so the next Invalidate resumes there.
    #[test]
    fn a_lost_position_is_replaced_by_the_tail() {
        let mut d = daemon(true);
        let mut script = Script { lost: true, ..Script::default() }
            .step(Wait::Append, vec![sshd_entry("192.0.2.4")])
            .step(Wait::Invalidate, vec![sshd_entry("192.0.2.5")])
            .step(Wait::Invalidate, vec![sshd_entry("192.0.2.6")]);
        watch(&mut d, &mut script).unwrap_err();
        assert_eq!((script.resumes, script.reseeks), (2, 1));
        assert_eq!(d.tracker.len(), 2);
    }

    #[test]
    fn invalidate_before_any_entry_reseeks() {
        let mut d = daemon(true);
        let mut script = Script::default().step(Wait::Invalidate, vec![sshd_entry("192.0.2.5")]);
        watch(&mut d, &mut script).unwrap_err();
        assert_eq!((script.resumes, script.reseeks), (0, 1));
        assert!(d.tracker.is_empty());
    }

    /// The wall clock is not consulted: entries stamped back in time, as after
    /// an NTP step or a VM resume, score like any other.
    #[test]
    fn a_clock_step_backwards_does_not_drop_entries() {
        let stamped = |ts: &str| {
            let mut e = sshd_entry("192.0.2.99");
            e.push(("_SOURCE_REALTIME_TIMESTAMP", ts.to_string()));
            e
        };
        let mut d = daemon(false);
        let mut script =
            Script::default().step(Wait::Append, vec![stamped("9000000000"), stamped("1000")]);
        watch(&mut d, &mut script).unwrap_err();
        assert_eq!(d.bans, 1);
    }

    #[test]
    fn a_failing_backend_stops_the_loop() {
        let cfg = Config::default();
        let runner = Recorder { fail_next: vec!["add".to_string(); 10], ..Default::default() };
        let backend = Nft::new(runner, &cfg, true);
        let mut d = Daemon::new(cfg, rules(), backend, false);
        let mut script = Script::default()
            .step(Wait::Append, vec![sshd_entry("192.0.2.99"), sshd_entry("192.0.2.99")])
            .step(Wait::Append, vec![sshd_entry("192.0.2.98")]);
        let e = watch(&mut d, &mut script).unwrap_err();
        assert!(e.starts_with("backend permanently failed"), "{e}");
        assert_eq!(script.steps.len(), 1, "no further wait after the failure");
    }

    #[test]
    fn an_exit_request_ends_the_loop_cleanly() {
        let mut d = daemon(true);
        let mut script = Script::default().step(Wait::Append, vec![sshd_entry("192.0.2.7")]);
        d.watch(&mut script, None, &|| true, &|| false).expect("a clean exit");
        assert!(d.tracker.is_empty(), "nothing is read once exiting");
    }

    #[test]
    fn the_periodic_save_writes_the_state_file() {
        let path = scratch("periodic");
        let mut cfg = Config::default();
        cfg.state.path = path.clone();
        cfg.state.interval = Duration::from_nanos(1);
        let backend = Nft::new(Recorder::default(), &cfg, true);
        let mut d = Daemon::new(cfg, rules(), backend, true);
        let mut script = Script::default().step(Wait::Append, vec![sshd_entry("192.0.2.8")]);
        watch(&mut d, &mut script).unwrap_err();
        let text = std::fs::read_to_string(&path).expect("saved by the loop");
        assert!(text.contains("192.0.2.8"), "{text}");
        std::fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    #[test]
    fn the_cap_warning_is_edge_triggered() {
        let mut cfg = Config::default();
        cfg.state.max_records = 1;
        let backend = Nft::new(Recorder::default(), &cfg, true);
        let mut d = Daemon::new(cfg, rules(), backend, true);
        let mut script = Script::default()
            .step(Wait::Append, vec![sshd_entry("192.0.2.1"), sshd_entry("198.51.100.1")]);
        watch(&mut d, &mut script).unwrap_err();
        assert!(d.at_cap);
        assert_eq!(d.tracker.len(), 1);

        let mut quiet = Script::default().step(Wait::Timeout, vec![]);
        watch(&mut d, &mut quiet).unwrap_err();
        assert!(!d.at_cap, "a poll with nothing evicted clears it");
    }

    #[test]
    fn a_dump_request_is_taken_each_poll() {
        let mut d = daemon(true);
        let mut script = Script::default().step(Wait::Timeout, vec![]).step(Wait::Timeout, vec![]);
        let taken = std::cell::Cell::new(0);
        let take = || {
            taken.set(taken.get() + 1);
            true
        };
        d.watch(&mut script, None, &|| false, &take).unwrap_err();
        assert_eq!(taken.get(), 3, "once per wait, including the failing one");
    }

    fn managed(state: PathBuf, fail_next: &[&str]) -> Daemon<Nft<Recorder>> {
        let mut cfg = Config::default();
        cfg.state.path = state;
        let fail_next = fail_next.iter().map(|f| f.to_string()).collect();
        let backend = Nft::new(Recorder { fail_next, ..Default::default() }, &cfg, true);
        Daemon::new(cfg, rules(), backend, false)
    }

    fn sent(d: &Daemon<Nft<Recorder>>) -> Vec<String> {
        d.backend.runner.calls.iter().map(|c| c.args.join(" ")).collect()
    }

    #[test]
    fn an_unusable_backend_refuses_to_start() {
        let mut d = managed(PathBuf::new(), &["list"]);
        let mut script = Script::default();
        let e = d.run_with(&mut script, &|| false, &|| false).unwrap_err().to_string();
        assert!(e.contains("backend nft is not usable on this host"), "{e}");
        assert_eq!(sent(&d), ["list tables"], "no setup after a failed probe");
    }

    #[test]
    fn a_clean_exit_saves_then_tears_down() {
        let path = scratch("run-exit");
        let mut d = managed(path.clone(), &[]);
        let mut script = Script::default().step(Wait::Timeout, vec![]);
        d.run_with(&mut script, &|| true, &|| false).expect("a clean exit");
        assert_eq!(sent(&d), ["list tables", "-f -", "delete table inet flagger"]);
        assert!(path.exists(), "state saved on exit");
        std::fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    #[test]
    fn a_failed_teardown_is_only_a_warning() {
        let mut d = managed(PathBuf::new(), &["delete"]);
        let mut script = Script::default().step(Wait::Timeout, vec![]);
        d.run_with(&mut script, &|| true, &|| false).expect("teardown errors are not fatal");
        assert_eq!(sent(&d).last().unwrap(), "delete table inet flagger");
    }

    /// The offense history survives a failed loop; the ruleset is left in place.
    #[test]
    fn a_failed_loop_still_saves_and_skips_teardown() {
        let path = scratch("run-fail");
        let mut d = managed(path.clone(), &[]);
        let mut script = Script::default().step(Wait::Append, vec![sshd_entry("192.0.2.9")]);
        let e = d.run_with(&mut script, &|| false, &|| false).unwrap_err().to_string();
        assert_eq!(e, "end of script");
        let text = std::fs::read_to_string(&path).expect("saved on the error path");
        assert!(text.contains("192.0.2.9"), "{text}");
        assert!(!sent(&d).iter().any(|c| c.starts_with("delete")), "{:?}", sent(&d));
        std::fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    #[test]
    fn a_due_watchdog_ping_does_not_disturb_the_loop() {
        let mut d = daemon(true);
        let mut script = Script::default().step(Wait::Append, vec![sshd_entry("192.0.2.10")]);
        let e = d.watch(&mut script, Some(Duration::ZERO), &|| false, &|| false).unwrap_err();
        assert_eq!(e.to_string(), "end of script");
        assert_eq!(d.tracker.len(), 1);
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
