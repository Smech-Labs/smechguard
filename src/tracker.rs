//! The policy core: what happens when a rule matches an address.
//!
//! Pure and I/O-free by design. It owns no clock -- `now` is passed in -- and it
//! never touches a firewall; it returns an `Action` and the caller carries it
//! out. That is what makes the interesting logic testable as an ordinary user
//! with no journal, no root and no nft. tallow's equivalent (`block.c:find()`)
//! called into the backend directly, so its test suite could never reach it.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use crate::allow::AllowList;
use crate::config::{Config, Escalate};
use crate::duration;

/// What the caller should do about a match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Allowlisted, already banned, or scored but not over the threshold.
    Ignore,
    /// A rule-level `ban`: fires on every match, does not touch the score, and
    /// never counts as an offense.
    Throttle { ip: IpAddr, ttl: Duration },
    /// The score crossed 1.0. `offense` is 1-based and drives the ladder.
    Ban { ip: IpAddr, ttl: Duration, offense: u32 },
}

#[derive(Debug, Clone, Copy)]
struct ActiveBan {
    /// The TTL handed to the firewall, which the ladder may have lengthened.
    applied: Duration,
    started: Instant,
}

impl ActiveBan {
    /// When the record must stop claiming to be blocked.
    ///
    /// Half the applied TTL, deliberately well before the firewall entry itself
    /// lapses. If it were the other way round, an address whose set entry had
    /// already expired would still hit the short circuit in `observe` and never
    /// be re-banned -- the bypass `data.c:prune()` guards against with the same
    /// halving.
    fn short_circuit_until(&self) -> Instant {
        self.started + self.applied / 2
    }

    fn ends(&self) -> Instant {
        self.started + self.applied
    }
}

#[derive(Debug)]
struct Record {
    score: f32,
    last_seen: Instant,
    ban: Option<ActiveBan>,
    /// Full bans so far. Survives the score tier; this is what escalates.
    offenses: u32,
    /// End of the most recent ban, from which `forget` is measured.
    last_ban_end: Option<Instant>,
}

impl Record {
    fn new(now: Instant) -> Record {
        Record { score: 0.0, last_seen: now, ban: None, offenses: 0, last_ban_end: None }
    }

    /// Retire a ban whose half-life has passed, resetting the score with it.
    ///
    /// Done lazily here as well as in `prune` so `observe` is correct no matter
    /// how long ago the last prune ran. Without the score reset, the residual
    /// >= 1.0 would re-ban the address on its very next message.
    fn refresh(&mut self, now: Instant) {
        if let Some(b) = self.ban {
            if now >= b.short_circuit_until() {
                self.ban = None;
                self.score = 0.0;
            }
        }
    }

    fn blocked(&self) -> bool {
        self.ban.is_some()
    }
}

pub struct Tracker {
    expires: Duration,
    escalate: Escalate,
    allow: AllowList,
    records: HashMap<IpAddr, Record>,
}

impl Tracker {
    pub fn new(expires: Duration, escalate: Escalate, allow: AllowList) -> Tracker {
        Tracker { expires, escalate, allow, records: HashMap::new() }
    }

    pub fn from_config(cfg: &Config) -> Tracker {
        Tracker::new(cfg.expires, cfg.escalate.clone(), cfg.allow.clone())
    }

    /// Score one rule match against `ip`.
    pub fn observe(
        &mut self,
        ip: IpAddr,
        score: f32,
        ban: Option<Duration>,
        now: Instant,
    ) -> Action {
        if self.allow.contains(ip) {
            return Action::Ignore;
        }

        let rec = self.records.entry(ip).or_insert_with(|| Record::new(now));
        rec.refresh(now);
        rec.last_seen = now;

        // Still inside the half-life of a live ban: the firewall is handling it.
        if rec.blocked() {
            return Action::Ignore;
        }

        rec.score += score;

        if rec.score >= 1.0 {
            rec.offenses += 1;
            let ttl = self.escalate.ttl(self.expires, rec.offenses);
            rec.ban = Some(ActiveBan { applied: ttl, started: now });
            rec.last_ban_end = Some(now + ttl);
            return Action::Ban { ip, ttl, offense: rec.offenses };
        }

        match ban {
            Some(ttl) => Action::Throttle { ip, ttl },
            None => Action::Ignore,
        }
    }

    /// Drop records whose tiers have both lapsed.
    ///
    /// The score tier keeps tallow's lifetimes. The offense tier outlives it and
    /// is what the escalation ladder reads; evicting on the score clock alone
    /// would reset every offender to a first-timer and the ladder would never
    /// leave its first rung.
    pub fn prune(&mut self, now: Instant) {
        let expires = self.expires;
        let forget = self.escalate.forget;

        self.records.retain(|_, rec| {
            rec.refresh(now);

            if rec.blocked() {
                return true;
            }
            if rec.score > 0.0 && now < rec.last_seen + expires {
                return true;
            }
            match rec.last_ban_end {
                Some(end) if rec.offenses > 0 => now < end + forget,
                _ => false,
            }
        });
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Paired with `len` because clippy::len_without_is_empty asks for it; the
    /// daemon only ever reports the count.
    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// The SIGUSR1 dump. tallow had this too, but only behind -DDEBUG=1, which
    /// meant no shipped build ever had it.
    pub fn dump(&self, now: Instant) -> String {
        let mut rows: Vec<(&IpAddr, &Record)> = self.records.iter().collect();
        rows.sort_by_key(|(ip, _)| **ip);

        let mut s = format!("{} tracked address(es)\n", rows.len());
        for (ip, rec) in rows {
            let state = match rec.ban {
                Some(b) if now < b.ends() => {
                    format!("banned {} left", duration::format(b.ends() - now))
                }
                _ => "watching".to_string(),
            };
            let _ = writeln!(
                s,
                "  {ip:<40} score {:<5.2} offenses {:<4} {state}",
                rec.score, rec.offenses
            );
        }
        s
    }

    #[cfg(test)]
    fn score_of(&self, ip: IpAddr) -> f32 {
        self.records.get(&ip).map(|r| r.score).unwrap_or(0.0)
    }

    #[cfg(test)]
    fn offenses_of(&self, ip: IpAddr) -> u32 {
        self.records.get(&ip).map(|r| r.offenses).unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOUR: Duration = Duration::from_secs(3600);

    fn ip(s: &str) -> IpAddr {
        s.parse().expect(s)
    }

    fn esc(factor: u32) -> Escalate {
        Escalate {
            factor,
            max: Duration::from_secs(7 * 86400),
            forget: Duration::from_secs(7 * 86400),
        }
    }

    fn tracker(factor: u32) -> Tracker {
        Tracker::new(HOUR, esc(factor), AllowList::defaults())
    }

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    // --- scoring ------------------------------------------------------------

    #[test]
    fn a_single_low_score_does_nothing() {
        let mut t = tracker(2);
        let t0 = Instant::now();
        assert_eq!(t.observe(ip("192.0.2.1"), 0.2, None, t0), Action::Ignore);
        assert_eq!(t.score_of(ip("192.0.2.1")), 0.2);
    }

    #[test]
    fn score_accumulates_to_a_ban() {
        let mut t = tracker(2);
        let t0 = Instant::now();
        let a = ip("192.0.2.1");

        // 0.25 is exact in binary, so this tests the threshold and not float
        // rounding: three matches sit below 1.0, the fourth reaches it.
        for i in 1..=3 {
            assert_eq!(t.observe(a, 0.25, None, t0), Action::Ignore, "match {i}");
        }
        assert_eq!(
            t.observe(a, 0.25, None, t0),
            Action::Ban { ip: a, ttl: HOUR, offense: 1 }
        );
    }

    /// tallow's own sshd rules use 0.2, which is not representable in binary.
    /// Whether five matches land on 0.9999... or 1.0000... decides whether the
    /// ban falls on the fifth or the sixth, so pin the real answer rather than
    /// leave it to chance.
    #[test]
    fn the_shipped_score_of_0_2_bans_on_the_fifth_match() {
        let mut t = tracker(2);
        let t0 = Instant::now();
        let a = ip("192.0.2.1");

        for i in 1..=4 {
            assert_eq!(t.observe(a, 0.2, None, t0), Action::Ignore, "match {i}");
        }
        assert!(matches!(t.observe(a, 0.2, None, t0), Action::Ban { .. }));
    }

    #[test]
    fn allowlisted_addresses_are_never_scored() {
        let mut t = tracker(2);
        let t0 = Instant::now();
        for _ in 0..100 {
            assert_eq!(t.observe(ip("127.0.0.1"), 10.0, Some(secs(10)), t0), Action::Ignore);
        }
        assert!(t.is_empty(), "an allowlisted address gets no record at all");
    }

    // --- throttles ----------------------------------------------------------

    #[test]
    fn a_rule_ban_throttles_without_scoring_an_offense() {
        let mut t = tracker(2);
        let t0 = Instant::now();
        let a = ip("192.0.2.1");

        assert_eq!(
            t.observe(a, 0.1, Some(secs(10)), t0),
            Action::Throttle { ip: a, ttl: secs(10) }
        );
        assert_eq!(t.offenses_of(a), 0, "a throttle is not an offense");
    }

    /// A throttle fires on every match by design, so counting them would run an
    /// address up the ladder in seconds.
    #[test]
    fn many_throttles_never_escalate() {
        let mut t = tracker(2);
        let t0 = Instant::now();
        let a = ip("192.0.2.1");

        for i in 0..50 {
            let at = t0 + secs(i);
            // Score stays under the threshold the whole time.
            let action = t.observe(a, 0.001, Some(secs(10)), at);
            assert_eq!(action, Action::Throttle { ip: a, ttl: secs(10) });
        }
        assert_eq!(t.offenses_of(a), 0);
    }

    /// Crossing the threshold outranks the rule's own ban: the full ban is
    /// longer and sets the blocked state, which a throttle deliberately does not.
    #[test]
    fn a_ban_wins_over_a_throttle_on_the_same_match() {
        let mut t = tracker(2);
        let t0 = Instant::now();
        let a = ip("192.0.2.1");
        assert!(matches!(
            t.observe(a, 1.0, Some(secs(10)), t0),
            Action::Ban { ttl, .. } if ttl == HOUR
        ));
    }

    // --- the blocked short circuit -----------------------------------------

    #[test]
    fn a_banned_address_is_ignored_until_the_half_life() {
        let mut t = tracker(2);
        let t0 = Instant::now();
        let a = ip("192.0.2.1");

        assert!(matches!(t.observe(a, 1.0, None, t0), Action::Ban { .. }));
        // Anywhere inside the first half hour, nothing more happens.
        for at in [t0, t0 + secs(1), t0 + secs(1799)] {
            assert_eq!(t.observe(a, 1.0, Some(secs(10)), at), Action::Ignore);
        }
        assert_eq!(t.offenses_of(a), 1, "no double counting inside the window");
    }

    /// The rule tallow's prune() comment is about: the record must stop claiming
    /// to be blocked before the firewall entry lapses, or the address is free
    /// while flagger still thinks it is covered.
    #[test]
    fn the_short_circuit_clears_at_half_the_applied_ttl_not_the_full_one() {
        let mut t = tracker(2);
        let t0 = Instant::now();
        let a = ip("192.0.2.1");

        assert!(matches!(t.observe(a, 1.0, None, t0), Action::Ban { .. }));

        // At 30m01s -- half of the 1h ban -- scoring resumes from zero.
        let at = t0 + secs(1801);
        assert_eq!(t.observe(a, 0.25, None, at), Action::Ignore);
        assert_eq!(t.score_of(a), 0.25, "the score restarts, it does not resume");
    }

    #[test]
    fn re_offending_after_the_half_life_needs_a_full_fresh_threshold() {
        let mut t = tracker(2);
        let t0 = Instant::now();
        let a = ip("192.0.2.1");

        assert!(matches!(t.observe(a, 1.0, None, t0), Action::Ban { .. }));
        let at = t0 + secs(1801);

        for _ in 0..3 {
            assert_eq!(t.observe(a, 0.25, None, at), Action::Ignore);
        }
        assert!(matches!(
            t.observe(a, 0.25, None, at),
            Action::Ban { offense: 2, .. }
        ));
    }

    // --- escalation ---------------------------------------------------------

    /// Walk an address up the ladder and check every rung.
    #[test]
    fn repeat_offenders_are_banned_for_longer_each_time() {
        let mut t = tracker(2);
        let mut now = Instant::now();
        let a = ip("192.0.2.1");
        let want = [HOUR, secs(7200), secs(14400), secs(28800), secs(57600)];

        for (i, expect) in want.iter().enumerate() {
            let offense = i as u32 + 1;
            assert_eq!(
                t.observe(a, 1.0, None, now),
                Action::Ban { ip: a, ttl: *expect, offense },
                "offense {offense}"
            );
            // Come back just after this ban's own expiry.
            now += *expect + secs(1);
            t.prune(now);
        }
    }

    #[test]
    fn quadrupling_is_a_config_change_only() {
        let mut t = tracker(4);
        let mut now = Instant::now();
        let a = ip("192.0.2.1");
        for (i, expect) in [HOUR, secs(14400), secs(57600)].iter().enumerate() {
            assert_eq!(
                t.observe(a, 1.0, None, now),
                Action::Ban { ip: a, ttl: *expect, offense: i as u32 + 1 }
            );
            now += *expect + secs(1);
            t.prune(now);
        }
    }

    #[test]
    fn factor_one_reproduces_tallows_flat_bans() {
        let mut t = tracker(1);
        let mut now = Instant::now();
        let a = ip("192.0.2.1");
        for offense in 1..=6 {
            assert_eq!(
                t.observe(a, 1.0, None, now),
                Action::Ban { ip: a, ttl: HOUR, offense }
            );
            now += HOUR + secs(1);
            t.prune(now);
        }
    }

    /// The whole reason for the offense tier. With tallow's single lifetime the
    /// record would be gone by now and this would read as offense 1 forever.
    #[test]
    fn offense_history_survives_the_score_tier() {
        let mut t = tracker(2);
        let t0 = Instant::now();
        let a = ip("192.0.2.1");

        assert!(matches!(t.observe(a, 1.0, None, t0), Action::Ban { offense: 1, .. }));

        // Well past `expires`, so the score tier has certainly lapsed.
        let later = t0 + secs(3 * 3600);
        t.prune(later);
        assert_eq!(t.len(), 1, "the record must outlive its score");
        assert_eq!(t.score_of(a), 0.0);
        assert_eq!(t.offenses_of(a), 1);

        assert!(matches!(
            t.observe(a, 1.0, None, later),
            Action::Ban { offense: 2, .. }
        ));
    }

    #[test]
    fn history_is_dropped_after_forget() {
        let mut t = tracker(2);
        let t0 = Instant::now();
        let a = ip("192.0.2.1");

        assert!(matches!(t.observe(a, 1.0, None, t0), Action::Ban { .. }));

        // forget runs from when the ban *ended*, so at ban_end + forget - 1s the
        // record is still there ...
        let ban_end = t0 + HOUR;
        t.prune(ban_end + secs(7 * 86400) - secs(1));
        assert_eq!(t.len(), 1);

        // ... and a second later it is not.
        t.prune(ban_end + secs(7 * 86400) + secs(1));
        assert!(t.is_empty());
    }

    /// Measuring `forget` from the ban's start instead would drop the history
    /// the instant the longest possible ban lapsed.
    #[test]
    fn forget_is_measured_from_the_end_of_the_ban_not_the_start() {
        let escalate = Escalate { factor: 2, max: secs(7 * 86400), forget: secs(7 * 86400) };
        let mut t = Tracker::new(secs(7 * 86400), escalate, AllowList::defaults());
        let t0 = Instant::now();
        let a = ip("192.0.2.1");

        // A 7d ban with a 7d forget.
        assert!(matches!(t.observe(a, 1.0, None, t0), Action::Ban { .. }));

        // The moment the ban lapses, the history must still be there.
        t.prune(t0 + secs(7 * 86400) + secs(1));
        assert_eq!(t.len(), 1, "a released offender is not immediately forgotten");
        assert_eq!(t.offenses_of(a), 1);
    }

    #[test]
    fn the_ladder_respects_its_ceiling() {
        let escalate = Escalate { factor: 2, max: secs(4 * 3600), forget: secs(86400) };
        let mut t = Tracker::new(HOUR, escalate, AllowList::defaults());
        let mut now = Instant::now();
        let a = ip("192.0.2.1");

        for expect in [HOUR, secs(7200), secs(14400), secs(14400), secs(14400)] {
            assert!(matches!(
                t.observe(a, 1.0, None, now),
                Action::Ban { ttl, .. } if ttl == expect
            ));
            now += expect + secs(1);
            t.prune(now);
        }
    }

    // --- pruning ------------------------------------------------------------

    #[test]
    fn a_watched_but_never_banned_address_expires_on_the_score_clock() {
        let mut t = tracker(2);
        let t0 = Instant::now();
        let a = ip("192.0.2.1");

        assert_eq!(t.observe(a, 0.25, None, t0), Action::Ignore);
        t.prune(t0 + HOUR - secs(1));
        assert_eq!(t.len(), 1);
        t.prune(t0 + HOUR + secs(1));
        assert!(t.is_empty(), "no offense tier means the score clock is the whole story");
    }

    #[test]
    fn activity_keeps_a_watched_record_alive() {
        let mut t = tracker(2);
        let t0 = Instant::now();
        let a = ip("192.0.2.1");

        t.observe(a, 0.25, None, t0);
        // Seen again just before it would have expired.
        let again = t0 + HOUR - secs(1);
        t.observe(a, 0.25, None, again);
        t.prune(t0 + HOUR + secs(1));
        assert_eq!(t.len(), 1);
    }

    #[test]
    fn prune_keeps_a_currently_banned_record() {
        let mut t = tracker(2);
        let t0 = Instant::now();
        let a = ip("192.0.2.1");

        assert!(matches!(t.observe(a, 1.0, None, t0), Action::Ban { .. }));
        t.prune(t0 + secs(60));
        assert_eq!(t.len(), 1);
    }

    #[test]
    fn prune_on_an_empty_tracker_is_fine() {
        let mut t = tracker(2);
        t.prune(Instant::now());
        assert!(t.is_empty());
    }

    // --- both families ------------------------------------------------------

    #[test]
    fn v6_is_tracked_separately_from_v4() {
        let mut t = tracker(2);
        let t0 = Instant::now();
        let v4 = ip("192.0.2.1");
        let v6 = ip("2001:db8::1");

        t.observe(v4, 0.5, None, t0);
        t.observe(v6, 0.5, None, t0);
        assert_eq!(t.len(), 2);
        assert_eq!(t.score_of(v4), 0.5);
        assert_eq!(t.score_of(v6), 0.5);
    }

    #[test]
    fn dump_reports_state() {
        let mut t = tracker(2);
        let t0 = Instant::now();
        let a = ip("192.0.2.1");
        t.observe(a, 1.0, None, t0);
        t.observe(ip("192.0.2.2"), 0.25, None, t0);

        let s = t.dump(t0 + secs(60));
        assert!(s.contains("2 tracked"), "{s}");
        assert!(s.contains("192.0.2.1"), "{s}");
        assert!(s.contains("banned"), "{s}");
        assert!(s.contains("offenses 1"), "{s}");
        assert!(s.contains("watching"), "{s}");
    }
}
