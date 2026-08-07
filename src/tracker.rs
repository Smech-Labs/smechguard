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

use crate::allow::{AllowList, Cidr};
use crate::config::{Config, Escalate, Subnet};
use crate::duration;

/// What the caller should do about a match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Allowlisted, already banned, or scored but not over the threshold.
    Ignore,
    /// A rule-level `ban`: fires on every match, does not touch the score, and
    /// never counts as an offense.
    Throttle { ip: IpAddr, ttl: Duration },
    /// The score crossed 1.0.
    Ban {
        ip: IpAddr,
        ttl: Duration,
        /// This address's own ban count, 1-based.
        offense: u32,
        /// The prefix it was aggregated into, and how many bans its neighbours
        /// had already earned. Both None when subnet penalties are off.
        prefix: Option<Cidr>,
        neighbours: u32,
    },
}

// Every time in this module is a *deadline*, never an origin.
//
// That is what makes the state cache work across a reboot. `Instant` is
// CLOCK_MONOTONIC, so its epoch is boot: seconds after a restart there is no
// representable instant three days in the past, and reconstructing "last seen
// at T" from a saved file underflows. Deadlines are always now-or-later, so
// they rebuild as `now + remaining` and survive the gap. See state.rs.

#[derive(Debug, Clone, Copy)]
struct ActiveBan {
    /// The TTL handed to the firewall, which the ladder may have lengthened.
    /// Kept for reporting; the deadlines below are what the logic reads.
    applied: Duration,
    /// When the record must stop claiming to be blocked.
    ///
    /// Half the applied TTL, deliberately well before the firewall entry itself
    /// lapses. If it were the other way round, an address whose set entry had
    /// already expired would still hit the short circuit in `observe` and never
    /// be re-banned -- the bypass `data.c:prune()` guards against with the same
    /// halving.
    short_until: Instant,
    /// When the firewall entry itself lapses.
    ends_at: Instant,
}

impl ActiveBan {
    fn new(applied: Duration, now: Instant) -> ActiveBan {
        ActiveBan { applied, short_until: now + applied / 2, ends_at: now + applied }
    }

    fn ends(&self) -> Instant {
        self.ends_at
    }
}

#[derive(Debug)]
struct Record {
    score: f32,
    /// When the score tier lapses if nothing further is seen.
    score_until: Instant,
    ban: Option<ActiveBan>,
    /// Full bans so far. Survives the score tier; this is what escalates.
    offenses: u32,
    /// When the offense history may be dropped: the last ban's end plus
    /// `forget`. None until the address has actually been banned.
    forget_until: Option<Instant>,
}

impl Record {
    fn new(now: Instant, expires: Duration) -> Record {
        Record {
            score: 0.0,
            score_until: now + expires,
            ban: None,
            offenses: 0,
            forget_until: None,
        }
    }

    /// Retire a ban whose half-life has passed, resetting the score with it.
    ///
    /// Done lazily here as well as in `prune` so `observe` is correct no matter
    /// how long ago the last prune ran. Without the score reset, the residual
    /// >= 1.0 would re-ban the address on its very next message.
    fn refresh(&mut self, now: Instant) {
        if let Some(b) = self.ban {
            if now >= b.short_until {
                self.ban = None;
                self.score = 0.0;
            }
        }
    }

    fn blocked(&self) -> bool {
        self.ban.is_some()
    }
}

/// A tracker's contents in remaining-time form, for the state cache.
///
/// Deliberately free of `Instant`: this is what crosses a process boundary, and
/// what state.rs turns into a file.
#[derive(Debug, Default, PartialEq)]
pub struct Snapshot {
    pub hosts: Vec<HostState>,
    pub subnets: Vec<SubnetState>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct HostState {
    pub ip: IpAddr,
    pub score: f32,
    pub offenses: u32,
    /// Seconds until the score tier lapses.
    pub score_in: u64,
    pub ban: Option<BanState>,
    /// Seconds until the offense history may be dropped.
    pub forget_in: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BanState {
    /// The full TTL this ban was issued for, for reporting.
    pub applied: u64,
    /// Seconds until the record stops claiming to be blocked.
    pub short_in: u64,
    /// Seconds until the firewall entry lapses.
    pub ends_in: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubnetState {
    pub prefix: Cidr,
    pub bans: u32,
    pub forget_in: u64,
}

/// What a neighbourhood has earned so far.
#[derive(Debug, Default)]
struct SubnetRecord {
    /// Total full bans issued to hosts in this prefix.
    bans: u32,
    /// The last ban's end plus `forget`.
    forget_until: Option<Instant>,
}

pub struct Tracker {
    expires: Duration,
    escalate: Escalate,
    subnet: Subnet,
    allow: AllowList,
    /// Ceiling on tracked addresses, and separately on tracked networks.
    /// Zero means unlimited.
    max_records: usize,
    records: HashMap<IpAddr, Record>,
    subnets: HashMap<Cidr, SubnetRecord>,
}

impl Tracker {
    pub fn new(
        expires: Duration,
        escalate: Escalate,
        subnet: Subnet,
        allow: AllowList,
        max_records: usize,
    ) -> Tracker {
        Tracker {
            expires,
            escalate,
            subnet,
            allow,
            max_records,
            records: HashMap::new(),
            subnets: HashMap::new(),
        }
    }

    pub fn from_config(cfg: &Config) -> Tracker {
        Tracker::new(
            cfg.expires,
            cfg.escalate.clone(),
            cfg.subnet.clone(),
            cfg.allow.clone(),
            cfg.state.max_records,
        )
    }

    /// The neighbourhood an address is aggregated into, if enabled for its family.
    fn prefix_of(&self, ip: IpAddr) -> Option<Cidr> {
        self.subnet.width(ip).map(|w| Cidr::containing(ip, w))
    }

    /// Bans earned by *other* hosts in this address's prefix.
    ///
    /// Subtracting the address's own bans is what stops a single persistent bot
    /// from counting itself twice -- once through its own escalation ladder and
    /// again as its own bad neighbour.
    fn neighbours(&self, prefix: Option<Cidr>, own_offenses: u32) -> u32 {
        let Some(p) = prefix else { return 0 };
        self.subnets
            .get(&p)
            .map(|s| s.bans.saturating_sub(own_offenses))
            .unwrap_or(0)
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

        let prefix = self.prefix_of(ip);

        // Read the neighbourhood before taking the record mutably.
        let own = self.records.get(&ip).map(|r| r.offenses).unwrap_or(0);
        let neighbours = self.neighbours(prefix, own);
        let scale = self.subnet.scale(neighbours);

        let expires = self.expires;
        let rec = self.records.entry(ip).or_insert_with(|| Record::new(now, expires));
        rec.refresh(now);
        rec.score_until = now + expires;

        // Still inside the half-life of a live ban: the firewall is handling it.
        if rec.blocked() {
            return Action::Ignore;
        }

        // A multiplier, not a head start: any multiple of zero activity is
        // still zero, so a bad neighbourhood can never ban an address that has
        // done nothing itself. It only gets there sooner.
        rec.score += score * scale;

        if rec.score >= 1.0 {
            rec.offenses += 1;

            // The ladder rung stacks the neighbourhood's bans onto the
            // address's own, so block time grows exponentially with the
            // penalties a prefix has accumulated: a first offense in a prefix
            // that has already earned three bans starts at rung 4, not rung 1.
            let rung = rec.offenses.saturating_add(neighbours);
            let ttl = self.escalate.ttl(self.expires, rung);
            let forget_at = now + ttl + self.escalate.forget;

            rec.ban = Some(ActiveBan::new(ttl, now));
            rec.forget_until = Some(forget_at);
            let offense = rec.offenses;

            if let Some(p) = prefix {
                let s = self.subnets.entry(p).or_default();
                s.bans += 1;
                s.forget_until = Some(forget_at);
            }

            return Action::Ban { ip, ttl, offense, prefix, neighbours };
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
    pub fn prune(&mut self, now: Instant) -> usize {
        self.records.retain(|_, rec| {
            rec.refresh(now);

            if rec.blocked() {
                return true;
            }
            if rec.score > 0.0 && now < rec.score_until {
                return true;
            }
            match rec.forget_until {
                Some(until) if rec.offenses > 0 => now < until,
                _ => false,
            }
        });

        // A neighbourhood is forgotten on the same clock as a host, measured
        // from the end of the last ban in it. Without this the counter would
        // only ever climb, and a prefix that misbehaved once a year ago would
        // keep penalising whoever moved in since.
        self.subnets.retain(|_, s| match s.forget_until {
            Some(until) => now < until,
            None => false,
        });

        self.enforce_cap(now)
    }

    /// Drop the least valuable records once over `max_records`.
    ///
    /// Retention bounds how *long* a record lives, not how many there are: a
    /// hard enough scan yields arbitrarily many distinct addresses inside one
    /// `forget` window, and both the table and the file it is written to would
    /// grow without limit. Returns how many were evicted, so the caller can say
    /// so -- the tracker itself stays I/O-free.
    ///
    /// Value order, least valuable first: never-banned before banned, then
    /// fewer offenses, then less time left. A live ban is the last thing to go,
    /// because dropping one loses a ban that is currently in the firewall.
    fn enforce_cap(&mut self, now: Instant) -> usize {
        let max = self.max_records;
        if max == 0 {
            return 0;
        }

        let mut evicted = 0;

        if self.records.len() > max {
            let excess = self.records.len() - max;
            let mut ranked: Vec<(IpAddr, (bool, u32, Duration))> = self
                .records
                .iter()
                .map(|(ip, r)| {
                    let left = r
                        .forget_until
                        .unwrap_or(r.score_until)
                        .max(r.score_until)
                        .saturating_duration_since(now);
                    (*ip, (r.ban.is_some(), r.offenses, left))
                })
                .collect();
            ranked.sort_by_key(|e| e.1);
            for (ip, _) in ranked.into_iter().take(excess) {
                self.records.remove(&ip);
                evicted += 1;
            }
        }

        // Networks are capped on the same knob. An attacker rotating across
        // many IPv6 /64s creates a prefix record per /64, so this is not
        // hypothetical for v6.
        if self.subnets.len() > max {
            let excess = self.subnets.len() - max;
            let mut ranked: Vec<(Cidr, (u32, Duration))> = self
                .subnets
                .iter()
                .map(|(p, s)| {
                    let left = s
                        .forget_until
                        .map(|u| u.saturating_duration_since(now))
                        .unwrap_or_default();
                    (*p, (s.bans, left))
                })
                .collect();
            ranked.sort_by_key(|e| e.1);
            for (p, _) in ranked.into_iter().take(excess) {
                self.subnets.remove(&p);
                evicted += 1;
            }
        }

        evicted
    }

    /// Everything worth carrying across a restart, expressed as time *remaining*
    /// rather than as absolute instants -- see the note at the top of the module.
    pub fn snapshot(&self, now: Instant) -> Snapshot {
        let remaining = |deadline: Instant| -> u64 {
            deadline.saturating_duration_since(now).as_secs()
        };

        let hosts = self
            .records
            .iter()
            .filter(|(_, r)| r.score > 0.0 || r.offenses > 0 || r.ban.is_some())
            .map(|(ip, r)| HostState {
                ip: *ip,
                score: r.score,
                offenses: r.offenses,
                score_in: remaining(r.score_until),
                ban: r.ban.map(|b| BanState {
                    applied: b.applied.as_secs(),
                    short_in: remaining(b.short_until),
                    ends_in: remaining(b.ends_at),
                }),
                forget_in: r.forget_until.map(remaining),
            })
            .collect();

        let subnets = self
            .subnets
            .iter()
            .filter_map(|(p, s)| {
                s.forget_until.map(|until| SubnetState {
                    prefix: *p,
                    bans: s.bans,
                    forget_in: remaining(until),
                })
            })
            .filter(|s| s.forget_in > 0)
            .collect();

        Snapshot { hosts, subnets }
    }

    /// Rebuild from a snapshot whose remaining times already account for however
    /// long flagger was not running.
    ///
    /// Anything that ran out while we were down simply does not come back.
    /// Returns the number of host records restored.
    pub fn restore(&mut self, snap: Snapshot, now: Instant) -> usize {
        for h in snap.hosts {
            if h.score_in == 0 && h.forget_in.unwrap_or(0) == 0 && h.ban.is_none() {
                continue;
            }
            let mut rec = Record {
                score: h.score,
                score_until: now + Duration::from_secs(h.score_in),
                ban: h.ban.and_then(|b| {
                    (b.ends_in > 0).then(|| ActiveBan {
                        applied: Duration::from_secs(b.applied),
                        short_until: now + Duration::from_secs(b.short_in),
                        ends_at: now + Duration::from_secs(b.ends_in),
                    })
                }),
                offenses: h.offenses,
                forget_until: h.forget_in.map(|f| now + Duration::from_secs(f)),
            };
            // A ban whose half-life passed while we were down is retired here,
            // exactly as it would have been by a live prune.
            rec.refresh(now);
            if rec.score == 0.0 && rec.offenses == 0 && rec.ban.is_none() {
                continue;
            }
            self.records.insert(h.ip, rec);
        }

        for s in snap.subnets {
            if s.forget_in == 0 || s.bans == 0 {
                continue;
            }
            self.subnets.insert(
                s.prefix,
                SubnetRecord {
                    bans: s.bans,
                    forget_until: Some(now + Duration::from_secs(s.forget_in)),
                },
            );
        }

        self.records.len()
    }

    /// Bans still in force, with the time each has left.
    ///
    /// The caller must push these back into the firewall after a restart. A
    /// clean shutdown deletes the nft table, so without this a restored record
    /// would short-circuit `observe` as blocked while nothing was actually
    /// dropping its packets -- the same bypass the half-life rule exists to
    /// prevent, reintroduced through the back door.
    pub fn active_bans(&self, now: Instant) -> Vec<(IpAddr, Duration)> {
        self.records
            .iter()
            .filter_map(|(ip, r)| {
                let b = r.ban?;
                let left = b.ends_at.saturating_duration_since(now);
                (!left.is_zero()).then_some((*ip, left))
            })
            .collect()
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
            let hood = match self.prefix_of(*ip) {
                Some(p) => {
                    let n = self.neighbours(Some(p), rec.offenses);
                    format!(" {p} (+{n})")
                }
                None => String::new(),
            };
            let _ = writeln!(
                s,
                "  {ip:<40} score {:<5.2} offenses {:<4} {state}{hood}",
                rec.score, rec.offenses
            );
        }

        if !self.subnets.is_empty() {
            let mut hoods: Vec<(&Cidr, &SubnetRecord)> = self.subnets.iter().collect();
            hoods.sort_by_key(|(c, _)| c.to_string());
            let _ = writeln!(s, "{} tracked subnet(s)", hoods.len());
            for (p, rec) in hoods {
                let _ = writeln!(s, "  {p:<40} bans {}", rec.bans);
            }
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

    /// Subnet aggregation off: these cover host escalation on its own.
    fn no_subnet() -> Subnet {
        Subnet { v4: 0, v6: 0, multiplier: 0.0, max: 1.0 }
    }

    fn tracker(factor: u32) -> Tracker {
        Tracker::new(HOUR, esc(factor), no_subnet(), AllowList::defaults(), 0)
    }

    fn tracker_with(factor: u32, subnet: Subnet) -> Tracker {
        Tracker::new(HOUR, esc(factor), subnet, AllowList::defaults(), 0)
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
            Action::Ban { ip: a, ttl: HOUR, offense: 1, prefix: None, neighbours: 0 }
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
                Action::Ban { ip: a, ttl: *expect, offense, prefix: None, neighbours: 0 },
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
                Action::Ban { ip: a, ttl: *expect, offense: i as u32 + 1, prefix: None, neighbours: 0 }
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
                Action::Ban { ip: a, ttl: HOUR, offense, prefix: None, neighbours: 0 }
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
        let mut t = Tracker::new(secs(7 * 86400), escalate, no_subnet(), AllowList::defaults(), 0);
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
        let mut t = Tracker::new(HOUR, escalate, no_subnet(), AllowList::defaults(), 0);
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

    // --- per-subnet penalties ----------------------------------------------

    fn hood() -> Subnet {
        Subnet { v4: 24, v6: 64, multiplier: 0.5, max: 4.0 }
    }

    #[test]
    fn a_clean_neighbourhood_changes_nothing() {
        let mut t = tracker_with(2, hood());
        let now = Instant::now();
        let a = ip("203.0.113.5");
        for _ in 0..3 {
            assert_eq!(t.observe(a, 0.25, None, now), Action::Ignore);
        }
        match t.observe(a, 0.25, None, now) {
            Action::Ban { ttl, offense, neighbours, prefix, .. } => {
                assert_eq!(ttl, HOUR, "first offense, no neighbours: base ban");
                assert_eq!(offense, 1);
                assert_eq!(neighbours, 0);
                assert_eq!(prefix.unwrap().to_string(), "203.0.113.0/24");
            }
            other => panic!("expected a ban, got {other:?}"),
        }
    }

    /// The point of the feature: a *different* address in a prefix that has
    /// already earned bans is banned harder on its own first offense.
    #[test]
    fn a_neighbour_of_offenders_is_banned_longer_on_its_first_offense() {
        let mut t = tracker_with(2, hood());
        let now = Instant::now();

        // Three distinct hosts in 203.0.113.0/24 each earn a ban.
        for host in ["203.0.113.1", "203.0.113.2", "203.0.113.3"] {
            let a = ip(host);
            for _ in 0..4 {
                t.observe(a, 0.25, None, now);
            }
        }

        // A fourth arrives. Its score is scaled by 1 + 3*0.5 = 2.5, so 0.25
        // becomes 0.625 and two matches cross 1.0 instead of four.
        let d = ip("203.0.113.4");
        assert_eq!(t.observe(d, 0.25, None, now), Action::Ignore);
        match t.observe(d, 0.25, None, now) {
            Action::Ban { ttl, offense, neighbours, .. } => {
                assert_eq!(offense, 1, "it is this address's first ban");
                assert_eq!(neighbours, 3);
                // rung = 1 own + 3 neighbours = 4 -> 1h * 2^3 = 8h
                assert_eq!(ttl, secs(8 * 3600), "block time stacks exponentially");
            }
            other => panic!("expected a ban, got {other:?}"),
        }
    }

    #[test]
    fn a_different_subnet_is_unaffected() {
        let mut t = tracker_with(2, hood());
        let now = Instant::now();
        for host in ["203.0.113.1", "203.0.113.2", "203.0.113.3"] {
            let a = ip(host);
            for _ in 0..4 {
                t.observe(a, 0.25, None, now);
            }
        }

        // Same /16, different /24: no penalty at all.
        let far = ip("203.0.99.1");
        for _ in 0..3 {
            assert_eq!(t.observe(far, 0.25, None, now), Action::Ignore);
        }
        match t.observe(far, 0.25, None, now) {
            Action::Ban { ttl, neighbours, .. } => {
                assert_eq!(neighbours, 0);
                assert_eq!(ttl, HOUR);
            }
            other => panic!("expected a ban, got {other:?}"),
        }
    }

    /// One persistent bot must not count as its own bad neighbour: its repeat
    /// bans already escalate through its own ladder, and counting them twice
    /// would square the escalation.
    #[test]
    fn a_lone_repeat_offender_does_not_penalise_itself() {
        let mut t = tracker_with(2, hood());
        let mut now = Instant::now();
        let a = ip("203.0.113.7");

        for expect in [HOUR, secs(7200), secs(14400)] {
            let mut banned = None;
            for _ in 0..40 {
                if let Action::Ban { ttl, offense, neighbours, .. } =
                    t.observe(a, 0.25, None, now)
                {
                    banned = Some((ttl, offense, neighbours));
                    break;
                }
            }
            let (ttl, _, neighbours) = banned.expect("should ban");
            assert_eq!(neighbours, 0, "it is its own only offender");
            assert_eq!(ttl, expect, "plain host escalation, not squared");
            now += ttl + secs(1);
            t.prune(now);
        }
    }

    /// v6 is the case per-address tracking cannot handle: a /64 holds 2^64
    /// addresses, so every one an attacker rotates to looks brand new.
    #[test]
    fn v6_aggregates_by_64_so_rotation_does_not_reset_the_penalty() {
        let mut t = tracker_with(2, hood());
        let now = Instant::now();

        for host in ["2001:db8:1:2::1", "2001:db8:1:2::2", "2001:db8:1:2::3"] {
            let a = ip(host);
            for _ in 0..4 {
                t.observe(a, 0.25, None, now);
            }
        }

        // A brand-new address in the same /64.
        let fresh = ip("2001:db8:1:2:dead:beef:cafe:1");
        let mut got = None;
        for _ in 0..10 {
            if let Action::Ban { ttl, neighbours, prefix, .. } =
                t.observe(fresh, 0.25, None, now)
            {
                got = Some((ttl, neighbours, prefix));
                break;
            }
        }
        let (ttl, neighbours, prefix) = got.expect("should ban");
        assert_eq!(neighbours, 3);
        assert_eq!(prefix.unwrap().to_string(), "2001:db8:1:2::/64");
        assert_eq!(ttl, secs(8 * 3600));

        // A different /64 from the same /48 is a different neighbourhood.
        let other = ip("2001:db8:1:9::1");
        for _ in 0..3 {
            assert_eq!(t.observe(other, 0.25, None, now), Action::Ignore);
        }
    }

    /// The safety property, and the reason this is a multiplier rather than a
    /// starting score: any multiple of no activity is still no activity.
    #[test]
    fn neighbours_alone_never_ban_anybody() {
        let mut t = tracker_with(2, hood());
        let now = Instant::now();
        for host in ["203.0.113.1", "203.0.113.2", "203.0.113.3", "203.0.113.4"] {
            let a = ip(host);
            for _ in 0..4 {
                t.observe(a, 0.25, None, now);
            }
        }
        // An address in the worst neighbourhood on the host, which has done
        // nothing: it has no record, and no amount of pruning invents one.
        let innocent = ip("203.0.113.200");
        assert_eq!(t.score_of(innocent), 0.0);
        assert_eq!(t.offenses_of(innocent), 0);
        t.prune(now);
        assert_eq!(t.offenses_of(innocent), 0);
    }

    #[test]
    fn the_multiplier_is_capped() {
        let subnet = Subnet { v4: 24, v6: 64, multiplier: 0.5, max: 2.0 };
        assert_eq!(subnet.scale(0), 1.0);
        assert_eq!(subnet.scale(1), 1.5);
        assert_eq!(subnet.scale(2), 2.0);
        assert_eq!(subnet.scale(100), 2.0, "capped");
    }

    #[test]
    fn width_zero_disables_a_family() {
        let s = Subnet { v4: 0, v6: 64, multiplier: 0.5, max: 4.0 };
        assert_eq!(s.width(ip("203.0.113.1")), None);
        assert_eq!(s.width(ip("2001:db8::1")), Some(64));
    }

    #[test]
    fn disabling_subnets_reproduces_plain_host_escalation() {
        let mut t = tracker_with(2, no_subnet());
        let now = Instant::now();
        for host in ["203.0.113.1", "203.0.113.2", "203.0.113.3"] {
            let a = ip(host);
            for _ in 0..4 {
                t.observe(a, 0.25, None, now);
            }
        }
        let d = ip("203.0.113.4");
        for _ in 0..3 {
            assert_eq!(t.observe(d, 0.25, None, now), Action::Ignore);
        }
        match t.observe(d, 0.25, None, now) {
            Action::Ban { ttl, neighbours, prefix, .. } => {
                assert_eq!(ttl, HOUR);
                assert_eq!(neighbours, 0);
                assert_eq!(prefix, None);
            }
            other => panic!("expected a ban, got {other:?}"),
        }
    }

    /// A neighbourhood is forgotten on the same clock as a host, or the counter
    /// would only ever climb and a prefix that misbehaved once would penalise
    /// whoever moved in years later.
    #[test]
    fn subnet_history_is_forgotten_too() {
        let escalate = Escalate { factor: 2, max: secs(7 * 86400), forget: secs(86400) };
        let mut t = Tracker::new(HOUR, escalate, hood(), AllowList::defaults(), 0);
        let t0 = Instant::now();

        for host in ["203.0.113.1", "203.0.113.2"] {
            let a = ip(host);
            for _ in 0..4 {
                t.observe(a, 0.25, None, t0);
            }
        }
        assert_eq!(t.subnets.len(), 1);

        // Ban ends at t0+1h (offense 1) and t0+2h (rung 2 for the second host);
        // a day past the later of those, the neighbourhood is clean again.
        t.prune(t0 + secs(2 * 3600) + secs(86400) + secs(1));
        assert!(t.subnets.is_empty(), "the prefix should have been forgotten");

        let fresh = ip("203.0.113.9");
        let now = t0 + secs(2 * 3600) + secs(86400) + secs(2);
        for _ in 0..3 {
            assert_eq!(t.observe(fresh, 0.25, None, now), Action::Ignore);
        }
        match t.observe(fresh, 0.25, None, now) {
            Action::Ban { ttl, neighbours, .. } => {
                assert_eq!(neighbours, 0, "history was forgotten");
                assert_eq!(ttl, HOUR);
            }
            other => panic!("expected a ban, got {other:?}"),
        }
    }

    #[test]
    fn allowlisted_addresses_never_join_a_neighbourhood() {
        let mut t = tracker_with(2, hood());
        let now = Instant::now();
        for _ in 0..50 {
            t.observe(ip("10.1.2.3"), 1.0, None, now);
        }
        assert!(t.subnets.is_empty(), "an exempt address must not stain its /24");
    }

    #[test]
    fn dump_reports_the_neighbourhood() {
        let mut t = tracker_with(2, hood());
        let now = Instant::now();
        for host in ["203.0.113.1", "203.0.113.2"] {
            let a = ip(host);
            for _ in 0..4 {
                t.observe(a, 0.25, None, now);
            }
        }
        let s = t.dump(now);
        assert!(s.contains("203.0.113.0/24"), "{s}");
        assert!(s.contains("tracked subnet"), "{s}");
    }

    // --- the record cap -----------------------------------------------------

    fn capped(max: usize) -> Tracker {
        Tracker::new(HOUR, esc(2), no_subnet(), AllowList::defaults(), max)
    }

    /// Fill with distinct addresses, `banned` of which reach a ban.
    fn fill(t: &mut Tracker, total: u32, banned: u32, now: Instant) {
        for i in 0..total {
            let a = IpAddr::V4(std::net::Ipv4Addr::from(0x0b00_0000u32 + i));
            if i < banned {
                t.observe(a, 1.0, None, now);
            } else {
                t.observe(a, 0.25, None, now);
            }
        }
    }

    #[test]
    fn the_cap_bounds_the_table() {
        let mut t = capped(100);
        let now = Instant::now();
        fill(&mut t, 500, 0, now);
        assert_eq!(t.len(), 500, "nothing is dropped before a prune");

        let evicted = t.prune(now);
        assert_eq!(t.len(), 100);
        assert_eq!(evicted, 400);
    }

    /// Eviction has to be by value, not arbitrary: a live ban is in the
    /// firewall, and dropping its record loses the ban on the next restart.
    #[test]
    fn the_cap_evicts_the_least_valuable_first() {
        let mut t = capped(50);
        let now = Instant::now();
        // 50 banned, 450 merely watched.
        fill(&mut t, 500, 50, now);
        t.prune(now);

        assert_eq!(t.len(), 50);
        // Every survivor should be one of the banned ones.
        for i in 0..50u32 {
            let a = IpAddr::V4(std::net::Ipv4Addr::from(0x0b00_0000u32 + i));
            assert_eq!(t.offenses_of(a), 1, "banned address {i} should have survived");
        }
    }

    #[test]
    fn more_offenses_outrank_fewer() {
        let mut t = capped(2);
        let now = Instant::now();
        let a = ip("203.0.113.1");
        let b = ip("203.0.113.2");
        let c = ip("203.0.113.3");

        // `a` earns three bans, `b` one, `c` none.
        let mut at = now;
        for _ in 0..3 {
            t.observe(a, 1.0, None, at);
            at += HOUR + secs(1);
            t.prune(at);
        }
        t.observe(b, 1.0, None, at);
        t.observe(c, 0.25, None, at);

        t.prune(at);
        assert_eq!(t.len(), 2);
        assert_eq!(t.offenses_of(a), 3, "the worst offender must survive");
        assert_eq!(t.offenses_of(b), 1);
        assert_eq!(t.score_of(c), 0.0, "the never-banned one goes first");
    }

    #[test]
    fn zero_means_unlimited() {
        let mut t = capped(0);
        let now = Instant::now();
        fill(&mut t, 1000, 0, now);
        assert_eq!(t.prune(now), 0);
        assert_eq!(t.len(), 1000);
    }

    #[test]
    fn the_cap_does_not_fire_below_the_limit() {
        let mut t = capped(1000);
        let now = Instant::now();
        fill(&mut t, 100, 10, now);
        assert_eq!(t.prune(now), 0);
        assert_eq!(t.len(), 100);
    }

    /// An attacker rotating across IPv6 /64s makes a prefix record per /64, so
    /// the neighbourhood table needs the same backstop as the address table.
    #[test]
    fn networks_are_capped_too() {
        let subnet = Subnet { v4: 24, v6: 64, multiplier: 0.5, max: 4.0 };
        let mut t = Tracker::new(HOUR, esc(2), subnet, AllowList::defaults(), 10);
        let now = Instant::now();

        // 200 distinct /24s, one banned host in each.
        for i in 0..200u32 {
            let a = IpAddr::V4(std::net::Ipv4Addr::from(0x0b00_0000u32 + i * 256));
            t.observe(a, 1.0, None, now);
        }
        assert_eq!(t.subnets.len(), 200);
        t.prune(now);
        assert!(t.subnets.len() <= 10, "got {}", t.subnets.len());
        assert!(t.len() <= 10);
    }

    /// Expiry still does the ordinary work; the cap is only a backstop.
    #[test]
    fn expiry_runs_before_the_cap_is_needed() {
        let mut t = capped(1000);
        let now = Instant::now();
        fill(&mut t, 100, 0, now);
        // Everything here is score-only, so it lapses after `expires`.
        let evicted = t.prune(now + HOUR + secs(1));
        assert_eq!(evicted, 0, "these went on the retention clock, not the cap");
        assert!(t.is_empty());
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
