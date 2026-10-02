//! The state file: `/var/lib/flagger/state.toml`.
//!
//! tallow kept everything in RAM, so a restart forgot every score and every
//! offense count. With escalating and neighbourhood-stacked bans that matters
//! much more than it used to: a persistent offender could reset its own ladder
//! by waiting for a `systemctl restart`, and a reboot wiped every prefix's
//! history.
//!
//! ## Why the file stores time remaining, not timestamps
//!
//! The tracker's clock is `Instant`, which is CLOCK_MONOTONIC: its epoch is
//! boot. Seconds after a reboot there is no representable instant three days in
//! the past, so a file holding "last banned at T" cannot be turned back into an
//! `Instant` at all. Storing *remaining* time sidesteps that -- every value is a
//! deadline in the future, and rebuilds as `now + remaining`.
//!
//! Downtime is then the only thing left to account for, and that needs a wall
//! clock, so the file carries a `saved` stamp in UNIX seconds. On load the
//! elapsed wall time is subtracted from every remaining value, and whatever ran
//! out while flagger was not running does not come back.
//!
//! A wall clock that steps backwards (an NTP correction across a restart) would
//! otherwise produce a negative elapsed; that case is clamped to zero, which
//! costs at most a slightly over-long ban.
//!
//! ## Failure policy
//!
//! The cache is an optimisation, never a requirement. A missing, unreadable,
//! corrupt, or future-versioned file is a warning and an empty tracker -- it
//! must never stop the daemon starting, because the alternative is a host with
//! no filtering at all because of a bad cache file.

use std::error::Error as StdError;
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::allow::Cidr;
use crate::atomic;
use crate::duration;
use crate::tracker::{BanState, HostState, Snapshot, SubnetState};

/// Bumped when the meaning of a field changes. A file from the future is
/// ignored rather than guessed at.
pub const VERSION: u32 = 1;

#[derive(Debug)]
pub enum Error {
    Read { path: PathBuf, source: io::Error },
    Write { path: PathBuf, source: io::Error },
    Parse { path: PathBuf, source: toml::de::Error },
    Encode { source: toml::ser::Error },
    Version { path: PathBuf, found: u32 },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Read { path, source } => write!(f, "{}: {source}", path.display()),
            Error::Write { path, source } => write!(f, "{}: {source}", path.display()),
            Error::Parse { path, source } => write!(f, "{}: {source}", path.display()),
            Error::Encode { source } => write!(f, "encoding state: {source}"),
            Error::Version { path, found } => write!(
                f,
                "{}: state version {found}, this build understands {VERSION}",
                path.display()
            ),
        }
    }
}

impl StdError for Error {}

// --- the file ---------------------------------------------------------------

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    version: u32,
    /// UNIX seconds when this was written, for computing downtime.
    saved: u64,
    #[serde(default)]
    host: Vec<Host>,
    #[serde(default)]
    subnet: Vec<Net>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Host {
    ip: String,
    score: f32,
    offenses: u32,
    score_in: u64,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    ban_applied: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    ban_short_in: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    ban_ends_in: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    forget_in: Option<u64>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Net {
    prefix: String,
    bans: u32,
    forget_in: u64,
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Serialise a snapshot and write it atomically.
pub fn save(path: &Path, snap: &Snapshot) -> Result<(), Error> {
    let file = File {
        version: VERSION,
        saved: unix_now(),
        host: snap
            .hosts
            .iter()
            .map(|h| Host {
                ip: h.ip.to_string(),
                score: h.score,
                offenses: h.offenses,
                score_in: h.score_in,
                ban_applied: h.ban.map(|b| b.applied),
                ban_short_in: h.ban.map(|b| b.short_in),
                ban_ends_in: h.ban.map(|b| b.ends_in),
                forget_in: h.forget_in,
            })
            .collect(),
        subnet: snap
            .subnets
            .iter()
            .map(|s| Net {
                prefix: s.prefix.to_string(),
                bans: s.bans,
                forget_in: s.forget_in,
            })
            .collect(),
    };

    let text = toml::to_string(&file).map_err(|source| Error::Encode { source })?;

    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|source| Error::Write {
            path: parent.to_path_buf(),
            source,
        })?;
    }
    atomic::write(path, text.as_bytes()).map_err(|source| Error::Write {
        path: path.to_path_buf(),
        source,
    })
}

/// Read a file and age it by however long flagger was not running.
///
/// Returns `Ok(None)` when there is simply no file yet.
pub fn load(path: &Path) -> Result<Option<Snapshot>, Error> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(source) => return Err(Error::Read { path: path.to_path_buf(), source }),
    };

    let mut file: File = toml::from_str(&text)
        .map_err(|source| Error::Parse { path: path.to_path_buf(), source })?;

    if file.version != VERSION {
        return Err(Error::Version { path: path.to_path_buf(), found: file.version });
    }

    let clamped = clamp_scores(&mut file);
    if clamped > 0 {
        crate::notify::logwarn!(
            "{}: {clamped} saved score(s) not finite or negative, loaded as 0",
            path.display()
        );
    }

    Ok(Some(age(file, unix_now())))
}

/// Zero every score that is NaN, infinite or negative, keeping the rest of the
/// record (bans included); returns how many were zeroed.
fn clamp_scores(file: &mut File) -> usize {
    let mut n = 0;
    for h in &mut file.host {
        if !h.score.is_finite() || h.score < 0.0 {
            h.score = 0.0;
            n += 1;
        }
    }
    n
}

/// Subtract the downtime from every remaining value.
fn age(file: File, now_wall: u64) -> Snapshot {
    // A clock that stepped backwards yields no elapsed time rather than a
    // negative one; the cost is a ban that runs slightly long.
    let elapsed = now_wall.saturating_sub(file.saved);
    let left = |v: u64| v.saturating_sub(elapsed).min(duration::MAX_SECS);

    let hosts = file
        .host
        .iter()
        .filter_map(|h| {
            let ip = h.ip.parse().ok()?;
            let ban = match (h.ban_applied, h.ban_short_in, h.ban_ends_in) {
                (Some(applied), Some(short_in), Some(ends_in)) => {
                    let ends_in = left(ends_in);
                    // A ban that lapsed while we were down is gone, and so is
                    // the claim of being blocked that goes with it.
                    (ends_in > 0).then_some(BanState {
                        applied: applied.min(duration::MAX_SECS),
                        short_in: left(short_in),
                        ends_in,
                    })
                }
                _ => None,
            };
            let score_in = left(h.score_in);
            let forget_in = h.forget_in.map(left);

            // Nothing left on any clock: drop it rather than carrying a husk.
            if score_in == 0 && ban.is_none() && forget_in.unwrap_or(0) == 0 {
                return None;
            }
            Some(HostState {
                ip,
                // The score tier having lapsed means the score is spent, even
                // if the offense history survives it.
                score: if score_in == 0 { 0.0 } else { h.score },
                offenses: h.offenses,
                score_in,
                ban,
                forget_in,
            })
        })
        .collect();

    let subnets = file
        .subnet
        .iter()
        .filter_map(|s| {
            let forget_in = left(s.forget_in);
            if forget_in == 0 || s.bans == 0 {
                return None;
            }
            Some(SubnetState {
                prefix: Cidr::parse(&s.prefix).ok()?,
                bans: s.bans,
                forget_in,
            })
        })
        .collect();

    Snapshot { hosts, subnets }
}

/// Load, log rather than fail, and hand back an empty snapshot on any problem.
pub fn load_or_empty(path: &Path) -> Snapshot {
    use crate::notify::{loginfo, logwarn};
    match load(path) {
        Ok(Some(s)) => {
            loginfo!(
                "restored {} address(es) and {} subnet(s) from {}",
                s.hosts.len(),
                s.subnets.len(),
                path.display()
            );
            s
        }
        Ok(None) => Snapshot::default(),
        Err(e) => {
            // Never fatal: a bad cache must not leave a host unfiltered.
            logwarn!("ignoring state cache: {e}");
            Snapshot::default()
        }
    }
}

/// Age used by tests and by any caller that already knows the wall clock.
#[cfg(test)]
fn round_trip(snap: &Snapshot, downtime: u64) -> Snapshot {
    let file = File {
        version: VERSION,
        saved: 1_000_000,
        host: snap
            .hosts
            .iter()
            .map(|h| Host {
                ip: h.ip.to_string(),
                score: h.score,
                offenses: h.offenses,
                score_in: h.score_in,
                ban_applied: h.ban.map(|b| b.applied),
                ban_short_in: h.ban.map(|b| b.short_in),
                ban_ends_in: h.ban.map(|b| b.ends_in),
                forget_in: h.forget_in,
            })
            .collect(),
        subnet: snap
            .subnets
            .iter()
            .map(|s| Net { prefix: s.prefix.to_string(), bans: s.bans, forget_in: s.forget_in })
            .collect(),
    };
    let text = toml::to_string(&file).expect("encode");
    let parsed: File = toml::from_str(&text).expect("decode");
    age(parsed, 1_000_000 + downtime)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    fn ip(s: &str) -> IpAddr {
        s.parse().expect(s)
    }

    fn sample() -> Snapshot {
        Snapshot {
            hosts: vec![
                HostState {
                    ip: ip("203.0.113.5"),
                    score: 0.7,
                    offenses: 2,
                    score_in: 3000,
                    ban: Some(BanState { applied: 7200, short_in: 3600, ends_in: 7200 }),
                    forget_in: Some(7200 + 604800),
                },
                HostState {
                    ip: ip("2001:db8::1"),
                    score: 0.25,
                    offenses: 0,
                    score_in: 1800,
                    ban: None,
                    forget_in: None,
                },
            ],
            subnets: vec![SubnetState {
                prefix: Cidr::parse("203.0.113.0/24").unwrap(),
                bans: 3,
                forget_in: 604800,
            }],
        }
    }

    #[test]
    fn a_restart_costs_nothing() {
        let out = round_trip(&sample(), 0);
        assert_eq!(out, sample());
    }

    #[test]
    fn downtime_is_subtracted_from_every_clock() {
        let out = round_trip(&sample(), 600);
        let h = &out.hosts[0];
        assert_eq!(h.score_in, 2400);
        let b = h.ban.unwrap();
        assert_eq!(b.short_in, 3000);
        assert_eq!(b.ends_in, 6600);
        assert_eq!(b.applied, 7200, "the issued TTL is a fact, not a countdown");
        assert_eq!(h.forget_in, Some(7200 + 604800 - 600));
        assert_eq!(out.subnets[0].forget_in, 604800 - 600);
    }

    /// The reboot case: a ban that ran out while the machine was off must not
    /// come back, or a restart would silently extend it.
    #[test]
    fn a_ban_that_lapsed_during_downtime_does_not_return() {
        let out = round_trip(&sample(), 7300);
        let h = out.hosts.iter().find(|h| h.ip == ip("203.0.113.5")).expect("host survives");
        assert!(h.ban.is_none(), "the ban is over");
        assert_eq!(h.score_in, 0, "and its score tier lapsed too");
        assert_eq!(h.score, 0.0);
        // But the offense history outlives both, which is the whole point.
        assert_eq!(h.offenses, 2);
        assert!(h.forget_in.unwrap() > 0);
    }

    #[test]
    fn records_with_nothing_left_are_dropped() {
        // Longer than every clock in the sample, including forget.
        let out = round_trip(&sample(), 10_000_000);
        assert!(out.hosts.is_empty(), "{:?}", out.hosts);
        assert!(out.subnets.is_empty());
    }

    #[test]
    fn a_watched_but_unbanned_host_expires_on_its_score_clock() {
        let out = round_trip(&sample(), 2000);
        assert!(
            !out.hosts.iter().any(|h| h.ip == ip("2001:db8::1")),
            "score_in was 1800, so it should be gone"
        );
    }

    /// An NTP correction across a restart must not extend or void anything
    /// wildly; a backwards step yields zero elapsed, not a negative one.
    #[test]
    fn huge_clocks_in_the_file_are_clamped_and_restore_without_panic() {
        let file = File {
            version: VERSION,
            saved: 1_000_000,
            host: vec![Host {
                ip: "203.0.113.5".into(),
                score: 0.5,
                offenses: 1,
                score_in: u64::MAX,
                ban_applied: Some(u64::MAX),
                ban_short_in: Some(u64::MAX),
                ban_ends_in: Some(u64::MAX),
                forget_in: Some(u64::MAX),
            }],
            subnet: vec![],
        };
        let out = age(file, 1_000_000);
        let h = &out.hosts[0];
        assert_eq!(h.score_in, duration::MAX_SECS);
        assert_eq!(h.forget_in, Some(duration::MAX_SECS));
        let b = h.ban.as_ref().expect("ban kept");
        let max = duration::MAX_SECS;
        assert_eq!((b.applied, b.short_in, b.ends_in), (max, max, max));

        let mut t = crate::tracker::Tracker::from_config(&crate::config::Config::default());
        t.restore(out, std::time::Instant::now());
        assert_eq!(t.len(), 1);
    }

    #[test]
    fn a_backwards_clock_step_is_clamped() {
        let file = File {
            version: VERSION,
            saved: 2_000_000,
            host: vec![Host {
                ip: "203.0.113.5".into(),
                score: 0.5,
                offenses: 1,
                score_in: 3600,
                ban_applied: None,
                ban_short_in: None,
                ban_ends_in: None,
                forget_in: Some(3600),
            }],
            subnet: vec![],
        };
        // Wall clock is now *earlier* than when the file was written.
        let out = age(file, 1_000_000);
        assert_eq!(out.hosts[0].score_in, 3600, "no time is credited, none is lost");
    }

    #[test]
    fn non_finite_and_negative_scores_load_as_zero_and_keep_their_bans() {
        let dir = std::env::temp_dir().join(format!("flagger-nan-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("state.toml");
        let host = |ip: &str, score: &str| {
            format!(
                "[[host]]\nip = \"{ip}\"\nscore = {score}\noffenses = 1\nscore_in = 3600\n\
                 ban_applied = 7200\nban_short_in = 3600\nban_ends_in = 7200\n"
            )
        };
        let text = format!(
            "version = 1\nsaved = {}\n{}{}{}{}",
            unix_now(),
            host("192.0.2.1", "nan"),
            host("192.0.2.2", "inf"),
            host("192.0.2.3", "-5.0"),
            host("192.0.2.4", "0.5"),
        );
        std::fs::write(&path, text).unwrap();

        let mut file: File = toml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(clamp_scores(&mut file), 3);

        let out = load(&path).expect("load").expect("some");
        std::fs::remove_dir_all(&dir).ok();
        assert_eq!(out.hosts.len(), 4);
        for h in &out.hosts {
            let want = if h.ip == ip("192.0.2.4") { 0.5 } else { 0.0 };
            assert_eq!(h.score, want, "{}", h.ip);
            let b = h.ban.expect("the ban survives");
            assert_eq!(b.applied, 7200);
            assert!(b.ends_in > 7000 && b.short_in > 3400, "{b:?}");
        }
    }

    #[test]
    fn the_file_is_toml_and_readable() {
        let snap = sample();
        let dir = std::env::temp_dir().join(format!("flagger-state-{}", std::process::id()));
        let path = dir.join("state.toml");
        save(&path, &snap).expect("save");

        let text = std::fs::read_to_string(&path).expect("read back");
        assert!(text.contains("version = 1"), "{text}");
        assert!(text.contains("[[host]]"), "{text}");
        assert!(text.contains("203.0.113.5"), "{text}");
        assert!(text.contains("[[subnet]]"), "{text}");
        assert!(text.contains("203.0.113.0/24"), "{text}");

        let back = load(&path).expect("load").expect("some");
        assert_eq!(back.hosts.len(), 2);
        assert_eq!(back.subnets.len(), 1);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_missing_file_is_not_an_error() {
        assert!(load(Path::new("/nonexistent/flagger/state.toml")).expect("ok").is_none());
    }

    #[test]
    fn a_corrupt_file_is_reported_not_silently_accepted() {
        let dir = std::env::temp_dir().join(format!("flagger-bad-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("state.toml");
        std::fs::write(&path, "this is not toml {{{").unwrap();
        assert!(matches!(load(&path), Err(Error::Parse { .. })));
        // And the daemon's wrapper turns that into an empty tracker, not a stop.
        assert_eq!(load_or_empty(&path), Snapshot::default());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_file_from_a_future_version_is_refused() {
        let dir = std::env::temp_dir().join(format!("flagger-ver-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("state.toml");
        std::fs::write(&path, "version = 99\nsaved = 1\n").unwrap();
        assert!(matches!(load(&path), Err(Error::Version { found: 99, .. })));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn an_unknown_key_is_refused_rather_than_ignored() {
        let dir = std::env::temp_dir().join(format!("flagger-key-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("state.toml");
        std::fs::write(&path, "version = 1\nsaved = 1\nmystery = true\n").unwrap();
        assert!(matches!(load(&path), Err(Error::Parse { .. })));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn saving_creates_the_directory() {
        let dir = std::env::temp_dir().join(format!("flagger-mk-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        let path = dir.join("nested").join("state.toml");
        save(&path, &Snapshot::default()).expect("save should mkdir -p");
        assert!(path.exists());
        std::fs::remove_dir_all(&dir).ok();
    }
}

#[cfg(test)]
mod sizing {
    //! What the format costs per record.
    //!
    //! The file is read synchronously at startup and rewritten whole on every
    //! periodic save, so its size is an operational property, not an
    //! implementation detail. This pins the per-record cost so that adding a
    //! field is a visible decision rather than a surprise on a busy host.
    //!
    //! Measured on the full curve at the time of writing (v4, banned records
    //! with every field set):
    //!
    //! ```text
    //!    1,000 hosts     167 KB   save  20ms   load  75ms
    //!   10,000 hosts     1.7 MB   save 180ms   load 750ms
    //!  100,000 hosts      17 MB   save 1.8s    load 7.4s
    //! ```
    //!
    //! Below the cap the population is bounded by retention rather than by
    //! traffic: a banned address is held for its ban plus `escalate.forget` (up
    //! to 14 days on the defaults), and one merely scored for `expires` (one
    //! hour). `state.max_records` bounds it absolutely -- see
    //! `Tracker::enforce_cap`.

    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn a_record_costs_about_170_bytes() {
        const N: u32 = 1_000;
        let hosts = (0..N)
            .map(|i| HostState {
                ip: IpAddr::V4(Ipv4Addr::from(0x0b00_0000u32 + i)),
                score: 1.399_999_9,
                offenses: 3,
                score_in: 3592,
                ban: Some(BanState { applied: 28800, short_in: 14000, ends_in: 28000 }),
                forget_in: Some(632_800),
            })
            .collect();
        let snap = Snapshot { hosts, subnets: vec![] };

        let dir = std::env::temp_dir().join(format!("flagger-size-{}", std::process::id()));
        let path = dir.join("state.toml");
        save(&path, &snap).expect("save");
        let per = std::fs::metadata(&path).unwrap().len() / N as u64;
        std::fs::remove_dir_all(&dir).ok();

        assert!(
            (140..=200).contains(&per),
            "{per} bytes per record: the format changed size, which changes how \
             big this file gets on a busy host -- update the note above"
        );
    }
}
