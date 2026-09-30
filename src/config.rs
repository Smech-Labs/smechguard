//! `/etc/flagger/flagger.toml`.
//!
//! tallow's config was a `key=value` file parsed with `strtok`, with no error
//! reporting at all: an unrecognised key, a misspelled one, or a value that
//! failed to parse were all silently ignored, and `whitelist=10.` quietly became
//! a string-prefix rule. Here every key is known, every value is validated, and
//! `--check` prints the result back so an admin can see what was actually read.

use std::error::Error as StdError;
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;

use crate::allow::{self, AllowList};
use crate::duration;

#[derive(Debug)]
pub enum Error {
    Read { path: PathBuf, source: io::Error },
    Parse { path: PathBuf, source: toml::de::Error },
    Duration { path: PathBuf, key: &'static str, source: duration::ParseError },
    Allow { path: PathBuf, source: allow::ParseError },
    Invalid { path: PathBuf, msg: String },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Read { path, source } => write!(f, "{}: {source}", path.display()),
            Error::Parse { path, source } => write!(f, "{}: {source}", path.display()),
            Error::Duration { path, key, source } => {
                write!(f, "{}: {key}: {source}", path.display())
            }
            Error::Allow { path, source } => write!(f, "{}: allow: {source}", path.display()),
            Error::Invalid { path, msg } => write!(f, "{}: {msg}", path.display()),
        }
    }
}

impl StdError for Error {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ipv6 {
    /// Probe /proc/sys/net/ipv6, as tallow does.
    Auto,
    On,
    Off,
}

impl Ipv6 {
    /// Whether to create the v6 set and score v6 addresses.
    ///
    /// `Auto` probes /proc/sys/net/ipv6 exactly as tallow's `access(..., R_OK |
    /// X_OK)` did. Note that tallow tracked and logged v6 addresses even with v6
    /// disabled, and only skipped the actual block; flagger does the same.
    pub fn resolve(self) -> bool {
        match self {
            Ipv6::On => true,
            Ipv6::Off => false,
            Ipv6::Auto => Path::new("/proc/sys/net/ipv6").is_dir(),
        }
    }
}

impl fmt::Display for Ipv6 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Ipv6::Auto => "auto",
            Ipv6::On => "true",
            Ipv6::Off => "false",
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Escalate {
    /// Each further ban is this many times the last. 1 means no escalation,
    /// which is tallow's behavior exactly.
    pub factor: u32,
    pub max: Duration,
    /// Quiet time after a ban *ends* before the offense history is dropped.
    pub forget: Duration,
}

impl Escalate {
    /// Ban length for the n-th offense (n is 1-based).
    ///
    /// `min(base * factor^(n-1), max)`, saturating rather than overflowing --
    /// with factor 4 and a 1h base, `base * factor^20` leaves u64 seconds well
    /// behind, and the ceiling makes the result meaningless long before then.
    pub fn ttl(&self, base: Duration, offense: u32) -> Duration {
        let max = self.max.as_secs();
        if self.factor <= 1 {
            return Duration::from_secs(base.as_secs().min(max));
        }

        let mut secs = base.as_secs();
        for _ in 1..offense.max(1) {
            secs = secs.saturating_mul(self.factor as u64);
            if secs >= max {
                return self.max;
            }
        }
        Duration::from_secs(secs.min(max))
    }

    /// The first `n` rungs, for `--check` to print.
    pub fn ladder(&self, base: Duration, n: u32) -> Vec<Duration> {
        (1..=n).map(|i| self.ttl(base, i)).collect()
    }
}

/// Guilt by neighbourhood.
///
/// Abuse clusters: a host that starts probing from a prefix which has already
/// produced bans is very rarely a coincidence. Each prior ban in the prefix
/// both scales a member's score and adds a rung to its ban-length ladder, so
/// block time grows exponentially as penalties stack up in a neighbourhood.
///
/// The safety property is structural rather than a cap: the penalty is a
/// *multiplier*, and any multiple of zero activity is still zero. flagger can
/// never ban an address that has done nothing itself, however bad its
/// neighbours are.
#[derive(Debug, Clone, PartialEq)]
pub struct Subnet {
    /// IPv4 aggregation width. 0 disables it for v4.
    pub v4: u8,
    /// IPv6 aggregation width. 0 disables it for v6.
    ///
    /// /64 by default because that is the standard single allocation: one
    /// customer, often one machine. Per-address tracking is close to useless
    /// against v6, where an attacker holding a /64 has 2^64 addresses to rotate
    /// through and every one of them looks brand new.
    pub v6: u8,
    /// Score gain per ban already issued to a *neighbour* in the prefix, so
    /// score becomes `score * (1 + neighbours * multiplier)`.
    pub multiplier: f32,
    /// Ceiling on that multiplier.
    pub max: f32,
}

impl Default for Subnet {
    fn default() -> Self {
        Subnet { v4: 24, v6: 64, multiplier: 0.5, max: 4.0 }
    }
}

impl Subnet {
    /// The aggregation width for an address's family, or None when disabled.
    pub fn width(&self, ip: std::net::IpAddr) -> Option<u8> {
        let w = match ip {
            std::net::IpAddr::V4(_) => self.v4,
            std::net::IpAddr::V6(_) => self.v6,
        };
        (w > 0).then_some(w)
    }

    /// `1 + neighbours * multiplier`, capped at `max`.
    pub fn scale(&self, neighbours: u32) -> f32 {
        if neighbours == 0 || self.multiplier <= 0.0 {
            return 1.0;
        }
        (1.0 + neighbours as f32 * self.multiplier).min(self.max)
    }
}

/// Where the tracker's contents survive a restart.
///
/// /var/lib, the FHS home for variable state that is meant to persist. flagger
/// could rebuild this by watching the journal again, which is what would argue
/// for /var/cache -- but rebuilding takes as long as the offenders take to come
/// back, and in the meantime every one of them has a clean ladder. Surviving a
/// cache purge is the point, so it lives with state rather than with caches.
/// The unit's `StateDirectory=flagger` is what makes the directory writable
/// under `ProtectSystem=strict`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct State {
    /// Empty disables persistence entirely.
    pub path: PathBuf,
    /// How often to write while running, insuring against an unclean shutdown.
    /// Zero saves only on exit.
    pub interval: Duration,
    /// Ceiling on tracked addresses, and separately on tracked networks.
    ///
    /// Retention alone bounds how *long* a record lives, not how many there
    /// are: a hard enough scan produces arbitrarily many distinct addresses
    /// inside one `escalate.forget` window, and the file is read synchronously
    /// at startup. This is the backstop. Zero means unlimited.
    pub max_records: usize,
}

impl Default for State {
    fn default() -> Self {
        State {
            path: "/var/lib/flagger/state.toml".into(),
            interval: Duration::from_secs(900),
            // ~4 MB and under two seconds to load; see flagger.toml(5).
            max_records: 25_000,
        }
    }
}

impl State {
    pub fn enabled(&self) -> bool {
        !self.path.as_os_str().is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Paths {
    pub nft: PathBuf,
}

impl Default for Paths {
    fn default() -> Self {
        Paths { nft: "/usr/sbin/nft".into() }
    }
}

#[derive(Debug, Clone)]
pub struct Config {
    /// Score-record lifetime, and the ban length for a first offense.
    pub expires: Duration,
    pub ipv6: Ipv6,
    pub manage_rules: bool,
    pub allow: AllowList,
    pub escalate: Escalate,
    pub subnet: Subnet,
    pub state: State,
    pub paths: Paths,
    /// Where this came from, or the default path if no file was present.
    pub source: PathBuf,
    pub from_file: bool,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            expires: Duration::from_secs(3600),
            ipv6: Ipv6::Auto,
            manage_rules: true,
            allow: AllowList::defaults(),
            escalate: Escalate {
                factor: 2,
                max: Duration::from_secs(7 * 86400),
                forget: Duration::from_secs(7 * 86400),
            },
            subnet: Subnet::default(),
            state: State::default(),
            paths: Paths::default(),
            source: PathBuf::from(crate::args::DEFAULT_CONFIG),
            from_file: false,
        }
    }
}

// --- the wire format -------------------------------------------------------
//
// Separate from Config so every key can be optional and unknown keys can be
// rejected. deny_unknown_fields is the whole point: a typo in tallow's config
// was silently ignored, and the admin found out when an attacker was not banned.

/// `duration::Spec` plus the file and key, so an error can say where it came from.
fn resolve(spec: &duration::Spec, path: &Path, key: &'static str) -> Result<Duration, Error> {
    spec.resolve()
        .map_err(|source| Error::Duration { path: path.to_path_buf(), key, source })
}

#[derive(Deserialize)]
#[serde(untagged)]
enum RawIpv6 {
    Bool(bool),
    Text(String),
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RawEscalate {
    factor: Option<u32>,
    max: Option<duration::Spec>,
    forget: Option<duration::Spec>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RawSubnet {
    v4: Option<u8>,
    v6: Option<u8>,
    multiplier: Option<f32>,
    max: Option<f32>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RawState {
    path: Option<PathBuf>,
    interval: Option<duration::Spec>,
    max_records: Option<usize>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RawPaths {
    nft: Option<PathBuf>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Raw {
    expires: Option<duration::Spec>,
    ipv6: Option<RawIpv6>,
    manage_rules: Option<bool>,
    allow: Option<Vec<String>>,
    escalate: Option<RawEscalate>,
    subnet: Option<RawSubnet>,
    state: Option<RawState>,
    paths: Option<RawPaths>,
}

impl Config {
    /// Read `path`. A missing file is only acceptable when the admin did not ask
    /// for it by name: `--config /nope` is an error, an absent
    /// `/etc/flagger/flagger.toml` is a config of pure defaults.
    pub fn load(path: &Path, explicit: bool) -> Result<Config, Error> {
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == io::ErrorKind::NotFound && !explicit => {
                return Ok(Config { source: path.to_path_buf(), ..Config::default() });
            }
            Err(source) => return Err(Error::Read { path: path.to_path_buf(), source }),
        };
        Config::from_str(&text, path)
    }

    pub fn from_str(text: &str, path: &Path) -> Result<Config, Error> {
        let raw: Raw = toml::from_str(text)
            .map_err(|source| Error::Parse { path: path.to_path_buf(), source })?;

        let d = Config::default();

        let expires = match raw.expires {
            Some(ref r) => resolve(r, path, "expires")?,
            None => d.expires,
        };

        let ipv6 = match raw.ipv6 {
            None => d.ipv6,
            Some(RawIpv6::Bool(true)) => Ipv6::On,
            Some(RawIpv6::Bool(false)) => Ipv6::Off,
            Some(RawIpv6::Text(s)) if s == "auto" => Ipv6::Auto,
            Some(RawIpv6::Text(s)) => {
                return Err(Error::Invalid {
                    path: path.to_path_buf(),
                    msg: format!("ipv6: expected true, false or \"auto\", got \"{s}\""),
                });
            }
        };

        let allow = match raw.allow {
            Some(entries) => AllowList::parse(&entries)
                .map_err(|source| Error::Allow { path: path.to_path_buf(), source })?,
            None => d.allow,
        };

        let re = raw.escalate.unwrap_or_default();
        let escalate = Escalate {
            factor: re.factor.unwrap_or(d.escalate.factor),
            max: match re.max {
                Some(ref r) => resolve(r, path, "escalate.max")?,
                None => d.escalate.max,
            },
            forget: match re.forget {
                Some(ref r) => resolve(r, path, "escalate.forget")?,
                None => d.escalate.forget,
            },
        };

        let rs = raw.subnet.unwrap_or_default();
        let subnet = Subnet {
            v4: rs.v4.unwrap_or(d.subnet.v4),
            v6: rs.v6.unwrap_or(d.subnet.v6),
            multiplier: rs.multiplier.unwrap_or(d.subnet.multiplier),
            max: rs.max.unwrap_or(d.subnet.max),
        };

        let rst = raw.state.unwrap_or_default();
        let state = State {
            path: rst.path.unwrap_or(d.state.path),
            interval: match rst.interval {
                Some(ref r) => resolve(r, path, "state.interval")?,
                None => d.state.interval,
            },
            max_records: rst.max_records.unwrap_or(d.state.max_records),
        };

        let rp = raw.paths.unwrap_or_default();
        let paths = Paths { nft: rp.nft.unwrap_or(d.paths.nft) };

        let cfg = Config {
            expires,
            ipv6,
            manage_rules: raw.manage_rules.unwrap_or(d.manage_rules),
            allow,
            escalate,
            subnet,
            state,
            paths,
            source: path.to_path_buf(),
            from_file: true,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    fn validate(&self) -> Result<(), Error> {
        let bad = |msg: String| Error::Invalid { path: self.source.clone(), msg };

        if self.expires.as_secs() == 0 {
            return Err(bad("expires must be greater than zero".into()));
        }
        if self.escalate.factor == 0 {
            return Err(bad("escalate.factor must be at least 1 (1 disables escalation)".into()));
        }
        // A ceiling below the base would make the *first* ban shorter than
        // `expires`, which is not what a ceiling means to anyone.
        if self.escalate.max < self.expires {
            return Err(bad(format!(
                "escalate.max ({}) is shorter than expires ({})",
                duration::format(self.escalate.max),
                duration::format(self.expires)
            )));
        }
        if self.subnet.v4 > 32 {
            return Err(bad(format!("subnet.v4 must be 0..=32, got {}", self.subnet.v4)));
        }
        if self.subnet.v6 > 128 {
            return Err(bad(format!("subnet.v6 must be 0..=128, got {}", self.subnet.v6)));
        }
        if !self.subnet.multiplier.is_finite() || self.subnet.multiplier < 0.0 {
            return Err(bad("subnet.multiplier must be zero or greater".into()));
        }
        if !self.subnet.max.is_finite() || self.subnet.max < 1.0 {
            // Below 1.0 it would *shrink* scores, which is never what anyone
            // means by a penalty ceiling.
            return Err(bad(format!(
                "subnet.max must be at least 1.0 (1.0 disables scaling), got {}",
                self.subnet.max
            )));
        }
        Ok(())
    }

    /// Not fatal: an empty list is a legitimate, if brave, choice. tallow
    /// silently substituted its defaults instead, which meant you could not
    /// turn the allowlist off at all.
    pub fn warning(&self) -> Option<&'static str> {
        self.allow
            .is_empty()
            .then_some("allow list is empty; no address is exempt from banning")
    }

    /// The human-readable dump behind `--check`.
    pub fn summary(&self) -> String {
        let mut s = String::new();
        let origin = if self.from_file { "" } else { " (absent, using defaults)" };
        s.push_str(&format!("config: {}{}\n", self.source.display(), origin));
        s.push_str(&format!("  expires       {}\n", duration::format(self.expires)));
        // Resolve it here too: "auto" on its own does not tell an admin whether
        // this host will get a v6 set, and that is the thing they want to know.
        let v6 = if self.ipv6.resolve() { "yes" } else { "no" };
        s.push_str(&format!(
            "  ipv6          {} (blocking v6 here: {v6})\n",
            self.ipv6
        ));
        s.push_str(&format!("  manage_rules  {}\n", self.manage_rules));

        if self.escalate.factor <= 1 {
            s.push_str("  escalate      off (factor 1): every ban lasts expires\n");
        } else {
            let ladder: Vec<String> = self
                .escalate
                .ladder(self.expires, 8)
                .iter()
                .map(|d| duration::format(*d))
                .collect();
            s.push_str(&format!(
                "  escalate      factor {}, max {}, forget {}\n",
                self.escalate.factor,
                duration::format(self.escalate.max),
                duration::format(self.escalate.forget)
            ));
            s.push_str(&format!("                bans: {} ...\n", ladder.join(" ")));
        }

        let v4 = if self.subnet.v4 > 0 {
            format!("/{}", self.subnet.v4)
        } else {
            "off".to_string()
        };
        let v6 = if self.subnet.v6 > 0 {
            format!("/{}", self.subnet.v6)
        } else {
            "off".to_string()
        };
        s.push_str(&format!(
            "  subnet        v4 {v4}, v6 {v6}, multiplier {} (max {})\n",
            self.subnet.multiplier, self.subnet.max
        ));
        if self.subnet.v4 > 0 || self.subnet.v6 > 0 {
            // Spell out what a neighbourhood actually costs, since the rung
            // arithmetic is the least obvious part of the policy.
            let with3 = self.escalate.ttl(self.expires, 4);
            s.push_str(&format!(
                "                a first offense next to 3 banned neighbours: {}\n",
                duration::format(with3)
            ));
        }

        if self.state.enabled() {
            let every = if self.state.interval.as_secs() == 0 {
                "on exit only".to_string()
            } else {
                format!("every {}, and on exit", duration::format(self.state.interval))
            };
            let cap = if self.state.max_records == 0 {
                "no limit".to_string()
            } else {
                format!("max {} records", self.state.max_records)
            };
            s.push_str(&format!(
                "  state         {} ({every}, {cap})\n",
                self.state.path.display()
            ));
        } else {
            s.push_str("  state         disabled: a restart forgets every score\n");
        }

        let n = self.allow.len();
        s.push_str(&format!(
            "  allow         {n} {}\n",
            if n == 1 { "entry" } else { "entries" }
        ));
        for c in self.allow.iter() {
            s.push_str(&format!("                {c}\n"));
        }
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Result<Config, Error> {
        Config::from_str(text, Path::new("test.toml"))
    }

    fn ok(text: &str) -> Config {
        parse(text).expect("config should parse")
    }

    #[test]
    fn a_duration_past_ten_years_is_rejected() {
        for text in [
            "expires = 9223372036854775807",
            "expires = \"9223372036854775807s\"",
            "[escalate]\nforget = \"3651d\"",
        ] {
            let e = parse(text).unwrap_err().to_string();
            assert!(e.contains("too large"), "{text}: {e}");
        }
    }

    #[test]
    fn only_an_empty_allow_list_warns() {
        assert_eq!(ok("").warning(), None);
        let w = ok("allow = []").warning().expect("empty allow list warns");
        assert!(!w.starts_with('<'), "the caller picks the prefix: {w}");
    }

    #[test]
    fn empty_file_is_all_defaults() {
        let c = ok("");
        let d = Config::default();
        assert_eq!(c.expires, d.expires);
        assert_eq!(c.ipv6, Ipv6::Auto);
        assert!(c.manage_rules);
        assert_eq!(c.escalate, d.escalate);
        assert_eq!(c.paths, Paths::default());
    }

    #[test]
    fn missing_file_is_defaults_only_when_not_asked_for_by_name() {
        let p = Path::new("/nonexistent/flagger.toml");
        let c = Config::load(p, false).expect("implicit missing config is fine");
        assert!(!c.from_file);
        assert!(matches!(Config::load(p, true), Err(Error::Read { .. })));
    }

    #[test]
    fn durations_take_both_spellings() {
        assert_eq!(ok(r#"expires = "2h""#).expires.as_secs(), 7200);
        // tallow's spelling.
        assert_eq!(ok("expires = 3600").expires.as_secs(), 3600);
    }

    #[test]
    fn ipv6_tristate() {
        assert_eq!(ok("ipv6 = true").ipv6, Ipv6::On);
        assert_eq!(ok("ipv6 = false").ipv6, Ipv6::Off);
        assert_eq!(ok(r#"ipv6 = "auto""#).ipv6, Ipv6::Auto);
        let e = parse(r#"ipv6 = "yes""#).unwrap_err().to_string();
        assert!(e.contains("ipv6"), "{e}");
    }

    /// nft is the only backend, so there is no key to choose one with. When a
    /// second lands the key comes back; until then it must not silently accept
    /// a value it would ignore.
    #[test]
    fn there_is_no_backend_key() {
        let e = parse(r#"backend = "iptables""#).unwrap_err().to_string();
        assert!(e.contains("backend"), "{e}");
    }

    /// The failure mode tallow had: a typo is silently ignored forever.
    #[test]
    fn unknown_keys_are_rejected() {
        let e = parse("expries = 60").unwrap_err().to_string();
        assert!(e.contains("expries"), "{e}");
        let e = parse("[escalate]\nfacter = 2").unwrap_err().to_string();
        assert!(e.contains("facter"), "{e}");
    }

    #[test]
    fn allow_replaces_defaults_and_is_validated() {
        let c = ok(r#"allow = ["100.64.0.0/10"]"#);
        assert_eq!(c.allow.len(), 1);
        assert!(c.allow.contains("100.64.0.1".parse().unwrap()));
        assert!(!c.allow.contains("127.0.0.1".parse().unwrap()));

        // A carried-over tallow entry must fail loudly, not silently.
        let e = parse(r#"allow = ["10."]"#).unwrap_err().to_string();
        assert!(e.contains("10."), "{e}");
    }

    #[test]
    fn paths_table() {
        let c = ok("[paths]\nnft = \"/sbin/nft\"\n");
        assert_eq!(c.paths.nft, PathBuf::from("/sbin/nft"));
        // The binaries the dropped backends needed are no longer settable.
        assert!(parse("[paths]\nipset = \"/sbin/ipset\"\n").is_err());
    }

    #[test]
    fn validation() {
        assert!(parse("expires = 0").is_err());
        assert!(parse("[escalate]\nfactor = 0").is_err());
        let e = parse(r#"expires = "1h"
[escalate]
max = "30m""#)
            .unwrap_err()
            .to_string();
        assert!(e.contains("shorter than expires"), "{e}");
    }

    // --- the escalation ladder ---------------------------------------------

    fn esc(factor: u32, max_secs: u64) -> Escalate {
        Escalate {
            factor,
            max: Duration::from_secs(max_secs),
            forget: Duration::from_secs(0),
        }
    }

    #[test]
    fn ladder_doubles_then_caps() {
        let e = esc(2, 7 * 86400);
        let base = Duration::from_secs(3600);
        let got: Vec<u64> = e.ladder(base, 9).iter().map(|d| d.as_secs()).collect();
        assert_eq!(
            got,
            vec![3600, 7200, 14400, 28800, 57600, 115200, 230400, 460800, 604800]
        );
    }

    #[test]
    fn ladder_quadruples() {
        let e = esc(4, 7 * 86400);
        let base = Duration::from_secs(3600);
        let got: Vec<u64> = e.ladder(base, 5).iter().map(|d| d.as_secs()).collect();
        assert_eq!(got, vec![3600, 14400, 57600, 230400, 604800]);
    }

    /// factor 1 is the documented way back to tallow's flat behavior.
    #[test]
    fn factor_one_never_escalates() {
        let e = esc(1, 7 * 86400);
        let base = Duration::from_secs(3600);
        for n in 1..100 {
            assert_eq!(e.ttl(base, n), base, "offense {n}");
        }
    }

    /// A large offense count must not overflow or spin; the ceiling ends it.
    #[test]
    fn ladder_saturates_at_absurd_offense_counts() {
        let e = esc(4, 7 * 86400);
        let base = Duration::from_secs(3600);
        assert_eq!(e.ttl(base, u32::MAX), e.max);
        assert_eq!(e.ttl(base, 1_000_000), e.max);
    }

    #[test]
    fn offense_zero_is_treated_as_the_first() {
        let e = esc(2, 7 * 86400);
        let base = Duration::from_secs(3600);
        assert_eq!(e.ttl(base, 0), base);
        assert_eq!(e.ttl(base, 1), base);
    }

    /// The example in docs/DESIGN.md section 4.1, verbatim. Keeps the
    /// documentation honest, and would have caught the `[escalate]` table being
    /// written above the top-level keys -- TOML would have bound `manage_rules`
    /// and `allow` to the escalate table, silently.
    #[test]
    fn the_documented_example_parses_to_the_documented_values() {
        let c = ok(r#"
expires = "1h"
ipv6 = "auto"
manage_rules = true
allow = [
  "127.0.0.0/8",
  "::1/128",
  "10.0.0.0/8",
  "172.16.0.0/12",
  "192.168.0.0/16",
]

[state]
path        = "/var/lib/flagger/state.toml"
interval    = "15m"
max_records = 25000

[escalate]
factor = 2
max    = "7d"
forget = "7d"

[subnet]
v4         = 24
v6         = 64
multiplier = 0.5
max        = 4.0

[paths]
nft = "/usr/sbin/nft"
"#);
        assert_eq!(c.expires.as_secs(), 3600);
        assert_eq!(c.ipv6, Ipv6::Auto);
        assert!(c.manage_rules, "manage_rules must not be swallowed by [escalate]");
        assert_eq!(c.allow.len(), 5, "allow must not be swallowed by [escalate]");
        assert_eq!(c.escalate, Config::default().escalate);
        assert_eq!(c.subnet, Subnet::default());
        assert_eq!(c.state, State::default());
        assert_eq!(c.paths, Paths::default());
    }

    /// Every documented value is also the built-in default, so an admin with no
    /// config file gets the same daemon as one who pasted the example.
    #[test]
    fn documented_example_matches_the_builtin_defaults() {
        let d = Config::default();
        assert_eq!(d.expires.as_secs(), 3600);
        assert_eq!(duration::format(d.escalate.max), "7d");
        assert_eq!(duration::format(d.escalate.forget), "7d");
        assert_eq!(d.escalate.factor, 2);
        assert_eq!(d.allow.len(), 5);
    }

    #[test]
    fn summary_mentions_the_ladder() {
        let s = ok("").summary();
        assert!(s.contains("escalate"), "{s}");
        assert!(s.contains("1h 2h 4h"), "{s}");
        let flat = ok("[escalate]\nfactor = 1").summary();
        assert!(flat.contains("off (factor 1)"), "{flat}");
    }
}
