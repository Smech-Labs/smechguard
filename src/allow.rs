//! The never-ban list, as real CIDR.
//!
//! tallow matched the allowlist by leftmost string prefix: an entry ending in
//! `.` or `:` was compared with `strncmp` against the textual address, so `10.`
//! covered 10/8 by accident of where the dot fell, and 100.64.0.0/10 could not
//! be expressed at all. Here an entry is a network and containment is a masked
//! integer comparison.

use std::error::Error;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, PartialEq, Eq)]
pub enum ParseError {
    BadAddress(String),
    BadPrefix(String),
    PrefixTooLong { input: String, prefix: u8, max: u8 },
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ParseError::BadAddress(s) => write!(f, "\"{s}\" is not an IP address or CIDR"),
            ParseError::BadPrefix(s) => write!(f, "\"{s}\": prefix length is not a number"),
            ParseError::PrefixTooLong { input, prefix, max } => {
                write!(f, "\"{input}\": /{prefix} is longer than /{max}")
            }
        }
    }
}

impl Error for ParseError {}

/// Fold a v4-mapped v6 address (`::ffff:10.0.0.1`) down to its v4 form, so a
/// `10.0.0.0/8` entry covers it. Deliberately not `to_ipv4()`, which also folds
/// the deprecated v4-compatible form and would make `::1` look like `0.0.0.1`.
fn normalize(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

const fn mask4(prefix: u8) -> u32 {
    // `u32::MAX << 32` is an overflowing shift, so /0 is special-cased.
    if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) }
}

const fn mask6(prefix: u8) -> u128 {
    if prefix == 0 { 0 } else { u128::MAX << (128 - prefix) }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Cidr {
    /// Already masked, so `Display` shows what the entry actually means.
    net: IpAddr,
    prefix: u8,
}

impl Cidr {
    /// The network of the given length that contains `ip`.
    ///
    /// Used to aggregate offenders by neighbourhood. `prefix` is clamped to the
    /// family's width, so a v4 address asked for a /64 yields its /32 rather
    /// than an invalid network.
    pub fn containing(ip: IpAddr, prefix: u8) -> Cidr {
        match normalize(ip) {
            IpAddr::V4(v4) => {
                let prefix = prefix.min(32);
                Cidr {
                    net: IpAddr::V4(Ipv4Addr::from(u32::from(v4) & mask4(prefix))),
                    prefix,
                }
            }
            IpAddr::V6(v6) => {
                let prefix = prefix.min(128);
                Cidr {
                    net: IpAddr::V6(Ipv6Addr::from(u128::from(v6) & mask6(prefix))),
                    prefix,
                }
            }
        }
    }

    /// Parse `10.0.0.0/8`, `::1/128`, or a bare address (an implicit /32 or
    /// /128). Host bits below the prefix are masked off rather than rejected --
    /// `192.168.1.0/16` becomes `192.168.0.0/16`, which `--check` prints back so
    /// the normalization is visible.
    pub fn parse(input: &str) -> Result<Cidr, ParseError> {
        let s = input.trim();
        let (addr_part, prefix_part) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s, None),
        };

        // Validate and mask in the family as written: `::ffff:10.0.0.0/104` is a
        // /104 of v6 and must not be measured against v4's /32 ceiling. The fold
        // to v4 happens afterwards, carrying the prefix with it.
        let addr: IpAddr = addr_part
            .parse()
            .map_err(|_| ParseError::BadAddress(input.to_string()))?;

        let max = match addr {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };

        let prefix = match prefix_part {
            None => max,
            Some(p) => p
                .trim()
                .parse::<u8>()
                .map_err(|_| ParseError::BadPrefix(input.to_string()))?,
        };

        if prefix > max {
            return Err(ParseError::PrefixTooLong { input: input.to_string(), prefix, max });
        }

        let (net, prefix) = match addr {
            IpAddr::V4(v4) => (IpAddr::V4(Ipv4Addr::from(u32::from(v4) & mask4(prefix))), prefix),
            IpAddr::V6(v6) => {
                let masked = Ipv6Addr::from(u128::from(v6) & mask6(prefix));
                // A mapped network narrower than the ::ffff: tag itself is a v4
                // network in disguise; below /96 the tag is not fully covered, so
                // it stays a genuine v6 network.
                match masked.to_ipv4_mapped() {
                    Some(v4) if prefix >= 96 => (IpAddr::V4(v4), prefix - 96),
                    _ => (IpAddr::V6(masked), prefix),
                }
            }
        };

        Ok(Cidr { net, prefix })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.net, normalize(ip)) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                u32::from(ip) & mask4(self.prefix) == u32::from(net)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                u128::from(ip) & mask6(self.prefix) == u128::from(net)
            }
            // Families do not mix; a v4 address is never inside a v6 network.
            _ => false,
        }
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.net, self.prefix)
    }
}

#[derive(Debug, Clone, Default)]
pub struct AllowList {
    entries: Vec<Cidr>,
}

/// What an admin gets with no `allow` key: loopback and the private ranges.
/// tallow defaulted to 127.0.0.1, `192.168.` and `10.`; this adds ::1 and the
/// 172.16/12 block, which tallow's prefix matching could not express.
pub const DEFAULT: [&str; 5] = [
    "127.0.0.0/8",
    "::1/128",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
];

impl AllowList {
    pub fn parse<S: AsRef<str>>(entries: &[S]) -> Result<AllowList, ParseError> {
        entries
            .iter()
            .map(|e| Cidr::parse(e.as_ref()))
            .collect::<Result<Vec<_>, _>>()
            .map(|entries| AllowList { entries })
    }

    pub fn defaults() -> AllowList {
        AllowList::parse(&DEFAULT).expect("built-in allowlist must parse")
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        self.entries.iter().any(|c| c.contains(ip))
    }

    pub fn iter(&self) -> impl Iterator<Item = &Cidr> {
        self.entries.iter()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().expect(s)
    }

    fn cidr(s: &str) -> Cidr {
        Cidr::parse(s).expect(s)
    }

    #[test]
    fn v4_containment() {
        let c = cidr("10.0.0.0/8");
        assert!(c.contains(ip("10.0.0.1")));
        assert!(c.contains(ip("10.255.255.255")));
        assert!(!c.contains(ip("11.0.0.1")));
        // The case tallow's string prefix got right only by luck.
        assert!(!c.contains(ip("100.64.0.1")));
    }

    /// The range tallow could not express at all.
    #[test]
    fn carrier_grade_nat_range() {
        let c = cidr("100.64.0.0/10");
        assert!(c.contains(ip("100.64.0.1")));
        assert!(c.contains(ip("100.127.255.255")));
        assert!(!c.contains(ip("100.128.0.0")));
        assert!(!c.contains(ip("100.63.255.255")));
    }

    #[test]
    fn v6_containment() {
        let c = cidr("2001:db8::/32");
        assert!(c.contains(ip("2001:db8::1")));
        assert!(c.contains(ip("2001:db8:ffff::1")));
        assert!(!c.contains(ip("2001:db9::1")));
    }

    #[test]
    fn bare_address_is_a_host_route() {
        let c = cidr("127.0.0.1");
        assert_eq!(c.to_string(), "127.0.0.1/32");
        assert!(c.contains(ip("127.0.0.1")));
        assert!(!c.contains(ip("127.0.0.2")));

        let c6 = cidr("::1");
        assert_eq!(c6.to_string(), "::1/128");
        assert!(c6.contains(ip("::1")));
    }

    #[test]
    fn host_bits_are_masked_off_and_visible() {
        assert_eq!(cidr("192.168.1.0/16").to_string(), "192.168.0.0/16");
        assert_eq!(cidr("10.1.2.3/8").to_string(), "10.0.0.0/8");
    }

    /// /0 must not overflow the shift, and must match everything in-family.
    #[test]
    fn zero_prefix() {
        let c = cidr("0.0.0.0/0");
        assert!(c.contains(ip("1.2.3.4")));
        assert!(c.contains(ip("255.255.255.255")));
        // Still family-scoped: a v6 address is not inside 0.0.0.0/0.
        assert!(!c.contains(ip("2001:db8::1")));

        let c6 = cidr("::/0");
        assert!(c6.contains(ip("2001:db8::1")));
    }

    /// ::ffff:10.0.0.1 is 10.0.0.1 wearing a hat; sshd can log either form.
    #[test]
    fn v4_mapped_v6_folds_to_v4() {
        assert!(cidr("10.0.0.0/8").contains(ip("::ffff:10.0.0.1")));
        assert!(!cidr("10.0.0.0/8").contains(ip("::ffff:11.0.0.1")));
        // And a mapped address written as the network itself.
        assert_eq!(cidr("::ffff:10.0.0.0/104").to_string(), "10.0.0.0/8");
    }

    /// ::1 must not be folded into 0.0.0.1 by a v4-compatible conversion.
    #[test]
    fn loopback_v6_is_not_folded() {
        assert!(cidr("::1/128").contains(ip("::1")));
        assert!(!cidr("127.0.0.0/8").contains(ip("::1")));
    }

    #[test]
    fn families_do_not_mix() {
        assert!(!cidr("10.0.0.0/8").contains(ip("2001:db8::1")));
        assert!(!cidr("2001:db8::/32").contains(ip("10.0.0.1")));
    }

    #[test]
    fn errors() {
        assert!(matches!(Cidr::parse("nope"), Err(ParseError::BadAddress(_))));
        assert!(matches!(Cidr::parse("10.0.0.0/x"), Err(ParseError::BadPrefix(_))));
        assert!(matches!(
            Cidr::parse("10.0.0.0/33"),
            Err(ParseError::PrefixTooLong { prefix: 33, max: 32, .. })
        ));
        assert!(matches!(
            Cidr::parse("::1/129"),
            Err(ParseError::PrefixTooLong { prefix: 129, max: 128, .. })
        ));
        // A bare `10.` -- exactly what a tallow config would carry over.
        assert!(matches!(Cidr::parse("10."), Err(ParseError::BadAddress(_))));
    }

    #[test]
    fn error_message_names_the_entry() {
        let msg = Cidr::parse("10.").unwrap_err().to_string();
        assert!(msg.contains("10."), "{msg}");
    }

    #[test]
    fn defaults_cover_the_private_ranges() {
        let a = AllowList::defaults();
        for s in ["127.0.0.1", "10.1.2.3", "192.168.0.5", "172.16.0.1", "::1"] {
            assert!(a.contains(ip(s)), "{s} should be allowlisted");
        }
        for s in ["8.8.8.8", "172.32.0.1", "2001:db8::1"] {
            assert!(!a.contains(ip(s)), "{s} should not be allowlisted");
        }
    }

    #[test]
    fn containing_aggregates_by_neighbourhood() {
        let a = Cidr::containing(ip("203.0.113.44"), 24);
        assert_eq!(a.to_string(), "203.0.113.0/24");
        // Two hosts in the same /24 must land on the same key.
        assert_eq!(a, Cidr::containing(ip("203.0.113.99"), 24));
        assert_ne!(a, Cidr::containing(ip("203.0.114.1"), 24));
    }

    #[test]
    fn containing_handles_v6_and_mapped_v4() {
        let a = Cidr::containing(ip("2001:db8:1234:5678::1"), 64);
        assert_eq!(a.to_string(), "2001:db8:1234:5678::/64");
        assert_eq!(a, Cidr::containing(ip("2001:db8:1234:5678:ffff::9"), 64));
        assert_ne!(a, Cidr::containing(ip("2001:db8:1234:9999::1"), 64));

        // A mapped v4 aggregates with its v4 neighbours, not into a v6 /64.
        assert_eq!(
            Cidr::containing(ip("::ffff:203.0.113.44"), 24),
            Cidr::containing(ip("203.0.113.9"), 24)
        );
    }

    /// A v4 address asked for a v6-sized prefix must not produce nonsense.
    #[test]
    fn containing_clamps_the_prefix_to_the_family() {
        let c = Cidr::containing(ip("203.0.113.44"), 64);
        assert_eq!(c.to_string(), "203.0.113.44/32");
    }

    #[test]
    fn containing_with_a_zero_prefix_is_the_whole_family() {
        assert_eq!(Cidr::containing(ip("203.0.113.44"), 0).to_string(), "0.0.0.0/0");
    }

    #[test]
    fn empty_list_allows_nothing() {
        let a = AllowList::parse::<&str>(&[]).expect("parse");
        assert!(a.is_empty());
        assert!(!a.contains(ip("127.0.0.1")));
    }
}
