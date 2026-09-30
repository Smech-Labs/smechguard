//! Duration parsing for the config and rule files.
//!
//! TOML has no duration type, so flagger spells them as strings: `"30s"`,
//! `"15m"`, `"1h"`, `"2h30m"`. A bare integer is read as seconds, so tallow's
//! `expires=3600` still means what it always meant.

use std::error::Error;
use std::fmt;
use std::time::Duration;

use serde::Deserialize;

/// A duration as it appears in TOML: `"1h"` or a bare `3600`. Shared by the
/// config's `expires` and a rule's `ban` so the two never drift.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum Spec {
    /// `expires = 3600` -- tallow's spelling, read as seconds.
    Secs(u64),
    /// `expires = "1h"`.
    Text(String),
}

/// Ten years. Anything longer is a typo, and `Instant + d` panics well before u64::MAX.
pub const MAX_SECS: u64 = 10 * 365 * 86400;

impl Spec {
    pub fn resolve(&self) -> Result<Duration, ParseError> {
        match self {
            Spec::Secs(n) if *n > MAX_SECS => Err(ParseError::Overflow(n.to_string())),
            Spec::Secs(n) => Ok(Duration::from_secs(*n)),
            Spec::Text(s) => parse(s),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum ParseError {
    Empty,
    /// A unit with no number in front of it, e.g. `"h"` or `"1hm"`.
    MissingValue(String),
    /// A number with no unit after it, e.g. `"1h30"`.
    TrailingValue(String),
    UnknownUnit { input: String, unit: char },
    Overflow(String),
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ParseError::Empty => write!(f, "empty duration"),
            ParseError::MissingValue(s) => {
                write!(f, "duration \"{s}\": unit with no number before it")
            }
            ParseError::TrailingValue(s) => write!(
                f,
                "duration \"{s}\": number with no unit after it (use s, m, h or d)"
            ),
            ParseError::UnknownUnit { input, unit } => write!(
                f,
                "duration \"{input}\": unknown unit '{unit}' (use s, m, h or d)"
            ),
            ParseError::Overflow(s) => write!(f, "duration \"{s}\" is too large"),
        }
    }
}

impl Error for ParseError {}

fn unit_secs(c: char) -> Option<u64> {
    match c {
        's' => Some(1),
        'm' => Some(60),
        'h' => Some(3600),
        'd' => Some(86400),
        _ => None,
    }
}

/// Parse `"2h30m"`, `"90s"`, or a bare `"3600"` (seconds).
pub fn parse(input: &str) -> Result<Duration, ParseError> {
    let s = input.trim();
    if s.is_empty() {
        return Err(ParseError::Empty);
    }

    let mut total: u64 = 0;
    let mut value: Option<u64> = None;
    let mut saw_unit = false;

    for c in s.chars() {
        if let Some(d) = c.to_digit(10) {
            let v = value.unwrap_or(0);
            value = Some(
                v.checked_mul(10)
                    .and_then(|v| v.checked_add(d as u64))
                    .ok_or_else(|| ParseError::Overflow(input.to_string()))?,
            );
            continue;
        }

        let mult = unit_secs(c).ok_or_else(|| ParseError::UnknownUnit {
            input: input.to_string(),
            unit: c,
        })?;
        let v = value.take().ok_or_else(|| ParseError::MissingValue(input.to_string()))?;
        total = v
            .checked_mul(mult)
            .and_then(|n| total.checked_add(n))
            .ok_or_else(|| ParseError::Overflow(input.to_string()))?;
        saw_unit = true;
    }

    let secs = match (value, saw_unit) {
        // A bare number: seconds, for tallow's `expires=3600`.
        (Some(v), false) => v,
        (Some(_), true) => return Err(ParseError::TrailingValue(input.to_string())),
        (None, _) => total,
    };
    if secs > MAX_SECS {
        return Err(ParseError::Overflow(input.to_string()));
    }
    Ok(Duration::from_secs(secs))
}

/// Render for a firewall command line. nft and ipset both take plain seconds,
/// and seconds never need a unit table to agree on.
pub fn secs(d: Duration) -> u64 {
    d.as_secs()
}

/// Render the way the config would have spelled it, for `--check` output and
/// log lines: 9000 -> "2h30m". Round-trips through `parse`.
pub fn format(d: Duration) -> String {
    let mut n = d.as_secs();
    if n == 0 {
        return "0s".to_string();
    }

    let mut out = String::new();
    for (mult, suffix) in [(86400, 'd'), (3600, 'h'), (60, 'm'), (1, 's')] {
        if n >= mult {
            out.push_str(&(n / mult).to_string());
            out.push(suffix);
            n %= mult;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(s: &str) -> u64 {
        parse(s).expect(s).as_secs()
    }

    #[test]
    fn single_units() {
        assert_eq!(ok("30s"), 30);
        assert_eq!(ok("15m"), 900);
        assert_eq!(ok("1h"), 3600);
        assert_eq!(ok("2d"), 172800);
    }

    #[test]
    fn compound() {
        assert_eq!(ok("2h30m"), 9000);
        assert_eq!(ok("1d1h1m1s"), 86400 + 3600 + 60 + 1);
    }

    /// tallow's `expires=3600` has to keep meaning one hour.
    #[test]
    fn bare_integer_is_seconds() {
        assert_eq!(ok("3600"), 3600);
        assert_eq!(ok("0"), 0);
    }

    #[test]
    fn whitespace_is_trimmed() {
        assert_eq!(ok("  1h  "), 3600);
    }

    #[test]
    fn repeated_units_sum() {
        // Not worth rejecting: the arithmetic is unambiguous.
        assert_eq!(ok("30s30s"), 60);
    }

    #[test]
    fn zero_parses() {
        // Rejecting a zero expiry is config.rs's job, not the parser's.
        assert_eq!(ok("0s"), 0);
    }

    #[test]
    fn errors() {
        assert_eq!(parse(""), Err(ParseError::Empty));
        assert_eq!(parse("   "), Err(ParseError::Empty));
        assert_eq!(parse("h"), Err(ParseError::MissingValue("h".into())));
        assert_eq!(parse("1h30"), Err(ParseError::TrailingValue("1h30".into())));
        assert_eq!(
            parse("1w"),
            Err(ParseError::UnknownUnit { input: "1w".into(), unit: 'w' })
        );
        assert!(matches!(parse("99999999999999999999"), Err(ParseError::Overflow(_))));
        assert!(matches!(parse("99999999999999999d"), Err(ParseError::Overflow(_))));
    }

    #[test]
    fn durations_are_capped_at_ten_years() {
        assert_eq!(ok("3650d"), MAX_SECS);
        assert!(matches!(parse("3651d"), Err(ParseError::Overflow(_))));
        assert!(matches!(parse("9223372036854775807s"), Err(ParseError::Overflow(_))));
        assert!(matches!(parse("9223372036854775807"), Err(ParseError::Overflow(_))));
        assert!(Spec::Secs(MAX_SECS).resolve().is_ok());
        assert!(matches!(
            Spec::Secs(9223372036854775807).resolve(),
            Err(ParseError::Overflow(_))
        ));
    }

    #[test]
    fn formatting_round_trips() {
        for s in ["0s", "30s", "15m", "1h", "2h30m", "7d", "1d1h1m1s"] {
            let d = parse(s).expect(s);
            assert_eq!(format(d), s, "{s}");
            assert_eq!(parse(&format(d)).expect(s), d, "{s}");
        }
    }

    #[test]
    fn formatting_normalizes() {
        assert_eq!(format(parse("90s").unwrap()), "1m30s");
        assert_eq!(format(parse("3600").unwrap()), "1h");
    }

    #[test]
    fn error_messages_name_the_input() {
        let msg = parse("1w").unwrap_err().to_string();
        assert!(msg.contains("1w"), "{msg}");
        assert!(msg.contains("use s, m, h or d"), "{msg}");
    }
}
