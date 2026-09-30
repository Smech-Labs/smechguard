//! Rule files: `rules.d/*.toml`.
//!
//! tallow's JSON nested `items` under a `filter`, but `json_load_patterns()`
//! flattened every file into one global list and `process_entry()` tested all of
//! them against every message -- the dovecot pattern ran against sshd lines and
//! vice versa. Here a file's `[source]` genuinely scopes its rules, and each
//! group compiles a `RegexSet` so a message is scanned once for the whole group
//! rather than once per rule.

use std::collections::BTreeMap;
use std::error::Error as StdError;
use std::fmt;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use regex::{Regex, RegexSet};
use serde::Deserialize;

use crate::duration;

/// What `%ip%` becomes.
///
/// Deliberately permissive: the v4 branch is exact, the v6 branch only insists
/// on a colon, and whatever is captured is then handed to `IpAddr::from_str`,
/// which is the real authority. Being loose here costs a dropped match; being
/// tight here would silently miss addresses. tallow wrote `([0-9a-z:.]+)` by
/// hand in every rule, which also matched `sshd`, `port` and most hostnames.
const IP_GROUP: &str =
    r"(?P<ip>(?:[0-9]{1,3}\.){3}[0-9]{1,3}|[0-9A-Fa-f:]*:[0-9A-Fa-f:.]*)";

const IP_MACRO: &str = "%ip%";

#[derive(Debug)]
pub enum Error {
    ReadDir { path: PathBuf, source: io::Error },
    Read { path: PathBuf, source: io::Error },
    Parse { path: PathBuf, source: toml::de::Error },
    Duration { path: PathBuf, rule: usize, source: duration::ParseError },
    Regex { path: PathBuf, rule: usize, source: Box<regex::Error> },
    Invalid { path: PathBuf, msg: String },
    InvalidRule { path: PathBuf, rule: usize, msg: String },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::ReadDir { path, source } => {
                write!(f, "{}: {source}", path.display())
            }
            Error::Read { path, source } => write!(f, "{}: {source}", path.display()),
            Error::Parse { path, source } => write!(f, "{}: {source}", path.display()),
            Error::Duration { path, rule, source } => {
                write!(f, "{}: rule #{rule}: ban: {source}", path.display())
            }
            Error::Regex { path, rule, source } => {
                write!(f, "{}: rule #{rule}: {source}", path.display())
            }
            Error::Invalid { path, msg } => write!(f, "{}: {msg}", path.display()),
            Error::InvalidRule { path, rule, msg } => {
                write!(f, "{}: rule #{rule}: {msg}", path.display())
            }
        }
    }
}

impl StdError for Error {}

/// The journal fields that select messages for a group.
///
/// Values within a field are OR'd, fields are AND'd -- sd-journal's own
/// semantics, so `journal_matches()` lowers straight onto
/// `sd_journal_add_match()` without flagger reinventing anything.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    pub fields: Vec<(String, Vec<String>)>,
}

impl Source {
    /// `["SYSLOG_IDENTIFIER=sshd", "SYSLOG_IDENTIFIER=sshd-session"]`.
    pub fn journal_matches(&self) -> Vec<String> {
        self.fields
            .iter()
            .flat_map(|(k, vs)| vs.iter().map(move |v| format!("{k}={v}")))
            .collect()
    }

    /// Does an entry belong to this group? `lookup` reads a field off the entry.
    pub fn matches_entry<S, F>(&self, lookup: F) -> bool
    where
        S: AsRef<str>,
        F: Fn(&str) -> Option<S>,
    {
        self.fields.iter().all(|(k, vs)| match lookup(k) {
            Some(v) => vs.iter().any(|want| want == v.as_ref()),
            None => false,
        })
    }
}

impl fmt::Display for Source {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let parts: Vec<String> = self
            .fields
            .iter()
            .map(|(k, vs)| format!("{k}={}", vs.join(",")))
            .collect();
        f.write_str(&parts.join(" "))
    }
}

#[derive(Debug)]
pub struct Rule {
    pub score: f32,
    /// Fires on every match, for this long, independent of the score. tallow
    /// called this an instant or throttle block.
    pub ban: Option<Duration>,
    pub regex: Regex,
    /// As written in the file, before `%ip%` expansion -- for `--test` output.
    pub source_text: String,
    /// 1-based `[[rule]]` ordinal within its file.
    pub index: usize,
}

impl Rule {
    /// Pull the address out of a message this rule matched.
    ///
    /// The `ip` group if the rule has one (`%ip%` creates it), else group 1, so
    /// a hand-written rule with a plain group still works. The captured text is
    /// parsed, not trusted: tallow's `strspn` check let `1.2.3.4.5.6` through.
    pub fn extract(&self, msg: &str) -> Option<IpAddr> {
        let caps = self.regex.captures(msg)?;
        let m = caps.name("ip").or_else(|| caps.get(1))?;
        // A v4-mapped capture is the v4 host: nft's v4 set is the one its packets hit.
        m.as_str().parse().ok().map(|ip: IpAddr| ip.to_canonical())
    }
}

#[derive(Debug)]
pub struct Group {
    /// File basename, for reporting.
    pub name: String,
    pub source: Source,
    /// Parallel to `rules`: index i in the set is `rules[i]`.
    pub set: RegexSet,
    pub rules: Vec<Rule>,
}

impl Group {
    /// Indices of the rules matching `msg`, in one pass over the group.
    pub fn matches(&self, msg: &str) -> Vec<usize> {
        self.set.matches(msg).into_iter().collect()
    }
}

#[derive(Debug, Default)]
pub struct RuleSet {
    pub groups: Vec<Group>,
}

impl RuleSet {
    pub fn rule_count(&self) -> usize {
        self.groups.iter().map(|g| g.rules.len()).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.rule_count() == 0
    }

    /// Journal matches grouped per rule file.
    ///
    /// Kept grouped rather than flattened because sd-journal ANDs across
    /// different fields: two groups filtering on different fields must be
    /// separated by a disjunction or the combined filter matches nothing. See
    /// `journal::Journal::add_matches`.
    pub fn match_groups(&self) -> Vec<Vec<String>> {
        self.groups.iter().map(|g| g.source.journal_matches()).collect()
    }

    /// Every journal field any group selects on, deduplicated.
    ///
    /// The daemon reads exactly these off each entry, once, and answers every
    /// group's `matches_entry` from that.
    pub fn fields(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for g in &self.groups {
            for (k, _) in &g.source.fields {
                if !out.contains(k) {
                    out.push(k.clone());
                }
            }
        }
        out
    }

    /// Load every `*.toml` from each directory in order. A basename seen in a
    /// later directory replaces the same basename from an earlier one, so
    /// `/etc/flagger/rules.d/sshd.toml` wholly overrides the shipped copy --
    /// tallow's rule, and every other drop-in directory's rule.
    ///
    /// A missing directory is skipped unless `explicit`, in which case the admin
    /// named it and a typo should not silently load nothing.
    pub fn load(dirs: &[PathBuf], explicit: bool) -> Result<RuleSet, Error> {
        let mut chosen: BTreeMap<String, PathBuf> = BTreeMap::new();

        for dir in dirs {
            let entries = match std::fs::read_dir(dir) {
                Ok(e) => e,
                Err(e) if e.kind() == io::ErrorKind::NotFound && !explicit => continue,
                Err(source) => {
                    return Err(Error::ReadDir { path: dir.clone(), source });
                }
            };

            for entry in entries {
                let entry = entry.map_err(|source| Error::ReadDir {
                    path: dir.clone(),
                    source,
                })?;
                let path = entry.path();
                if path.extension().is_none_or(|e| e != "toml") {
                    continue;
                }
                let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                chosen.insert(name.to_string(), path);
            }
        }

        let mut groups = Vec::new();
        for (name, path) in chosen {
            groups.push(load_file(&name, &path)?);
        }
        Ok(RuleSet { groups })
    }

    /// The `--check` dump.
    pub fn summary(&self) -> String {
        let mut s = format!(
            "rules: {} file{}, {} rule{}\n",
            self.groups.len(),
            if self.groups.len() == 1 { "" } else { "s" },
            self.rule_count(),
            if self.rule_count() == 1 { "" } else { "s" },
        );
        for g in &self.groups {
            s.push_str(&format!(
                "  {:<20} {:<44} {} rule{}\n",
                g.name,
                g.source.to_string(),
                g.rules.len(),
                if g.rules.len() == 1 { "" } else { "s" },
            ));
        }
        s
    }
}

// --- wire format -----------------------------------------------------------

#[derive(Deserialize)]
#[serde(untagged)]
enum StringOrVec {
    One(String),
    Many(Vec<String>),
}

impl StringOrVec {
    fn into_vec(self) -> Vec<String> {
        match self {
            StringOrVec::One(s) => vec![s],
            StringOrVec::Many(v) => v,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSource {
    /// SYSLOG_IDENTIFIER.
    identifier: Option<StringOrVec>,
    /// _SYSTEMD_UNIT.
    unit: Option<StringOrVec>,
    /// Escape hatch: any journal field. See systemd.journal-fields(7).
    #[serde(rename = "match")]
    match_: Option<BTreeMap<String, StringOrVec>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRule {
    score: f32,
    regex: String,
    ban: Option<duration::Spec>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFile {
    source: RawSource,
    #[serde(default)]
    rule: Vec<RawRule>,
}

/// Replace `%ip%` with a capture group. Returns the expanded pattern.
fn expand(pattern: &str) -> String {
    pattern.replace(IP_MACRO, IP_GROUP)
}

fn load_file(name: &str, path: &Path) -> Result<Group, Error> {
    let text = std::fs::read_to_string(path).map_err(|source| Error::Read {
        path: path.to_path_buf(),
        source,
    })?;
    parse_file(name, path, &text)
}

pub fn parse_file(name: &str, path: &Path, text: &str) -> Result<Group, Error> {
    let raw: RawFile = toml::from_str(text).map_err(|source| Error::Parse {
        path: path.to_path_buf(),
        source,
    })?;

    let mut fields: Vec<(String, Vec<String>)> = Vec::new();
    if let Some(v) = raw.source.identifier {
        fields.push(("SYSLOG_IDENTIFIER".to_string(), v.into_vec()));
    }
    if let Some(v) = raw.source.unit {
        fields.push(("_SYSTEMD_UNIT".to_string(), v.into_vec()));
    }
    if let Some(m) = raw.source.match_ {
        for (k, v) in m {
            fields.push((k, v.into_vec()));
        }
    }

    if fields.is_empty() {
        return Err(Error::Invalid {
            path: path.to_path_buf(),
            msg: "[source] needs one of `identifier`, `unit` or `match`".to_string(),
        });
    }
    if let Some((k, _)) = fields.iter().find(|(_, vs)| vs.is_empty()) {
        return Err(Error::Invalid {
            path: path.to_path_buf(),
            msg: format!("[source] {k} is an empty list, which would match nothing"),
        });
    }

    let mut rules = Vec::new();
    let mut patterns = Vec::new();

    for (i, r) in raw.rule.into_iter().enumerate() {
        let index = i + 1;
        let bad = |msg: String| Error::InvalidRule {
            path: path.to_path_buf(),
            rule: index,
            msg,
        };

        if !r.score.is_finite() || r.score <= 0.0 {
            return Err(bad(format!("score must be greater than zero, got {}", r.score)));
        }
        // Two %ip% would be two groups named `ip`, which the regex crate rejects
        // with a message about group names rather than about the macro.
        if r.regex.matches(IP_MACRO).count() > 1 {
            return Err(bad("%ip% may only appear once in a pattern".to_string()));
        }

        let ban = match r.ban {
            None => None,
            Some(ref spec) => Some(spec.resolve().map_err(|source| Error::Duration {
                path: path.to_path_buf(),
                rule: index,
                source,
            })?),
        };
        if ban == Some(Duration::ZERO) {
            return Err(bad("ban must be longer than zero".to_string()));
        }

        let expanded = expand(&r.regex);
        let regex = Regex::new(&expanded).map_err(|source| Error::Regex {
            path: path.to_path_buf(),
            rule: index,
            source: Box::new(source),
        })?;

        // Without a group there is nothing to ban. tallow required exactly one
        // capture; requiring at least one is the same guarantee, since extract()
        // takes the `ip` group or group 1 and ignores the rest.
        let named_ip = regex.capture_names().flatten().any(|n| n == "ip");
        if !named_ip && regex.captures_len() < 2 {
            return Err(bad(
                "pattern captures no address: use %ip%, or a capture group".to_string(),
            ));
        }

        patterns.push(expanded);
        rules.push(Rule {
            score: r.score,
            ban,
            regex,
            source_text: r.regex,
            index,
        });
    }

    // Compiles the same patterns a second time into one automaton. Worth it: it
    // turns N scans per message into one.
    let set = RegexSet::new(&patterns).map_err(|source| Error::Regex {
        path: path.to_path_buf(),
        rule: 0,
        source: Box::new(source),
    })?;

    Ok(Group {
        name: name.to_string(),
        source: Source { fields },
        set,
        rules,
    })
}

/// One rule that fired against a `--test` line.
pub struct Hit<'a> {
    pub rule: &'a Rule,
    pub group: &'a Group,
    pub ip: Option<IpAddr>,
}

impl RuleSet {
    /// Every rule matching `line`, across every group.
    ///
    /// The daemon scopes matching to the group an entry's journal fields select;
    /// `--test` has no entry, only a line, so it reports all of them and names
    /// the file each came from.
    pub fn test(&self, line: &str) -> Vec<Hit<'_>> {
        let mut hits = Vec::new();
        for group in &self.groups {
            for i in group.matches(line) {
                let rule = &group.rules[i];
                hits.push(Hit { rule, group, ip: rule.extract(line) });
            }
        }
        hits
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Result<Group, Error> {
        parse_file("test.toml", Path::new("test.toml"), text)
    }

    fn ok(text: &str) -> Group {
        parse(text).expect("rules should parse")
    }

    const SSHD: &str = r#"
[source]
identifier = ["sshd", "sshd-session"]

[[rule]]
score = 0.2
ban = "10s"
regex = 'Invalid user .* from %ip% port \d+'
"#;

    #[test]
    fn parses_a_file() {
        let g = ok(SSHD);
        assert_eq!(g.rules.len(), 1);
        assert_eq!(g.rules[0].score, 0.2);
        assert_eq!(g.rules[0].ban, Some(Duration::from_secs(10)));
        assert_eq!(g.rules[0].index, 1);
    }

    #[test]
    fn source_lowers_to_journal_matches() {
        let g = ok(SSHD);
        assert_eq!(
            g.source.journal_matches(),
            vec!["SYSLOG_IDENTIFIER=sshd", "SYSLOG_IDENTIFIER=sshd-session"]
        );

        let g = ok("[source]\nunit = \"dovecot.service\"\n");
        assert_eq!(g.source.journal_matches(), vec!["_SYSTEMD_UNIT=dovecot.service"]);

        let g = ok("[source]\nmatch = { _COMM = \"quasselcore\" }\n");
        assert_eq!(g.source.journal_matches(), vec!["_COMM=quasselcore"]);
    }

    /// Values within a field OR, fields AND -- sd-journal's semantics.
    #[test]
    fn entry_matching_ors_within_and_ands_across() {
        let g = ok("[source]\nmatch = { SYSLOG_IDENTIFIER = [\"a\", \"b\"], _UID = \"0\" }\n");
        let entry = |id: &'static str, uid: &'static str| {
            move |f: &str| match f {
                "SYSLOG_IDENTIFIER" => Some(id),
                "_UID" => Some(uid),
                _ => None,
            }
        };
        assert!(g.source.matches_entry(entry("a", "0")));
        assert!(g.source.matches_entry(entry("b", "0")));
        assert!(!g.source.matches_entry(entry("c", "0")));
        assert!(!g.source.matches_entry(entry("a", "1")));
        // A field the entry does not carry at all cannot match.
        assert!(!g.source.matches_entry(|_: &str| None::<&str>));
    }

    #[test]
    fn ip_macro_extracts_v4() {
        let g = ok(SSHD);
        let line = "Invalid user admin from 192.0.2.10 port 55232";
        assert_eq!(g.matches(line), vec![0]);
        assert_eq!(
            g.rules[0].extract(line),
            Some("192.0.2.10".parse::<IpAddr>().unwrap())
        );
    }

    #[test]
    fn ip_macro_extracts_v6() {
        let g = ok(SSHD);
        let line = "Invalid user admin from 2001:db8::1 port 55232";
        assert_eq!(
            g.rules[0].extract(line),
            Some("2001:db8::1".parse::<IpAddr>().unwrap())
        );
    }

    #[test]
    fn a_v4_mapped_capture_is_folded_to_v4() {
        let g = ok(SSHD);
        let line = "Invalid user admin from ::ffff:203.0.113.9 port 55232";
        assert_eq!(
            g.rules[0].extract(line),
            Some("203.0.113.9".parse::<IpAddr>().unwrap())
        );
        let compat = "Invalid user admin from ::1 port 55232";
        assert_eq!(g.rules[0].extract(compat), Some("::1".parse::<IpAddr>().unwrap()));
    }

    /// The parse is what decides, so a match on junk yields no address rather
    /// than feeding `1.2.3.4.5.6` to the firewall the way tallow's strspn did.
    #[test]
    fn non_addresses_are_rejected_by_the_parser() {
        let g = ok(SSHD);
        let line = "Invalid user admin from 1.2.3.4.5.6 port 22";
        // It may or may not match the loose pattern; it must not yield an address.
        assert_eq!(g.rules[0].extract(line), None);
    }

    /// sshd with UseDNS yes logs a hostname where an address would be.
    #[test]
    fn hostnames_yield_no_address() {
        let g = ok(SSHD);
        let line = "Invalid user admin from scanner.example.com port 22";
        assert_eq!(g.rules[0].extract(line), None);
    }

    #[test]
    fn a_hand_written_capture_group_still_works() {
        let g = ok(r#"
[source]
identifier = "sshd"

[[rule]]
score = 0.5
regex = 'from ([0-9.]+) port'
"#);
        assert_eq!(
            g.rules[0].extract("from 192.0.2.1 port 22"),
            Some("192.0.2.1".parse::<IpAddr>().unwrap())
        );
    }

    #[test]
    fn regexset_matches_only_the_rules_that_hit() {
        let g = ok(r#"
[source]
identifier = "sshd"

[[rule]]
score = 0.2
regex = 'Invalid user .* from %ip%'

[[rule]]
score = 0.5
regex = 'Failed password for root from %ip%'

[[rule]]
score = 0.1
regex = 'Connection closed by %ip%'
"#);
        assert_eq!(g.matches("Invalid user x from 192.0.2.1"), vec![0]);
        assert_eq!(g.matches("Failed password for root from 192.0.2.1"), vec![1]);
        assert_eq!(g.matches("nothing interesting"), Vec::<usize>::new());
    }

    // --- validation ---------------------------------------------------------

    #[test]
    fn source_is_required() {
        let e = parse("[[rule]]\nscore = 1.0\nregex = 'x %ip%'").unwrap_err();
        // Missing [source] is a deserialize error naming the field.
        assert!(e.to_string().contains("source"), "{e}");

        let e = parse("[source]\n").unwrap_err().to_string();
        assert!(e.contains("identifier"), "{e}");
    }

    #[test]
    fn empty_source_list_is_rejected() {
        let e = parse("[source]\nidentifier = []\n").unwrap_err().to_string();
        assert!(e.contains("empty list"), "{e}");
    }

    #[test]
    fn a_pattern_must_capture_something() {
        let e = parse(r#"
[source]
identifier = "sshd"

[[rule]]
score = 0.2
regex = 'Invalid user'
"#)
        .unwrap_err()
        .to_string();
        assert!(e.contains("captures no address"), "{e}");
        assert!(e.contains("rule #1"), "{e}");
    }

    #[test]
    fn duplicate_ip_macro_is_caught_with_a_useful_message() {
        let e = parse(r#"
[source]
identifier = "sshd"

[[rule]]
score = 0.2
regex = 'from %ip% to %ip%'
"#)
        .unwrap_err()
        .to_string();
        assert!(e.contains("%ip% may only appear once"), "{e}");
    }

    #[test]
    fn a_bad_regex_names_its_rule() {
        let e = parse(r#"
[source]
identifier = "sshd"

[[rule]]
score = 0.2
regex = 'unbalanced ( %ip%'
"#)
        .unwrap_err()
        .to_string();
        assert!(e.contains("rule #1"), "{e}");
    }

    #[test]
    fn scores_must_be_positive() {
        for s in ["0.0", "-1.0", "nan", "inf", "-inf"] {
            let text = format!(
                "[source]\nidentifier = \"sshd\"\n\n[[rule]]\nscore = {s}\nregex = 'x %ip%'\n"
            );
            let e = parse(&text).unwrap_err().to_string();
            assert!(e.contains("greater than zero"), "{e}");
        }
    }

    #[test]
    fn a_regex_past_the_size_limit_is_rejected() {
        let text = "[source]\nidentifier = \"sshd\"\n\n[[rule]]\nscore = 0.5\nregex = '%ip%(a{1000}){1000}'\n";
        assert!(matches!(parse(text), Err(Error::Regex { rule: 1, .. })));
    }

    #[test]
    fn a_non_utf8_rule_file_is_a_read_error() {
        let d = std::env::temp_dir().join(format!("flagger-rules-nonutf8-{}", std::process::id()));
        std::fs::remove_dir_all(&d).ok();
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("bad.toml"), b"[source]\nidentifier = \"\xff\"\n").unwrap();
        let e = RuleSet::load(std::slice::from_ref(&d), true).unwrap_err();
        assert!(matches!(e, Error::Read { .. }), "{e}");
        std::fs::remove_dir_all(&d).ok();
    }

    /// An attacker controls logged fields such as a username, so line length is theirs to pick.
    #[test]
    fn a_megabyte_line_is_matched_in_bounded_time() {
        let rs = RuleSet::load(&[PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("rules.d")], true)
            .expect("shipped rules");
        let line = format!("Invalid user {} from 192.0.2.1 port 22", "a".repeat(1 << 20));
        let started = std::time::Instant::now();
        let hits = rs.test(&line);
        assert!(hits.iter().any(|h| h.ip.is_some()), "the address is still found");
        assert!(started.elapsed() < Duration::from_secs(20), "took {:?}", started.elapsed());
    }

    #[test]
    fn a_zero_ban_is_rejected() {
        let text = "[source]\nidentifier = \"sshd\"\n\n[[rule]]\nscore = 0.5\nban = \"0s\"\nregex = 'x %ip%'\n";
        let e = parse(text).unwrap_err().to_string();
        assert!(e.contains("rule #1: ban must be longer than zero"), "{e}");
    }

    #[test]
    fn unknown_keys_are_rejected() {
        let e = parse(r#"
[source]
identifier = "sshd"

[[rule]]
score = 0.2
regex = 'x %ip%'
bantime = "10s"
"#)
        .unwrap_err()
        .to_string();
        assert!(e.contains("bantime"), "{e}");
    }

    #[test]
    fn a_file_with_no_rules_is_allowed() {
        // Useful for shipping a disabled example; it simply contributes nothing.
        let g = ok("[source]\nidentifier = \"sshd\"\n");
        assert!(g.rules.is_empty());
    }

    // --- the shipped rule files --------------------------------------------

    fn shipped() -> RuleSet {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("rules.d");
        RuleSet::load(&[dir], true).expect("shipped rules must load")
    }

    #[test]
    fn shipped_rules_compile() {
        let rs = shipped();
        assert_eq!(rs.groups.len(), 3, "sshd, dovecot, quasselcore");
        assert_eq!(rs.rule_count(), 12);
    }

    /// Real log lines, one per shipped rule file, taken from the messages the
    /// tallow JSON patterns were written against.
    #[test]
    fn shipped_rules_match_real_lines() {
        let rs = shipped();
        let cases: &[(&str, &str)] = &[
            ("Invalid user admin from 192.0.2.10 port 55232", "192.0.2.10"),
            ("Failed password for root from 192.0.2.11 port 22 ssh2", "192.0.2.11"),
            ("Did not receive identification string from 192.0.2.12 port 5", "192.0.2.12"),
            ("Connection closed by 2001:db8::5 port 22 [preauth]", "2001:db8::5"),
            (
                "Unable to negotiate with 192.0.2.13 port 22: no matching key exchange method found.",
                "192.0.2.13",
            ),
            (
                "pam_unix(dovecot:auth): authentication failure; logname= uid=0 euid=0 \
                 tty=dovecot ruser=a@b rhost=192.0.2.14",
                "192.0.2.14",
            ),
            ("[Info ] Non-authed client disconnected: 192.0.2.15", "192.0.2.15"),
        ];

        for (line, want) in cases {
            let hits = rs.test(line);
            assert!(!hits.is_empty(), "no rule matched: {line}");
            let want: IpAddr = want.parse().unwrap();
            assert!(
                hits.iter().any(|h| h.ip == Some(want)),
                "no rule extracted {want} from: {line}"
            );
        }
    }

    /// The defect in tallow this port exists to fix: its dovecot pattern was
    /// tested against sshd messages because every pattern lived in one list.
    #[test]
    fn groups_are_scoped_to_their_source() {
        let rs = shipped();
        let sshd = rs.groups.iter().find(|g| g.name == "sshd.toml").unwrap();
        let dovecot = rs.groups.iter().find(|g| g.name == "dovecot.toml").unwrap();

        let sshd_line = "Invalid user admin from 192.0.2.10 port 55232";
        assert!(!sshd.matches(sshd_line).is_empty());
        assert!(dovecot.matches(sshd_line).is_empty());

        // And the journal filters keep them apart in the first place.
        assert!(!sshd
            .source
            .matches_entry(|f| (f == "SYSLOG_IDENTIFIER").then_some("auth")));
        assert!(dovecot
            .source
            .matches_entry(|f| (f == "SYSLOG_IDENTIFIER").then_some("auth")));
    }

    #[test]
    fn later_directories_override_by_basename() {
        let tmp = std::env::temp_dir().join(format!("flagger-rules-{}", std::process::id()));
        let a = tmp.join("a");
        let b = tmp.join("b");
        std::fs::create_dir_all(&a).unwrap();
        std::fs::create_dir_all(&b).unwrap();
        std::fs::write(
            a.join("sshd.toml"),
            "[source]\nidentifier = \"sshd\"\n\n[[rule]]\nscore = 0.1\nregex = 'shipped %ip%'\n",
        )
        .unwrap();
        std::fs::write(
            b.join("sshd.toml"),
            "[source]\nidentifier = \"sshd\"\n\n[[rule]]\nscore = 0.9\nregex = 'admin %ip%'\n",
        )
        .unwrap();

        let rs = RuleSet::load(&[a, b], true).expect("load");
        assert_eq!(rs.groups.len(), 1, "same basename must not load twice");
        assert_eq!(rs.rule_count(), 1);
        assert_eq!(rs.groups[0].rules[0].score, 0.9, "the later directory wins");

        std::fs::remove_dir_all(&tmp).ok();
    }

    #[test]
    fn a_missing_directory_is_skipped_unless_named() {
        let missing = PathBuf::from("/nonexistent/rules.d");
        let rs = RuleSet::load(std::slice::from_ref(&missing), false)
            .expect("implicit missing dir is fine");
        assert!(rs.is_empty());
        assert!(RuleSet::load(&[missing], true).is_err());
    }

    /// The example rules in flagger.rules(5) have to actually work. A man page
    /// that ships a pattern which does not compile, or does not match the line
    /// it claims to, is worse than one with no examples at all.
    #[test]
    fn the_documented_example_rules_compile_and_match() {
        let nginx = ok(r#"
[source]
identifier = "nginx"

[[rule]]
score = 0.3
ban   = "15s"
regex = 'Primary script unknown.*client: %ip%,'
"#);
        let line = "FastCGI sent in stderr: \"Primary script unknown\" while reading \
                    response header from upstream, client: 192.0.2.44, server: _";
        assert_eq!(nginx.matches(line), vec![0], "the nginx example must match");
        assert_eq!(
            nginx.rules[0].extract(line),
            Some("192.0.2.44".parse::<IpAddr>().unwrap())
        );

        let postfix = ok(r#"
[source]
unit = "postfix.service"

[[rule]]
score = 0.4
regex = 'warning: unknown\[%ip%\]: SASL LOGIN authentication failed'
"#);
        let line = "warning: unknown[203.0.113.9]: SASL LOGIN authentication failed: \
                    UGFzc3dvcmQ6";
        assert_eq!(postfix.matches(line), vec![0], "the postfix example must match");
        assert_eq!(
            postfix.rules[0].extract(line),
            Some("203.0.113.9".parse::<IpAddr>().unwrap())
        );
        assert_eq!(
            postfix.source.journal_matches(),
            vec!["_SYSTEMD_UNIT=postfix.service"]
        );
    }

    /// flagger.rules(5) documents the tallow-to-flagger conversion with a
    /// worked example; the result of that conversion must parse and match.
    #[test]
    fn the_documented_tallow_conversion_works() {
        let g = ok(r#"
[source]
identifier = "sshd"

[[rule]]
score = 0.2
ban   = "10s"
regex = 'Invalid user .* from %ip% port \d+'
"#);
        let line = "Invalid user admin from 192.0.2.10 port 55232";
        assert_eq!(g.matches(line), vec![0]);
        assert_eq!(g.rules[0].ban, Some(Duration::from_secs(10)));
        assert_eq!(
            g.rules[0].extract(line),
            Some("192.0.2.10".parse::<IpAddr>().unwrap())
        );
    }

    #[test]
    fn expansion_is_literal_elsewhere() {
        // %ip% is the only macro; anything else with percent signs is left alone.
        assert_eq!(expand("100%% sure"), "100%% sure");
        assert!(expand("from %ip%").contains("?P<ip>"));
    }
}
