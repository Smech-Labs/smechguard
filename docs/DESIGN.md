# flagger -- design

A Rust rewrite of tallow (~/git/tallow, C, v22). Same core idea: tail the systemd
journal, match messages against regular expressions, extract the source IP, score
it, and hand repeat offenders to a firewall set. The mechanism is reworked around
a pure policy core and a TOML rule format that an admin can actually read.

Author: Auke Kok <sofar@foo-projects.org>. GPL-3.0-or-later, as tallow.

Not a security application. The disclaimer in tallow's README carries over
verbatim -- flagger reduces log clutter and resource waste at the cost of denying
access to potentially valid users. It does not stop a password guess that
succeeds.


## 1. What tallow does today

`main()` in `src/tallow.c` is the whole loop:

1. `json_load_patterns()` reads `/usr/share/tallow/*.json` then `/etc/tallow/*.json`.
2. `config_parse()` reads `/etc/tallow.conf`, a `key=value` file.
3. `sd_journal_open()`, one `sd_journal_add_match()` per configured filter,
   `sd_journal_seek_tail()`, drain to the end.
4. Probe backends in order nft -> firewall-cmd -> iptables; run the winner's
   `setup()` to create the set and the DROP rule.
5. Loop on `sd_journal_wait()`. For each new entry, read `MESSAGE` and
   `_SOURCE_REALTIME_TIMESTAMP`, call `process_entry()`, then `prune()`.
6. `process_entry()` walks every compiled pattern, `pcre_exec()`s each one,
   and on a 1-group match calls `find()`.
7. `find()` rejects non-IP-ish strings and allowlisted addresses, then adds the
   rule's `score` to that IP's running total. Total >= 1.0 -> full ban for
   `expires`. Otherwise, if the rule carries `ban > 0`, a short throttle ban.
8. `prune()` drops records older than `expires`, and drops *blocked* records at
   `expires / 2`.
9. SIGINT/SIGTERM -> `teardown()` -> exit.

### 1.1 Behaviors that must survive the port

These are load-bearing and easy to lose in a rewrite:

- **Blocked records prune at half life.** `data.c:prune()` expires a blocked
  record at `expires / 2`, deliberately *before* the firewall set entry's own
  timeout runs out. If the record outlived the set entry, an IP could come back,
  find its old score still >= 1.0, and be skipped by the `if (s->blocked) return;`
  early exit while no longer actually blocked. Keep the halving, keep the comment.
  With escalating bans (section 5.2) the halving is taken against the TTL that
  was *actually applied* to that ban, not the global `expires`, since the two are
  no longer the same number.
- **No replay, by cursor rather than timestamp.** `process.c` discards entries
  at or below a `_SOURCE_REALTIME_TIMESTAMP` high-water mark so a rotation does
  not re-score the buffer. flagger does not port the timestamp form: a wall clock
  stepping back (NTP correction, VM resume, `date`) made it drop every entry
  until the clock caught up, silently. flagger remembers the cursor of the last
  entry read instead.
- **A throttle ban does not set `blocked`.** `block.c:block()` only sets
  `s->blocked = true` when `instant_block == 0`. Short bans stay invisible to the
  prune-at-half-life rule, which is correct -- they carry their own set timeout.
- **Backend self-heal.** A failed `block()` triggers teardown -> sleep 1 ->
  setup -> retry, three times, then exit. This recovers from someone flushing the
  ruleset out from under the daemon (a `firewall-cmd --reload`, typically).
- **Rotation handling.** On `SD_JOURNAL_INVALIDATE` tallow reseeks to the tail,
  skipping whatever arrived since the last drain. flagger seeks back to the
  last-read cursor and carries on, so nothing is skipped or re-read; only when
  that entry is gone (vacuumed) does it fall back to the tail, with a warning.

### 1.2 Defects worth fixing rather than porting

- **Rules are not scoped to their source.** `json_load_patterns()` flattens every
  `items` array from every file into one global `patterns` list, and
  `process_entry()` tests all of them against every message. The `filter` key only
  ever becomes an `sd_journal_add_match()` call. So the dovecot pattern is tested
  against sshd messages and vice versa -- wasted work, and a real false-positive
  surface once a site adds a loose nginx rule. `man tallow.patterns` describes a
  scoping that the code does not implement.
- **IP "validation" is a character-set check.** `find()` uses
  `strspn(ip, "0123456789abcdef:.")`, which exists to keep metacharacters out of
  `system()`, not to validate an address. `1.2.3.4.5.6` and `...` both pass.
- **The allowlist is string-prefix matching.** `whitelist_add()` records a length
  when the entry ends in `.` or `:` and does `strncmp`. `10.` covers 10/8 by
  accident of the dot. There is no way to express 100.64.0.0/10 at all.
- **O(n) scan per message.** `blocks` is a `STAILQ` walked linearly in `find()`
  for every match, and `patterns` is walked linearly for every message.
- **Shell-quoting in setup.** `nft_setup()` builds `\\;`-escaped strings for
  `system()`. Correct today, but it is a shell parser away from trouble and it
  spawns five processes to create one table.

Everything in 1.2 is fixed for free by the port; none of it requires new design.


## 2. Non-goals

- No JSON, no YAML, anywhere in the binary.
- No async runtime. One thread, one blocking `sd_journal_wait()`.
- No netlink/nftables-in-process. Shelling out to `nft` is a deliberate choice:
  it keeps the dependency surface at zero and matches what an admin can reproduce
  by hand from the man page.
- No config compatibility with tallow. Clean break, per decision in section 4.
- No database. State persists (section 5.6), but as one small TOML file written
  atomically, not a store with a schema and a migration story.


## 3. Dependencies

Six direct crates. Every one is already vendored in your tree, so this adds no
new recipe to urlinux.

| Crate | Version | Already in | Why |
|---|---|---|---|
| `regex` | 1, `std` | urlinux `upstream-watcher` | Rule matching. `RegexSet` for one-pass. |
| `toml` | 0.8, `parse` | urlinux workspace deps | Config and rules. |
| `serde` | 1, `derive` | urlinux workspace deps | Deserialize into the config structs. |
| `lexopt` | 0.3 | ca-trust | Argument parsing. Six flags do not justify clap. |
| `libc` | 0.2 | urlinux workspace deps | `sigaction` for SIGTERM/SIGINT/SIGUSR1. |
| `rustix` | 1, `fs` | ca-trust, boot-manager | Atomic state-cache writes. |

Plus `libsystemd` linked at build time for sd-journal -- the same runtime
dependency tallow already has.

`rustix` is here for exactly the reason this section used to say it would be:
the state cache in 5.6 needs an atomic write, so `src/atomic.rs` is
`boot-manager/src/atomic.rs` carried over rather than a second implementation of
the same four syscalls. Keep the two in sync by hand.

One note on `toml` 0.8 + `serde` derive: it drags in the `proc-macro2`/`quote`/
`syn` trio at build time. Extracting from `toml::Table` by hand would avoid that
for maybe 120 lines of manual field plumbing. Recommendation is to take the derive
-- urlinux already builds that trio, so the marginal cost is zero, and hand-rolled
extraction is exactly where config bugs live.


## 4. Configuration

Two files, both TOML, both optional. Built-in defaults run a working sshd setup.

### 4.1 /etc/flagger/flagger.toml

```toml
# Score/record lifetime, and the ban duration for a score-triggered ban.
expires = "1h"

# auto | true | false. auto probes /proc/sys/net/ipv6, as tallow does.
ipv6 = "auto"

# Create the firewall table/set/rule on startup and remove them on exit.
# Set false to manage them yourself; see flagger.toml(5) for the commands.
manage_rules = true

# Never banned. Real CIDR, both families.
allow = [
  "127.0.0.0/8",
  "::1/128",
  "10.0.0.0/8",
  "172.16.0.0/12",
  "192.168.0.0/16",
]

# Scores and offense history survive a restart and a reboot. See section 5.6.
# An empty path disables persistence.
[state]
path     = "/var/lib/flagger/state.toml"
interval = "15m"   # periodic save; 0 saves only on exit

# Repeat offenders are banned for longer each time. See section 5.2.
[escalate]
factor = 2      # each further ban is this many times the last. 1 disables.
max    = "7d"   # ceiling on an escalated ban.
forget = "7d"   # quiet time after a ban ends before the history is dropped.

# Offenders are aggregated by neighbourhood, and bans already earned in a
# prefix both scale a member's score and stack onto its ban-length ladder.
[subnet]
v4         = 24    # 0 disables aggregation for v4
v6         = 64    # a /64 is one allocation; v6 needs this more than v4 does
multiplier = 0.5   # score * (1 + neighbours * multiplier)
max        = 4.0   # ceiling on that multiplier

[paths]
nft = "/usr/sbin/nft"
```

Every scalar key is top-level and every table header comes last, because TOML
binds bare keys to the most recent `[table]`. A `manage_rules` written below
`[escalate]` would silently become `escalate.manage_rules` and be ignored.
`--check` reports unknown keys for exactly this reason.

Changes from `tallow.conf`:

- `nocreate = 1` becomes `manage_rules = false`. Positive sense; no double
  negative in the common path.
- `ipt_path` / `fwcmd_path` / `nft_path` were directories with the binary name
  appended in C. `[paths]` names the full binary. More typing, no guessing.
- There is no `backend` key: nft is the only backend (section 5.5).
- `whitelist=` repeated N times becomes one `allow` array of CIDRs.
- Durations are strings: `"30s"`, `"15m"`, `"1h"`, `"2h30m"`. A bare integer is
  accepted and read as seconds, so `expires = 3600` still works.
- `[escalate]` is new: tallow had no memory of repeat offenders at all.

### 4.2 Rules: /etc/flagger/rules.d/*.toml and /usr/share/flagger/rules.d/*.toml

Shipped rules live under `/usr/share`; admin rules under `/etc`. A file in `/etc`
with the same basename replaces the shipped one entirely -- same override rule as
tallow, and the same rule as every other drop-in directory on the system.

`sshd.toml`, the full port of `data/sshd.json`:

```toml
[source]
identifier = ["sshd", "sshd-session"]

[[rule]]
score = 0.2
regex = 'Failed .* for .* from %ip% port \d+ ssh2'

[[rule]]
score = 0.2
regex = 'error: PAM: Authentication failure for .* from %ip%'

[[rule]]
score = 0.2
ban   = "10s"
regex = 'Invalid user .* from %ip% port \d+'

[[rule]]
score = 0.3
ban   = "10s"
regex = 'Did not receive identification string from %ip% port \d+'

[[rule]]
score = 0.4
ban   = "15s"
regex = 'Bad protocol version identification .* from %ip%'

[[rule]]
score = 0.5
ban   = "30s"
regex = 'Failed .* for root from %ip% port \d+ ssh2'

[[rule]]
score = 0.6
ban   = "1m"
regex = 'Unable to negotiate with %ip% port \d+: no matching key exchange method found'
```

Five deliberate simplifications over the JSON:

1. **`%ip%` replaces the hand-written character class.** Every single tallow rule
   spells out `([0-9a-z:.]+)` -- a class that also matches `sshd`, `port`, and
   most hostnames. `%ip%` expands to a permissive IPv4/IPv6 alternation wrapped in
   a named capture group. The regex stays permissive on purpose: the extracted
   text is then run through `IpAddr::from_str`, which is the actual authority. A
   rule author never types an address pattern again.
2. **No `MESSAGE=` prefix.** tallow matches against the raw journal field
   including its `MESSAGE=` prefix, so every pattern carries it. flagger matches
   the message body; the prefix is implicit.
3. **`ban` is optional.** `"ban": 0` in JSON meant score-only. Here you omit the
   key. Present means "ban immediately for this long, every time this matches",
   which is what the C called an instant/throttle block.
4. **TOML literal strings kill the double-backslash.** JSON forced `\\d+` and
   `\\[preauth\\]`. Single-quoted TOML strings take the regex verbatim: `\d+`.
5. **`[source]` binds the rules in the file to their journal filter**, and the
   binding is real this time -- see section 5.2.

`[source]` accepts three forms:

```toml
identifier = ["sshd", "sshd-session"]  # -> SYSLOG_IDENTIFIER=...
unit       = "dovecot.service"         # -> _SYSTEMD_UNIT=...
match      = { _COMM = "quasselcore" } # -> escape hatch, any journal field
```

All three lower to `sd_journal_add_match()` calls. Multiple values for one field
OR together; different fields AND together -- that is sd-journal's own semantics,
documented rather than reinvented.


## 5. Architecture

```
src/
  main.rs          wiring, signals, the loop
  args.rs          lexopt
  config.rs        flagger.toml   -> Config
  rules.rs         rules.d/*.toml -> RuleSet, %ip% expansion, RegexSet build
  duration.rs      "2h30m" -> Duration
  allow.rs         CIDR parse + containment, no crate
  tracker.rs       the policy core -- pure, no I/O
  journal/
    mod.rs         safe Iterator over matching entries
    sys.rs         the unsafe extern "C" block, ~10 fns
  backend/
    mod.rs         trait Backend, the Runner seam, the retry wrapper
    nft.rs         the only backend
  notify.rs        sd_notify READY/WATCHDOG, a datagram write, no crate
  state.rs         the /var/lib state file: save, load, age by downtime
  atomic.rs        temp + fsync + rename + fsync parent (from boot-manager)
```

Following boot-manager's convention: `tracker` is pure and I/O-free, and it is the
part worth testing. Everything that touches the world sits behind `Backend` and
the journal iterator.

### 5.1 The policy core

```rust
pub enum Action {
    Ignore,
    Throttle { ip: IpAddr, ttl: Duration },
    Ban      { ip: IpAddr, ttl: Duration, offense: u32 },
}

impl Tracker {
    /// Score a match. `now` is injected -- no clock inside the core.
    pub fn observe(&mut self, ip: IpAddr, score: f32,
                   ban: Option<Duration>, now: Instant) -> Action;

    /// Drop expired records. Blocked ones expire at half the applied TTL (1.1).
    pub fn prune(&mut self, now: Instant);
}
```

`observe` returns a decision; it never blocks anything itself. That is what makes
the interesting logic -- score accumulation, the >= 1.0 threshold, the
already-blocked short circuit, the half-life prune, the escalation ladder --
testable with `cargo test` as an ordinary user, with no journal, no root, and no
nft. tallow's test suite needs libcheck and can only reach `process_entry`.

Storage is `HashMap<IpAddr, Record>` instead of a `STAILQ`, so `observe` is O(1)
against tallow's O(n), and `prune` is one `retain`. `malloc_trim` has no analogue
and needs none.

### 5.2 Escalating bans

tallow bans every offender for exactly `expires` and then forgets them
completely. A bot that comes back every hour, forever, is treated as a first-time
offender every single hour. flagger counts offenses and lengthens the ban:

```
ttl(n) = min(expires * factor^(n-1), max)      n = 1, 2, 3, ...
```

With the defaults (`expires = "1h"`, `factor = 2`, `max = "7d"`) that ladder is
1h, 2h, 4h, 8h, 16h, 32h, 64h, then the 7d ceiling. `factor = 1` reproduces
tallow's flat behavior exactly, which is the escape hatch if a site wants it.

**The retention consequence, which is the whole difficulty.** Escalation needs to
know how many times an address has been banned before. tallow's `prune()` deletes
the record outright, so if flagger kept that behavior the offense count would die
with the record and every offender would read as `n = 1` forever -- the feature
would silently never fire. So a record now has *two* independent lifetimes:

| Tier | Holds | Lives until |
|---|---|---|
| Score | `score`, and the `blocked` short-circuit | half the applied ban TTL if banned; else `last_seen + expires` |
| Offense | `offenses`, `last_ban_end` | `last_ban_end + forget` |

The score tier keeps tallow's semantics unchanged, including the half-life rule
in 1.1. The offense tier outlives it, and is what the ladder reads. A record is
evicted only when *both* tiers have lapsed; an address that was scored but never
banned has no offense tier and is evicted on the score clock alone, so the memory
profile for ordinary noise is what it always was.

`forget` is measured from when the last ban *ended*, not when it started.
Measuring from the start would mean a 7d ban with a 7d `forget` drops the history
at the exact moment the ban lapses, and the ladder would reset for an offender
who had just served the longest ban flagger can issue.

#### Stacking penalties across a neighbourhood

Abuse clusters. An address that starts probing from a prefix which has already
produced bans is very rarely a coincidence, so flagger aggregates offenders into
neighbourhoods -- IPv4 `/24`, IPv6 `/64`, both configurable, `0` disables a
family -- and keeps one counter per prefix: the total bans issued to hosts in it.

For a given address, `neighbours = prefix.bans - own.offenses`. Subtracting its
own bans is what stops a single persistent bot counting itself twice, once
through its own ladder and again as its own bad neighbour.

That number does two things:

- **Scales the score**: `score * (1 + neighbours * multiplier)`, capped at
  `subnet.max`. An address in a hot prefix reaches the threshold sooner.
- **Stacks the ladder**: the rung becomes `own.offenses + neighbours`. A *first*
  offense in a prefix that has already earned three bans is rung 4, so with the
  default factor it is banned for 8h rather than 1h.

Measured end to end, four hosts appearing in one `/24` in turn:

```
banned 203.0.113.11 for 1h (offense 1)
banned 203.0.113.12 for 2h (offense 1, +1 in 203.0.113.0/24)
banned 203.0.113.13 for 4h (offense 1, +2 in 203.0.113.0/24)
banned 203.0.113.99 for 8h (offense 1, +3 in 203.0.113.0/24)
banned 198.51.100.7 for 1h (offense 1)
```

**The default is deliberately sharp.** `multiplier = 0.5` is more aggressive
than the ladder alone suggests, because rule scores stack within a message. A
`Failed password for root` line matches two shipped rules -- the general
`Failed .* for .*` at 0.2 and the root-specific one at 0.5 -- for 0.7 raw. One
banned neighbour scales that to 1.05, so it crosses on the *first* message
rather than the second. That is intended: a direct SSH attempt as root is about
as strong a signal of malice as a single log line carries, and next door to a
known offender it does not deserve a second chance. `subnet.multiplier = 0.25`
is the knob that backs it off for a site that disagrees.

**Why a multiplier and not a starting score.** The safety property is structural
rather than a cap: any multiple of zero activity is still zero. flagger can never
ban an address that has done nothing itself, however bad its neighbours are. A
head-start score would need `max < 1.0` enforced in config validation to get the
same guarantee, and would lose it the moment someone raised the number.

**Why not ban the prefix outright.** It is the obvious next step and it is
deliberately not taken: a v4 `/24` can be a whole campus behind one NAT, and
banning it turns a login-noise reducer into an outage. The cost is that a
rotating IPv6 `/64` is only slowed, not stopped -- each fresh address is scaled
hard and banned long, but it still has to act before anything happens to it.

Neighbourhood history expires on the same `forget` clock as a host, measured from
the end of the last ban in the prefix. Without that the counter would only climb,
and a prefix that misbehaved once would keep penalising whoever moved in later.
An allowlisted address never joins a neighbourhood at all, so an exempt host
cannot stain its own `/24`.

Two deliberate exclusions:

- **A throttle is not an offense.** Rule-level `ban = "10s"` fires on every single
  match by design, so counting throttles would run an address up the ladder in
  seconds. Only crossing the score threshold into a full ban increments `n`.
- **Re-banning inside the half-life window does not double-count** in practice: a
  blocked address is being DROPped, so it generates no further journal messages to
  score. Between the half-life clear and the firewall entry's own expiry the score
  restarts from zero, so re-reaching the threshold takes a full fresh 1.0 of
  evidence. That is the safe direction to err in.

### 5.3 Matching

Rules are grouped by source. Each group compiles its own `RegexSet` plus the
individual `Regex` objects:

```rust
struct Group {
    matches: Vec<JournalMatch>,  // what we told sd-journal to give us
    set:     RegexSet,           // all patterns in this group, one automaton
    rules:   Vec<Rule>,          // parallel to set, holds score/ban/regex
}
```

Per message: identify the group from the entry's own fields, then one
`set.matches(msg)` pass over the group's automaton, then a `captures()` only on
the rules that actually hit. tallow runs `pcre_exec()` once per pattern per
message unconditionally -- on a busy sshd with 30 loaded rules that is 30 full
scans of every line. This is one scan, and it only scans the rules that belong to
that service.

The IP comes from the capture group named `ip` if present (which `%ip%` creates),
otherwise capture group 1, so a hand-written rule with a plain group still works.
The captured text goes through `IpAddr::from_str`; on failure the match is
dropped and logged once at debug level.

### 5.4 Journal binding

One `unsafe extern "C"` block in `journal/sys.rs`, roughly:

```rust
#[link(name = "systemd")]
unsafe extern "C" {
    fn sd_journal_open(ret: *mut *mut c_void, flags: c_int) -> c_int;
    fn sd_journal_close(j: *mut c_void);
    fn sd_journal_add_match(j: *mut c_void, data: *const c_void, size: usize) -> c_int;
    fn sd_journal_add_disjunction(j: *mut c_void) -> c_int;
    fn sd_journal_seek_tail(j: *mut c_void) -> c_int;
    fn sd_journal_next(j: *mut c_void) -> c_int;
    fn sd_journal_previous(j: *mut c_void) -> c_int;
    fn sd_journal_get_cursor(j: *mut c_void, cursor: *mut *mut c_char) -> c_int;
    fn sd_journal_seek_cursor(j: *mut c_void, cursor: *const c_char) -> c_int;
    fn sd_journal_test_cursor(j: *mut c_void, cursor: *const c_char) -> c_int;
    fn sd_journal_wait(j: *mut c_void, timeout_usec: u64) -> c_int;
    fn sd_journal_get_data(j: *mut c_void, field: *const c_char,
                           data: *mut *const c_void, len: *mut usize) -> c_int;
}
```

`journal/mod.rs` wraps that in a `Journal` struct with a `Drop` impl that calls
`sd_journal_close`, and exposes entries as a safe iterator yielding
messages plus the cursor of the current entry. All `unsafe` in the crate lives in these two
files. Messages are not guaranteed UTF-8, so the wrapper uses
`String::from_utf8_lossy` rather than assuming.

### 5.5 Backends

```rust
pub trait Backend {
    fn name(&self) -> &'static str;
    fn probe(&self) -> bool;
    fn setup(&mut self, cfg: &Config) -> Result<()>;
    fn teardown(&mut self) -> Result<()>;
    fn block(&mut self, ip: IpAddr, ttl: Duration) -> Result<()>;
}
```

One `block`, not tallow's `block`/`block6` pair -- `IpAddr` already carries the
family, so the v4/v6 split moves inside the impl where it belongs.

**nft is the only backend.** tallow carried three and probed nft -> firewall-cmd
-> iptables, but firewalld has used the nftables backend by default for years,
so on a current host the other two are code paths that mostly do not get taken.
Dropping them removes the probe ladder, the `ipset` dependency, and the
`fwcmd_path`/`ipt_path` config keys in one go. There is therefore no `backend`
key: a setting with exactly one legal value is a knob that does nothing. It
comes back if a second backend ever does. A host without a working `nft` is a
startup failure rather than a silent fallback to iptables -- which is the honest
outcome, since the fallback was the least tested path in tallow.

The trait stays despite having one implementor, because two things need the
seam: the retry wrapper, and `Runner`.

`Runner` is what makes a root-only component testable. A backend never calls
`Command` directly; it calls `Runner::run(bin, args, stdin)`. `Exec` executes,
and the test `Recorder` records. So the exact nft command line is asserted in
`cargo test` with no root, no nft installed, and no risk to the host's firewall:

```rust
n.block(ip("192.0.2.1"), Duration::from_secs(7200))?;
assert_eq!(n.runner.args_of(0),
    "add element inet flagger v4 { 192.0.2.1 timeout 7200s }");
```

Every invocation is an argv exec, never a shell. tallow already does this for
`block` via `run_cmd()`, but still uses `system()` for setup and teardown, which
is why `nft_setup()` is full of `\\;`. Setup is one process fed a batch on stdin:

```
add table inet flagger
add set inet flagger v4 { type ipv4_addr; flags timeout; timeout 3600s; }
add set inet flagger v6 { type ipv6_addr; flags timeout; timeout 3600s; }
add chain inet flagger input { type filter hook input priority filter; policy accept; }
flush chain inet flagger input
add rule inet flagger input ip saddr @v4 drop
add rule inet flagger input ip6 saddr @v6 drop
```

That has three properties tallow's five `system()` calls did not. nft applies a
batch as a transaction, so a half-built ruleset is not a state flagger can be
left in. No shell is involved, so the escaping is gone. And `flush chain` makes
it idempotent -- tallow's plain `add rule` stacked another copy of both drop
rules onto the chain on every restart.

The sets are deliberately never flushed: their elements *are* the live bans and
they carry their own timeouts, so an unclean restart leaves existing bans in
force. Only the chain is rebuilt.

Teardown stays the one-liner it already is: `nft delete table inet flagger`.

The self-heal retry from `block.c` is a wrapper around `block` rather than
anything the impl knows about: on failure, teardown -> setup -> retry, three
times, then give up. It is what recovers when someone flushes the ruleset out
from under the daemon. With `manage_rules = false` teardown and setup are no-ops,
so the three rounds are plain re-blocks that can still absorb a transient nft
failure; the log says "retrying" rather than "re-initializing" for them.

### 5.6 State across restarts

tallow held everything in RAM, so a restart forgot every score and every offense
count. That mattered little when all bans were a flat hour. With an escalation
ladder and neighbourhood stacking it matters a lot: an offender could reset its
own ladder by waiting for a `systemctl restart`, and a reboot wiped every
prefix's history. So the tracker is serialised to
`/var/lib/flagger/state.toml` on exit and every `state.interval` while running.

`/var/lib`, the FHS home for variable state meant to persist. flagger *could*
rebuild this by watching the journal again, which is the argument for
`/var/cache` -- but rebuilding takes exactly as long as the offenders take to
come back, and until they do every one of them has a clean ladder and an empty
neighbourhood. Surviving a cache purge is the whole point of keeping the file at
all, so it lives with state. `StateDirectory=flagger` in the unit is what makes
the directory writable under `ProtectSystem=strict`.

**Why the file stores time remaining, not timestamps.** This is the constraint
that shaped the tracker. `Instant` is CLOCK_MONOTONIC, so its epoch is boot:
seconds after a reboot there is no representable instant three days in the past,
and a file saying "last banned at T" cannot be turned back into one. Every time
in `tracker` is therefore a *deadline* rather than an origin -- `score_until`,
`short_until`, `ends_at`, `forget_until` -- all of which are now-or-later and
rebuild cleanly as `now + remaining`.

Downtime is the only thing left to account for, and that does need a wall clock,
so the file carries a `saved` stamp in UNIX seconds. On load the elapsed wall
time is subtracted from every remaining value; whatever ran out while flagger was
down does not come back, and a record with nothing left on any clock is dropped
rather than restored as a husk. A backwards clock step (an NTP correction across
a restart) is clamped to zero elapsed rather than credited, costing at most a
slightly over-long ban.

**Restoring a ban means re-applying it.** A clean shutdown deletes the nft table,
so a restored record that still claimed to be blocked would short-circuit
`observe` while nothing at all was dropping that address's packets. That is the
bypass the half-life rule in 1.1 exists to prevent, walked back in through the
state file. `Tracker::active_bans` hands the daemon every live ban with the time
it has left, and those go into the set before `READY=1` is sent -- so an address
banned before the restart is still banned the moment flagger starts filtering
again.

**Growth is capped, not merely aged.** Retention bounds how long a record lives,
not how many exist: a hard enough scan yields arbitrarily many distinct
addresses inside one `forget` window, and both the in-memory table and the file
would grow without limit. `state.max_records` is the backstop, enforced in
`prune` so it bounds memory as well as the file. Eviction is by value --
never-banned before banned, then fewer offenses, then less time left -- because
dropping a record with a live ban loses a ban that is currently in the firewall.
At ~170 bytes per address the 25000 default is about 4 MB and under two seconds
to load.

The cache is an optimisation, never a requirement: missing, unreadable, corrupt,
or from a future `version` are all a warning and an empty tracker. The
alternative -- refusing to start because a cache file is bad -- would leave the
host with no filtering at all, which is strictly worse than a forgotten score.
A saved score that is NaN, infinite or negative is narrower damage: that score
loads as 0, the record keeps its offenses and ban timers, and the load logs one
warning per file with the count.

### 5.7 Process integration

- **sd_notify** without a crate: read `NOTIFY_SOCKET`, write `READY=1` after
  backend setup, and `WATCHDOG=1` each loop iteration if `WATCHDOG_USEC` is set.
  A `UnixDatagram::send_to` and about 20 lines. Lets the unit be `Type=notify`,
  so `systemctl start` blocks until the firewall rules genuinely exist.
- **Log priority.** Prefix stderr lines with `<3>`/`<4>`/`<6>`; journald parses
  the prefix and files the line at the right priority. tallow's `fprintf(stderr)`
  lands everything at `err`. No dependency, no logging crate.
- **SIGUSR1 dumps the score table** -- and unconditionally, not gated behind a
  `-DDEBUG=1` build like tallow's, which means in practice nobody has ever used
  it. Output goes to the journal at info.
- **Unit hardening.** flagger needs `CAP_NET_ADMIN` and to exec `nft`, so
  `DynamicUser` and `PrivateNetwork` are out, but the rest applies:
  `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`,
  `NoNewPrivileges=yes`, `MemoryDenyWriteExecute=yes`,
  `RestrictAddressFamilies=AF_UNIX AF_NETLINK`, `SystemCallFilter=@system-service`,
  `CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW`.


## 6. CLI

tallow has no arguments at all. flagger gets a small set, and two of them are the
reason `lexopt` is worth linking:

```
flagger                      run the daemon
flagger --check              parse config + all rules, report, exit
flagger --test <line>        show which rules match a line and what IP they extract
flagger --config <path>      default /etc/flagger/flagger.toml
flagger --rules-dir <path>   repeatable; default /usr/share then /etc
flagger --dry-run            score and log decisions, never touch the firewall
flagger --version
```

`--check` and `--test` are the features fail2ban users actually miss when they
leave it -- `fail2ban-regex` is the one part of that tool worth keeping. Both run
as an unprivileged user with no journal and no firewall, which makes writing a new
rule an edit-and-check loop instead of an edit-restart-and-hope loop.

```
$ flagger --test 'Invalid user admin from 192.0.2.10 port 55232'
rules.d/sshd.toml:[[rule]] #3   score 0.2  ban 10s   ip 192.0.2.10
1 of 24 rules matched
```

`--dry-run` covers the deployment worry in tallow's README: run it for a day,
read the journal, confirm it would not have banned your own users.


## 7. Layout and build

```
flagger/
  Cargo.toml           single crate, not a workspace -- ca-trust shape
  Makefile             build/install/clean, like ca-trust and boot-manager
  README.md
  COPYING              GPL-3.0-or-later
  docs/DESIGN.md       this file
  man/flagger.8.md     mandown -> flagger.8
  man/flagger.toml.5.md
  man/flagger.rules.5.md
  systemd/flagger.service
  rules.d/sshd.toml dovecot.toml quasselcore.toml
  src/                 section 5
  tests/               integration tests over the pure core
```

Man pages are authored in markdown, as tallow's were, and rendered with
`mandown`: 1.3MB, pure Rust, so it needs no toolchain this project does not
already have. The rendered roff is also committed beside the source, so
building outside the distribution needs no converter. The distribution package
runs `make man` with mandown as a build dependency, so what it ships is always
rendered from the markdown. `make man` regenerates, and `make man-check` fails
if the committed roff has drifted from the markdown.

mandown 1.1.1 took the backslash escaping this project once carried as a
contrib patch (a documented `\d+` rendered as `+`). The distribution's mandown
adds fixes for code-span quoting, definition lists and nested fonts; a stock
crates.io build renders those differently.

`Cargo.toml` mirrors ca-trust's release profile -- `panic = "abort"`, `strip`,
`lto = "fat"`, `codegen-units = 1`.

Binary installs to `/usr/bin/flagger`, not `/usr/sbin` -- `/usr/sbin` is a symlink
to `/usr/bin` on the systems this targets, and urlinux has no split.


## 8. Implementation order

Each step builds, tests, and is independently reviewable.

1. **Skeleton.** `Cargo.toml`, `Makefile`, `COPYING`, arg parsing, `--version`.
2. **`duration.rs` + `allow.rs`.** Pure, fully unit-tested, no dependencies on
   anything else. CIDR containment for v4 and v6, including the mapped-v4 case.
3. **`config.rs`.** flagger.toml -> Config, defaults, error messages that name the
   file and key. `--check` starts working here.
4. **`rules.rs`.** TOML -> RuleSet, `%ip%` expansion, RegexSet compilation.
   `--test` starts working here. This is the step where the format earns its keep,
   so port all three shipped rule files as fixtures and assert they compile.
5. **`tracker.rs`.** The policy core and its tests. Port the scoring cases from
   `tallow/tests/` plus the half-life prune case, which the C has no test for.
6. **`backend/`.** nft only, behind the `Runner` seam so the exact command
   lines are asserted without root or a firewall.
7. **`journal/`.** The FFI, the safe wrapper, rotation handling by cursor.
8. **`main.rs`.** Wire it together, signals, `notify.rs`, the loop.
9. **Packaging.** Unit file, man pages, install rules, `--dry-run` soak against a
   real sshd on a real box before this replaces tallow anywhere.

Steps 2-5 need no root, no journal, and no firewall. That is most of the program.


## 9. Open questions

- **Repository.** `~/git/flagger` is not a git repo yet. `git init` before step 1.
- **`%ip%` and hostnames.** sshd logs a hostname instead of an address when
  `UseDNS yes` is set. tallow's `([0-9a-z:.]+)` matched those happily and fed
  them to ipset, which rejected them. In flagger such a line does not match at
  all -- `%ip%`'s v4 branch needs four dotted numbers and its v6 branch needs a
  colon, so `scanner.example.com` satisfies neither, and the rule never fires.
  That is quieter than the `IpAddr::from_str` rejection originally sketched here,
  but it also means there is no natural place to warn the admin that `UseDNS` is
  costing them every ban on that service. Options are a `--check` note, a
  startup probe of `sshd_config`, or leaving it to documentation. Unresolved;
  documentation for now. Should a rule be able to opt into resolving hostnames?
  No -- a DNS lookup per log line, on attacker-controlled names, is not something
  a banning daemon should be doing.
- **A `%user%`-style macro family.** `%ip%` proves the concept. Whether a
  `%port%` or `%user%` follows depends on whether real rules want them; do not
  add them speculatively.
- **Score decay.** tallow's score never decays -- it accumulates until the whole
  record expires. A half-life decay would be a behavior change, and possibly a
  better one, but it is a separate proposal and not part of this port.
