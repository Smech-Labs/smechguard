% FLAGGER.TOML(5)
% Auke Kok `<sofar@foo-projects.org>`

# flagger.toml

Configuration file for flagger(8).

## SYNOPSIS

`/etc/flagger/flagger.toml`

## DESCRIPTION

TOML. Every key is optional; the built-in defaults run a working sshd setup, so
an absent file is not an error. Rules live in separate files -- see
flagger.rules(5).

Every key is validated. An unrecognised key, a misspelled one, or a value that
does not parse is a startup failure naming the file and the key, not something
quietly ignored. Run `flagger --check` after editing to see the resolved
configuration, including what each setting actually works out to.

**Table ordering matters.** TOML binds a bare key to the most recent `[table]`
header, so all the top-level keys below must come *before* the first table. A
`manage_rules` written under `[escalate]` becomes `escalate.manage_rules` and is
rejected as unknown.

## TOP-LEVEL KEYS

`expires` = *duration*
:   How long a score record lives, and how long a first offense is banned for.
    Later offenses multiply this -- see `[escalate]`. Default `"1h"`.

`ipv6` = `true` | `false` | `"auto"`
:   Whether to create the IPv6 set and drop IPv6 traffic. `"auto"` checks for
    `/proc/sys/net/ipv6`. With IPv6 off, v6 addresses are still scored and
    logged, they are simply not blocked. Default `"auto"`.

`manage_rules` = `true` | `false`
:   Whether flagger(8) creates its nftables table at startup and removes it on
    exit. Set `false` to manage the ruleset yourself; see MANUAL FIREWALL SETUP.
    Default `true`.

`allow` = \[ *cidr*, ... ]
:   Networks that are never banned. Entries are CIDR in either family; a bare
    address is a host route. Host bits below the prefix are masked off, and
    `--check` prints the masked form, so `192.168.1.0/16` is shown back to you as
    `192.168.0.0/16`. An address here is never scored and never joins a
    neighbourhood.

    Default: `127.0.0.0/8`, `::1/128`, `10.0.0.0/8`, `172.16.0.0/12`,
    `192.168.0.0/16`. Setting this replaces the defaults; include them if you
    still want them.

    Note that tallow(1) used leftmost string matching here, so `whitelist=10.`
    worked. That is not valid CIDR and is rejected -- write `10.0.0.0/8`.

## DURATIONS

Anywhere a *duration* is accepted, write a string with units: `"30s"`, `"15m"`,
`"1h"`, `"2h30m"`. Units are `s`, `m`, `h`, `d` and may be combined. A bare
integer is read as seconds, so tallow(1)'s `expires=3600` still means an hour.

## \[escalate]

Repeat offenders are banned for longer each time:

    ttl(n) = min(expires * factor^(n-1), max)

`factor` = *integer*
:   Multiplier per further offense. `1` disables escalation entirely, which is
    tallow(1)'s flat behaviour. Default `2`.

`max` = *duration*
:   Ceiling on an escalated ban. Must be at least `expires`. Default `"7d"`.

`forget` = *duration*
:   How long an address must stay quiet, measured from the end of its last ban,
    before its history is dropped and its ladder resets. Default `"7d"`.

With the defaults, an address that keeps coming back is banned for 1h, 2h, 4h,
8h, 16h, 32h, 64h, then 7d. `flagger --check` prints this ladder for your
settings.

## \[subnet]

Abuse clusters. An address that starts probing from a network which has already
produced bans is rarely a coincidence, so offenders are aggregated by network
and bans already earned there count against everything else in it.

The effect is twofold: scores are multiplied by `1 + neighbours * multiplier`,
capped at `max`; and the neighbour count is added to the escalation rung, so a
first offense next to three banned neighbours is banned as if it were a fourth.

`v4` = *prefix length*
:   IPv4 aggregation width, `0`..`32`. `0` disables aggregation for IPv4.
    Default `24`.

`v6` = *prefix length*
:   IPv6 aggregation width, `0`..`128`. `0` disables it. Default `64`, because a
    `/64` is the standard single allocation. Per-address tracking is close to
    useless against IPv6 -- an attacker holding a `/64` has more addresses than
    you will ever see, and each one looks new.

`multiplier` = *float*
:   Score gain per ban already earned by a *neighbour*. `0` disables score
    scaling while leaving the ladder stacking in place. Default `0.5`.

`max` = *float*
:   Ceiling on the multiplier. Must be at least `1.0`. Default `4.0`.

An address's own repeat offenses are not counted as its own bad neighbours, so
a lone persistent bot escalates through its own ladder and no faster.

This can never ban an address that has done nothing: the penalty is a
multiplier, and any multiple of no activity is still none. It only means an
address in a bad neighbourhood reaches the threshold sooner and is held longer
when it does.

**The default is deliberately sharp.** Rule scores stack within one message: an
sshd root password failure matches both the general failure rule (0.2) and the
root-specific one (0.5), for 0.7. One banned neighbour scales that to 1.05, so
it crosses on the first message. That is intended -- a direct SSH attempt as
root next door to a known offender does not get a second chance. Set
`multiplier = 0.25` if you want one.

## \[state]

Scores, offense counts and per-network history are written to a file so that a
restart or a reboot does not hand every offender a clean slate. Without it, an
attacker resets their own escalation ladder by waiting for you to restart the
service.

`path` = *path*
:   Where to keep it. An empty string disables persistence entirely. Default
    `"/var/lib/flagger/state.toml"`.

`interval` = *duration*
:   How often to write while running, which bounds what an unclean shutdown
    costs. `0` writes only on exit. Default `"15m"`.

`max_records` = *integer*
:   Ceiling on tracked addresses, applied separately to tracked networks. `0`
    means unlimited. Default `25000`.

    Retention bounds how *long* a record lives, not how many there are: a hard
    enough scan produces arbitrarily many distinct addresses inside one
    `escalate.forget` window. This is the backstop. When it is reached, the least
    valuable records go first -- never-banned before banned, then fewer offenses,
    then less time left -- and flagger(8) logs that it has started doing so.

    Raise it if you would rather keep the history and pay the size; lower
    `escalate.forget` if you would rather have fewer records to begin with.

The file is TOML and can be read directly. It stores time *remaining* rather
than timestamps, so downtime is subtracted on load and anything that ran out
while flagger(8) was not running does not come back. A missing, corrupt or
future-version file is a warning and an empty tracker, never a refusal to
start.

Size is roughly 170 bytes per tracked address, so the default `max_records` of
25000 caps the file at about 4 MB and its load at under two seconds. For scale,
ten thousand addresses is about 1.7 MB and a hundred thousand about 17 MB,
taking some seconds to read at startup -- which is why the cap exists.

Below the cap, the number of addresses is bounded by retention rather than by
traffic: a banned one is held for its ban plus `escalate.forget`, one merely
scored for `expires`. With the defaults that is a fourteen-day window for
banned addresses.

Bans still in force are pushed back into the firewall at startup, before the
service reports itself ready.

## \[paths]

`nft` = *path*
:   The nft(8) binary. Default `"/usr/sbin/nft"`.

There is no `backend` key: nftables is the only backend. tallow(1) also carried
firewall-cmd and iptables, but firewalld has used the nftables backend for years
and those paths were the least tested code in it.

## EXAMPLE

```toml
expires = "1h"
ipv6 = "auto"
manage_rules = true

allow = [
  "127.0.0.0/8",
  "::1/128",
  "10.0.0.0/8",
  "172.16.0.0/12",
  "192.168.0.0/16",
  "203.0.113.7",        # the office
]

[escalate]
factor = 2
max    = "7d"
forget = "7d"

[subnet]
v4         = 24
v6         = 64
multiplier = 0.5
max        = 4.0

[state]
path     = "/var/lib/flagger/state.toml"
interval = "15m"

[paths]
nft = "/usr/sbin/nft"
```

## MANUAL FIREWALL SETUP

With `manage_rules = false`, flagger(8) adds and removes set elements but
creates nothing. Build the table yourself before starting it, substituting your
`expires` for the timeouts:

```
nft -f - <<'EOF'
add table inet flagger
add set inet flagger v4 { type ipv4_addr; flags timeout; timeout 3600s; }
add set inet flagger v6 { type ipv6_addr; flags timeout; timeout 3600s; }
add chain inet flagger input { type filter hook input priority filter; policy accept; }
add rule inet flagger input ip saddr @v4 drop
add rule inet flagger input ip6 saddr @v6 drop
EOF
```

and to remove it afterwards:

```
nft delete table inet flagger
```

Omit the two `v6` lines if IPv6 is disabled. This is exactly what flagger(8)
sends when it manages the ruleset itself, except that it also flushes the chain
first so that a restart does not stack a second copy of the drop rules.

## SEE ALSO

flagger(8), flagger.rules(5), nft(8)
