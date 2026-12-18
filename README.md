> **Archived.** SSINCL is closed as a standalone project and this repository is read-only. It is not deleted. Please read [ARCHIVED.md](ARCHIVED.md).

flagger
=======

Watch the systemd journal, score hosts that abuse your services, and hand the
persistent ones to nftables.

A Rust rewrite of [tallow](https://github.com/sofar/tallow), which did the same
job in C. Same idea -- the journal filters, regular expressions match, the
firewall blocks -- with a configuration format that is readable, rules that can
be tested without deploying them, and bans that get longer the more an address,
or its neighbourhood, has earned.

Author: Auke Kok <sofar@foo-projects.org>. GPL-3.0-or-later.

**This is not a security application.** It reduces log clutter and the resources
wasted on hostile traffic, at the cost of denying access to potentially valid
users. It does not protect against a password guess that succeeds. By itself it
is a program whose entire function is to create a denial of service -- deploy it
carefully on hosts whose real users connect from changing addresses.


What it does
------------

flagger attaches to the journal, filters it to the services its rules cover, and
matches each message against a set of regular expressions. A match extracts the
source address and adds a score to that address's total. Reaching 1.0 puts the
address in an nftables set, and its packets are dropped until the entry expires.

Beyond that:

- **Bans escalate.** 1h, then 2h, 4h, 8h, up to a ceiling. An address that keeps
  coming back is held longer each time, and is forgotten only after it has been
  quiet for a while.
- **Neighbourhoods count.** Abuse clusters. Bans already earned in an address's
  `/24` (or `/64`) both raise its score and add rungs to its ladder, so a first
  offense next to three known offenders is treated as a fourth. This can never
  ban an address that has done nothing itself -- the penalty is a multiplier,
  and any multiple of no activity is still none.
- **State survives restarts.** Scores, offense counts and per-network history
  are kept in `/var/lib/flagger/state.toml`, so nobody resets their own
  escalation ladder by waiting for you to restart the service or reboot.

```
banned 203.0.113.11 for 1h (offense 1)
banned 203.0.113.12 for 2h (offense 1, +1 in 203.0.113.0/24)
banned 203.0.113.13 for 4h (offense 1, +2 in 203.0.113.0/24)
banned 198.51.100.7 for 1h (offense 1)
```


Building
--------

Needs a Rust toolchain (1.85 or newer) and `libsystemd` headers to link
sd-journal against. Nothing else -- the man pages are committed as rendered
roff, so building and packaging need no markdown converter.

On Fedora:

    sudo dnf install cargo systemd-devel

On Debian/Ubuntu:

    sudo apt install cargo libsystemd-dev

Then:

    make
    make test
    sudo make install

`make install` honours `DESTDIR` and `PREFIX`. `make help` lists the rest.

At runtime it needs `nft` and `CAP_NET_ADMIN`, and nothing else -- the shipped
unit drops everything it can while leaving those two.


Getting started
---------------

    sudo make install
    sudo systemctl enable --now flagger

That is enough: the built-in defaults and the shipped sshd rules work with no
configuration file at all. To see what those defaults actually resolve to:

    flagger --check

Before trusting it with a service that matters, watch it decide without letting
it act:

    sudo flagger --dry-run

and read the journal for a day. Every ban it *would* have issued is logged, with
the reason.


Writing rules
-------------

Rules are TOML, one file per service, in `/etc/flagger/rules.d/`:

```toml
[source]
identifier = "nginx"

[[rule]]
score = 0.3
ban   = "15s"
regex = 'Primary script unknown.*client: %ip%,'
```

`%ip%` expands to a capture group for an IPv4 or IPv6 address, so you never
write an address pattern by hand. Whatever it captures is parsed as an address,
and that parse decides whether the match counts.

Check a rule against a real line before deploying it:

```
$ flagger --test 'Invalid user admin from 192.0.2.10 port 55232'
sshd.toml:3   score 0.2   ban 10s   ip 192.0.2.10
    Invalid user .* from %ip% port \d+
1 of 12 rules matched
```

`--test` and `--check` need no root, no journal access and no firewall, so
developing a rule is an edit-and-run loop rather than an edit-restart-and-hope
loop. See `man flagger.rules` for the whole format.


Configuration
-------------

`/etc/flagger/flagger.toml`, all of it optional:

```toml
expires = "1h"                    # first ban, and how long a score lives
allow   = ["10.0.0.0/8", "203.0.113.7"]

[escalate]
factor = 2                        # 1 disables escalation
max    = "7d"
forget = "7d"

[subnet]
v4         = 24                   # 0 disables aggregation
v6         = 64
multiplier = 0.5
max        = 4.0
```

Unknown or misspelled keys are startup errors naming the file and the key, not
things quietly ignored. See `man flagger.toml`.


Coming from tallow
------------------

Configuration is a clean break -- there is no automatic conversion, but the
mapping is small. A tallow pattern:

```json
{ "ban": 10, "score": 0.2,
  "pattern": "MESSAGE=Invalid user .* from ([0-9a-z:.]+) port \\d+" }
```

becomes:

```toml
[[rule]]
score = 0.2
ban   = "10s"
regex = 'Invalid user .* from %ip% port \d+'
```

Other differences worth knowing about:

- `whitelist=10.` was leftmost string matching. `allow` takes real CIDR, so
  write `10.0.0.0/8` -- and ranges like `100.64.0.0/10`, which tallow could not
  express at all, now work.
- `nocreate=1` became `manage_rules = false`.
- nftables is the only backend. firewalld has used the nftables backend for
  years, and tallow's firewall-cmd and iptables paths were its least tested
  code.
- `filter` in a tallow JSON file only ever became a journal match; every pattern
  was still tested against every message. `[source]` genuinely scopes the rules
  in its file.
- Bans escalate and neighbourhoods count, neither of which tallow did. Set
  `escalate.factor = 1` and `subnet.v4 = 0` / `subnet.v6 = 0` for the old flat
  behaviour.


Documentation
-------------

- `man flagger` -- the daemon, its modes, signals and files
- `man flagger.toml` -- every configuration key
- `man flagger.rules` -- the rule file format
- `docs/DESIGN.md` -- why it is built this way, and what was learned porting it

Pages are authored as markdown in `man/*.md` and the rendered roff is committed
next to it, so only someone editing a page needs a converter. After editing,
run `make man` and commit both; `make man-check` fails if they have drifted.


Testing
-------

    make test

The suite runs as an ordinary user. Most of it is the policy core -- scoring,
escalation, neighbourhood stacking, expiry -- which is deliberately pure and
takes its clock as an argument, so none of it needs root, a journal or a
firewall. The nftables backend is tested through a recorder that captures the
exact command lines rather than running them.

A few journal tests touch the real journal and skip themselves when it is not
readable.
