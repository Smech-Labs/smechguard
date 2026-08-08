% FLAGGER(8)
% Auke Kok `<sofar@foo-projects.org>`

# flagger

Ban hosts that abuse services, by watching the systemd journal.

## SYNOPSIS

`flagger` \[`--config` *PATH*] \[`--rules-dir` *DIR*]... \[`--dry-run`]

`flagger --check` \[`--config` *PATH*] \[`--rules-dir` *DIR*]...

`flagger --test` *LINE* \[`--rules-dir` *DIR*]...

## DESCRIPTION

`flagger` attaches to the systemd journal, filters it down to the services its
rules care about, and matches each message against a set of regular
expressions. A match extracts the source IP address and adds a score to that
address's running total. When the total reaches 1.0 the address is added to an
nftables set, and packets from it are dropped until the set entry expires.

Repeat offenders are banned for longer each time, and an address in a network
that has already produced bans is treated more harshly than one from a quiet
part of the internet. Both of those survive a restart and a reboot.

`flagger` is a rewrite of tallow(1), and follows the same design: the journal
does the filtering, regular expressions do the matching, and the firewall does
the blocking.

## MODES

With no mode flag, `flagger` runs as a daemon. The other two modes exist so
rules can be developed and verified without root, without the journal, and
without touching the firewall.

`--check`
:   Parse `flagger.toml` and every rule file, print the resolved configuration
    and rule inventory, and exit. Exits non-zero if anything fails to parse or if
    no rules were loaded. This is what to run after editing configuration and
    before restarting the service.

`--test` *LINE*
:   Report every rule that matches *LINE*, the score and ban each carries, the
    address extracted, and the pattern as written in its file. See EXIT STATUS.

## OPTIONS

`--config` *PATH*
:   Read configuration from *PATH* instead of `/etc/flagger/flagger.toml`. A
    missing default config is not an error and yields built-in defaults; a
    missing *PATH* named here is an error, because you asked for it by name.

`--rules-dir` *DIR*
:   Read rules from *DIR*. May be given more than once; directories are searched
    in order and a file name seen in a later directory replaces the same file
    name from an earlier one. Giving this at all replaces the default search
    path entirely.

`--dry-run`
:   Score messages and log every decision, but never create firewall rules, ban
    anything, or tear anything down. State is still read and written. Use this
    to find out what `flagger` would have done to your users before letting it
    do it.

`-V`, `--version`
:   Print the version and exit.

`-h`, `--help`
:   Print usage and exit.

## EXIT STATUS

In daemon and `--check` mode, `0` on success and `1` on failure.

`--test` distinguishes three outcomes, so a rule test suite can be scripted
around it:

`0`
:   A rule matched and extracted a valid address.

`1`
:   No rule matched the line. An ordinary answer, not necessarily a fault.

`2`
:   A rule matched but what it captured is not an IP address. This is a bug in
    that rule -- its pattern is matching text it should not.

## SIGNALS

`SIGTERM`, `SIGINT`
:   Remove the firewall rules created at startup, write the state file, and
    exit. Existing bans are lost from the firewall on a clean shutdown, but are
    restored from the state file when `flagger` starts again.

`SIGUSR1`
:   Write the tracking table to the journal: every address being watched, its
    score, its offense count, how long any ban has left, and the neighbourhood
    it belongs to, followed by the per-subnet ban counts. Unlike tallow(1), this
    works in ordinary builds.

## HOW SCORING WORKS

Each rule carries a `score`. Every match adds that score to the address's
total, and reaching 1.0 issues a ban. Several rules may match one message, in
which case their scores all apply -- an sshd root password failure matches both
the general failure rule and the root-specific one.

A rule may also carry `ban`, which drops the address for a short fixed period
on *every* match without touching the score. tallow(1) called this a throttle.
It is meant for messages that are individually suspicious but not conclusive.

Ban length starts at `expires` and multiplies by `escalate.factor` for each
further offense, up to `escalate.max`. An address is forgotten `escalate.forget`
after its last ban ended, at which point the ladder resets.

Offenders are also aggregated by network -- IPv4 `/24` and IPv6 `/64` by
default. Bans already earned in a network both scale the score of anything else
in it and add rungs to that address's ladder, so a first offense next to three
banned neighbours is banned as if it were a fourth offense. This never bans an
address that has done nothing itself: the penalty is a multiplier, and any
multiple of no activity is still none. See flagger.toml(5), `[subnet]`.

## THE FIREWALL

`flagger` creates one nftables table and manages it for the lifetime of the
daemon:

```
table inet flagger
  chain input   -- type filter hook input priority filter; policy accept
  set   v4      -- ipv4_addr, with timeouts
  set   v6      -- ipv6_addr, with timeouts
```

Two rules in the chain drop traffic whose source address is in the matching
set. Banned addresses are set elements carrying their own timeout, so the
kernel expires them without `flagger` having to.

The table is created at startup and deleted on a clean shutdown. Set
`manage_rules = false` in flagger.toml(5) to own the ruleset yourself; that
page lists the exact commands to create it by hand.

`flagger` needs `CAP_NET_ADMIN` and an `nft` binary. It has no other privileged
requirements, and the shipped unit drops everything else.

## FILES

`/etc/flagger/flagger.toml`
:   Configuration. Optional. See flagger.toml(5).

`/etc/flagger/rules.d/*.toml`
:   Local rules, and overrides of shipped ones by file name.

`/usr/share/flagger/rules.d/*.toml`
:   Rules shipped with the package. Do not edit these; a file of the same name
    under `/etc` replaces one here entirely.

`/var/lib/flagger/state.toml`
:   Scores, offense counts and per-network history, so a restart or a reboot
    does not hand every offender a clean slate. Written on exit and periodically
    while running. Losing this file costs accuracy, not correctness.

## EXAMPLES

Check the configuration after editing it:

```
flagger --check
```

Find out whether a log line would be caught, and by what:

```
flagger --test 'Invalid user admin from 192.0.2.10 port 55232'
sshd.toml:3   score 0.2   ban 10s   ip 192.0.2.10
    Invalid user .* from %ip% port \d+
1 of 12 rules matched
```

Watch what it would do for a day without doing any of it:

```
flagger --dry-run
```

Ask a running daemon what it is tracking:

```
systemctl kill -s USR1 flagger
journalctl -u flagger -n 50
```

## SEE ALSO

flagger.toml(5), flagger.rules(5), nft(8), systemd.journal-fields(7),
sd-journal(3), systemd-journald.service(8)

## BUGS

`flagger` is `NOT A SECURITY SOLUTION`. It reduces log clutter and the resources
wasted on hostile traffic, at the cost of denying access to potentially valid
users. It does not protect against a password guess that succeeds.

By itself it is a program whose entire function is to create a denial of
service. Deployed on a host whose legitimate users connect from many changing
addresses, it will eventually lock one of them out -- a mistyped username is
enough. Use `allow` in flagger.toml(5) for addresses that must never be banned,
and `--dry-run` before trusting it with a service that matters.
