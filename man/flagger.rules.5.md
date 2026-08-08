% FLAGGER.RULES(5)
% Auke Kok `<sofar@foo-projects.org>`

# flagger.rules

Rule files for flagger(8).

## SYNOPSIS

`/usr/share/flagger/rules.d/*.toml`

`/etc/flagger/rules.d/*.toml`

## DESCRIPTION

A rule file says which journal messages to look at and what to do about them.
Each file names one source -- a service, essentially -- and lists the patterns
that count against an address, with a score for each.

Both directories are read, `/usr/share` first. A file in `/etc` with the same
name replaces the shipped file of that name entirely, rather than merging with
it. To adjust a shipped rule set, copy the file to `/etc/flagger/rules.d/` and
edit the copy; to add rules, use a new file name.

Files are TOML, and unknown keys are rejected rather than ignored. A pattern
that fails to compile names its file and its rule number.

## FILE FORMAT

One `[source]` table, then any number of `[[rule]]` tables.

```toml
[source]
identifier = ["sshd", "sshd-session"]

[[rule]]
score = 0.2
ban   = "10s"
regex = 'Invalid user .* from %ip% port \d+'
```

Write patterns in TOML *literal* strings -- single quotes. Backslashes are then
taken as written, so `\d` stays `\d`. In double-quoted strings you would have to
double every one.

## \[source]

Exactly one of the following, which selects the journal entries this file's
rules are tested against. Rules are scoped to their source: a pattern in this
file is never tested against a message from a different service.

`identifier` = *string* | \[ *string*, ... ]
:   Match `SYSLOG_IDENTIFIER`. The usual choice.

`unit` = *string* | \[ *string*, ... ]
:   Match `_SYSTEMD_UNIT`, e.g. `"dovecot.service"`.

`match` = { *FIELD* = *value*, ... }
:   Match arbitrary journal fields. See systemd.journal-fields(7). Values may be
    a string or a list of strings.

Several values for one field are OR'd. Several *fields* in one `match` are
AND'd, so `{ SYSLOG_IDENTIFIER = "sshd", _UID = "0" }` requires both. Different
files are always OR'd against each other, so a file selecting on `unit` and one
selecting on `identifier` both work at once.

## \[\[rule]]

`score` = *float*
:   Added to the address's running total on every match. Must be greater than
    zero. When the total reaches 1.0 the address is banned. Required.

`regex` = *string*
:   The pattern, tested against the message text. `MESSAGE=` is implicit --
    unlike tallow(1), do not write it. Required.

`ban` = *duration*
:   If present, every match also drops the address for this long, immediately,
    regardless of the score. This is a throttle: it fires each time, does not
    touch the score, and never counts as an offense for escalation purposes.
    Optional; omit it for score-only rules.

Several rules in a file may match the same message, and all of them apply. This
is how the shipped sshd rules make a root password failure worth 0.7 -- 0.2 from
the general failure pattern plus 0.5 from the root-specific one.

## THE %ip% MACRO

`%ip%` expands to a capture group that matches an IPv4 or IPv6 address. Use it
instead of writing an address pattern by hand:

```toml
regex = 'Failed .* for .* from %ip% port \d+ ssh2'
```

It may appear only once in a pattern. What it captures is then parsed as an
address, and that parse is what decides whether the match counts -- so the
pattern does not have to be exact, and a rule can never feed the firewall
something that is not an address.

A pattern may instead use its own capture group, in which case the group named
`ip` is used if there is one, otherwise the first group. A pattern with no
capture group at all is rejected: there would be nothing to ban.

Note that a host name is not an address. With `UseDNS yes` in sshd_config(5),
sshd logs names instead of addresses and the rules below will not match at all.
Turn `UseDNS` off.

## REGULAR EXPRESSION SYNTAX

Patterns use the Rust `regex` syntax: the usual character classes, repetition,
alternation, groups, anchors and Perl classes such as `\d` and `\s`.

There is no backtracking, and therefore no lookaround (`(?=...)`, `(?!...)`)
and no backreferences (`\1`). Matching is linear in the length of the message,
so a rule cannot be written -- accidentally or otherwise -- that takes
exponential time on hostile input. None of the patterns ported from tallow(1)
needed the missing features.

Patterns are matched anywhere in the message unless anchored with `^` or `$`.

## TESTING RULES

`flagger --test` runs a line past every loaded rule and reports what happens.
It needs no privileges, no journal and no firewall, so a new rule can be
developed without restarting anything:

```
$ flagger --test 'Invalid user admin from 192.0.2.10 port 55232'
sshd.toml:3   score 0.2   ban 10s   ip 192.0.2.10
    Invalid user .* from %ip% port \d+
1 of 12 rules matched
```

Exit status is 0 if a rule matched and produced an address, 1 if nothing
matched, and 2 if a rule matched but captured something that is not an address
-- which means that rule's pattern is too loose.

`flagger --check` parses every rule file and reports the inventory:

```
rules: 3 files, 12 rules
  dovecot.toml       SYSLOG_IDENTIFIER=auth                1 rule
  quasselcore.toml   SYSLOG_IDENTIFIER=quasselcore         1 rule
  sshd.toml          SYSLOG_IDENTIFIER=sshd,sshd-session   10 rules
```

To try rules that are not installed yet, point `--rules-dir` at a working
directory.

## EXAMPLES

An nginx rule, as `/etc/flagger/rules.d/nginx.toml`. Four probes for scripts
that do not exist reaches 1.0, and each one is also throttled for 15 seconds:

```toml
[source]
identifier = "nginx"

[[rule]]
score = 0.3
ban   = "15s"
regex = 'Primary script unknown.*client: %ip%,'
```

Matching on a unit rather than an identifier, and requiring two fields:

```toml
[source]
unit = "postfix.service"

[[rule]]
score = 0.4
regex = 'warning: unknown\[%ip%\]: SASL LOGIN authentication failed'
```

Overriding a shipped file: copy it, then edit.

```
cp /usr/share/flagger/rules.d/sshd.toml /etc/flagger/rules.d/sshd.toml
$EDITOR /etc/flagger/rules.d/sshd.toml
flagger --check
systemctl restart flagger
```

## CONVERTING TALLOW PATTERNS

There is no automatic conversion. The JSON in tallow(1)

```json
{ "ban": 10, "score": 0.2,
  "pattern": "MESSAGE=Invalid user .* from ([0-9a-z:.]+) port \\d+" }
```

becomes

```toml
[[rule]]
score = 0.2
ban   = "10s"
regex = 'Invalid user .* from %ip% port \d+'
```

Four things change: `ban` is a duration rather than a bare number of seconds
and is omitted entirely when it was `0`; the `MESSAGE=` prefix is dropped; the
hand-written address class becomes `%ip%`; and a literal string removes the
doubled backslashes. The `filter` key becomes `[source]` in the file header,
and unlike tallow(1) it genuinely scopes the rules beneath it.

## SEE ALSO

flagger(8), flagger.toml(5), systemd.journal-fields(7)

## BUGS

`flagger` is `NOT A SECURITY SOLUTION`, and a rule that matches too broadly will
lock out real users. Test new rules with `--test`, and consider running the
daemon with `--dry-run` for a while after adding them.
