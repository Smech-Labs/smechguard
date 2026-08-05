# CLAUDE.md -- flagger

Rust rewrite of tallow (~/git/tallow, C, v22). Tails the systemd journal, matches
messages with regexes, scores source IPs, hands repeat offenders to nft/firewalld/
iptables. Design: docs/DESIGN.md.

## Conventions

- ASCII only. `--`, `->`, `>=`, straight quotes.
- Author/contact: Auke Kok <sofar@foo-projects.org>. GPL-3.0-or-later.
- No `Co-Authored-By:` trailer. Never `git push`.
- Default to no comments; comment only non-obvious WHY.
- Keep `tracker` pure and I/O-free -- it is the testable core. Mechanism lives
  behind the `Backend` trait and the journal iterator.
- All `unsafe` lives in `src/journal/sys.rs` and `src/journal/mod.rs`.
- No JSON, no YAML, no async runtime, no logging crate, no clap.

## Dependencies

Five crates, all already packaged in ~/git/urlinux -- adding a sixth means a new
recipe there, so do not add one without saying so.

`regex` 1, `toml` 0.8, `serde` 1, `lexopt` 0.3, `libc` 0.2. Plus `libsystemd`
linked for sd-journal.

## Build / test

```
cargo build
cargo test
```

Steps 2-5 of the implementation order (duration, allow, config, rules, tracker)
run without root, without a journal, and without a firewall.

## Origin

Port of tallow, which was originally written at Intel Corp. and is now maintained
independently. Config format is a clean break: TOML only, no compatibility with
`/etc/tallow.conf` or `/etc/tallow/*.json`.
