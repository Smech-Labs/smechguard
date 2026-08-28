# flagger -- build, install, release.
#
# Cargo builds and tests; this file covers the packaging chore cargo does not:
# a DESTDIR install of the binary, units, rules and man pages, and a
# reproducible tarball. `make help` lists the targets.
#
# The version comes from Cargo.toml -- the same string the binary's --version
# reports -- so `version-check` can prove the two have not drifted.

NAME    := flagger
VERSION := $(shell sed -n 's/^version = "\([^"]*\)"/\1/p' Cargo.toml | head -1)

PREFIX   ?= /usr
BINDIR   ?= $(PREFIX)/bin
UNITDIR  ?= $(PREFIX)/lib/systemd/system
MANDIR   ?= $(PREFIX)/share/man
DOCDIR   ?= $(PREFIX)/share/doc/$(NAME)
RULESDIR ?= $(PREFIX)/share/$(NAME)/rules.d

CARGO   ?= cargo
INSTALL ?= install
# Only needed to *regenerate* man pages, never to build or install them.
MD2MAN       ?= pandoc
# -smart: this tree is ASCII, so `--` must stay two hyphens and an apostrophe
# must stay an apostrophe, not become an en dash and a right single quote.
MD2MAN_FLAGS ?= -s -t man -f markdown-smart
DISTDIR ?= dist
TARBALL := $(DISTDIR)/$(NAME)-$(VERSION).tar.zst

MANPAGES := man/flagger.8 man/flagger.toml.5 man/flagger.rules.5

.PHONY: all build test clippy clean install install-aux man man-check man-read \
        version version-check bump tag dist distcheck help

all: build

build:
	$(CARGO) build --release --locked

test:
	$(CARGO) test --locked

clippy:
	$(CARGO) clippy --locked --all-targets -- -D warnings

clean:
	$(CARGO) clean
	rm -rf $(DISTDIR)

# --- man pages --------------------------------------------------------------
#
# Authored in markdown, and the rendered roff is committed alongside it. So
# building, testing and packaging flagger need no markdown converter at all --
# only whoever edits a page does, and only then.
#
# The converter is deliberately not pinned to one tool, because the obvious
# choice is heavy and the light choice is not fixed yet:
#
#   pandoc      correct, but 200MB of Haskell for three files
#   go-md2man   correct, 3MB of Go            make man MD2MAN=go-md2man
#   mandown     1.3MB and pure Rust, but 1.1.0 emits raw backslashes into
#               roff, so a documented `\d+` renders as `+` -- 10 of the 12
#               patterns in flagger.rules(5) lose characters. One-line fix in
#               contrib/mandown-escape-backslashes.patch; once that is
#               upstream this is the tool to use, since it is the only one
#               that needs no toolchain this project does not already have.
#
# Whichever is used, check the result: `make man-check` and `make man-read`.

man:
	@command -v $(MD2MAN) >/dev/null 2>&1 || { \
		echo "$(MD2MAN) not found. It is only needed to regenerate man pages;" >&2; \
		echo "the rendered pages are committed, so builds do not require it." >&2; \
		exit 1; }
	@for p in $(MANPAGES); do \
		echo "$(MD2MAN) $$p.md -> $$p"; \
		if [ "$(MD2MAN)" = "go-md2man" ]; then \
			$(MD2MAN) -in $$p.md -out $$p || exit 1; \
		else \
			$(MD2MAN) $(MD2MAN_FLAGS) $$p.md -o $$p || exit 1; \
		fi; \
	done

# Fail if the committed roff no longer matches the markdown it came from --
# the failure mode of committing generated files is forgetting to regenerate.
man-check:
	@command -v $(MD2MAN) >/dev/null 2>&1 || { echo "skipping: $(MD2MAN) not found"; exit 0; }
	@tmp=$$(mktemp -d) || exit 1; \
	trap 'rm -rf "$$tmp"' EXIT; \
	for p in $(MANPAGES); do \
		$(MD2MAN) $(MD2MAN_FLAGS) $$p.md -o "$$tmp/$$(basename $$p)" || exit 1; \
		diff -u "$$p" "$$tmp/$$(basename $$p)" || { \
			echo "$$p is stale; run: make man" >&2; exit 1; }; \
	done; \
	echo "man pages are in sync with their markdown"

# Read them before shipping them.
man-read:
	@for p in $(MANPAGES); do man -l $$p || exit 1; done

# --- install ----------------------------------------------------------------
#
# Two targets, split on what they depend on rather than on what they install.
#
# `install` is the complete local install, and depends on `build`.
#
# `install-aux` is everything that is not the compiled binary -- units, man
# pages, rule files, README -- and depends on NOTHING. That is the whole point:
# it is reachable from the packaging sandbox, where there is no cargo. The
# recipe stages the binary with the rustcrate probe and then calls
#
#     make -C /build install-aux DESTDIR="$DESTDIR"
#
# which is the identical line in all four sibling recipes. /build is the source
# root; -C is needed because post_install's cwd is the crate root under
# `[build] subdir`, not the source root.
#
# Before this split each recipe hand-copied the install list into post_install
# shell, and the four copies drifted: ca-trust's omitted the man page, so the
# package shipped with no ca-trust(8) at all.
#
# The license file is deliberately not in install-aux. The build stages it into
# /usr/share/pkg-licenses/<name>/ itself, and a second copy under /usr/share/doc
# is 35 KiB of duplicated GPL text.

install: build install-aux
	$(INSTALL) -D -m 0755 target/release/$(NAME) $(DESTDIR)$(BINDIR)/$(NAME)
	$(INSTALL) -D -m 0644 COPYING $(DESTDIR)$(DOCDIR)/COPYING

install-aux:
	@for f in systemd/*.service; do \
		test -e "$$f" || continue; \
		$(INSTALL) -D -m 0644 "$$f" $(DESTDIR)$(UNITDIR)/$${f#systemd/} || exit 1; \
	done
	@for f in man/*.[0-9]; do \
		test -e "$$f" || continue; \
		sec=$${f##*.}; \
		$(INSTALL) -D -m 0644 "$$f" \
			$(DESTDIR)$(MANDIR)/man$$sec/$${f#man/} || exit 1; \
	done
	@for f in rules.d/*.toml; do \
		test -e "$$f" || continue; \
		$(INSTALL) -D -m 0644 "$$f" $(DESTDIR)$(RULESDIR)/$${f#rules.d/} || exit 1; \
	done
	@test -f README.md && \
		$(INSTALL) -D -m 0644 README.md $(DESTDIR)$(DOCDIR)/README.md || true

# --- release ----------------------------------------------------------------

version:
	@echo $(VERSION)

# The 0.0.2 boot-manager release shipped a manifest whose package still pinned
# the previous version, so the binary and the tag disagreed. Cutting a tag goes
# through the built binary now and refuses when they differ.
version-check: build
	@got=$$(./target/release/$(NAME) --version); \
	want="$(NAME) $(VERSION)"; \
	if [ "$$got" != "$$want" ]; then \
		echo "version mismatch: manifest says '$$want', binary says '$$got'" >&2; \
		exit 1; \
	fi; \
	echo "$$got"

# make bump NEW=x.y.z -- edit the version and commit it. Tag after.
#
# Cargo.lock carries the version too, and it is tracked because it is what
# rust_plan reads to compute the lock closure. Bumping only Cargo.toml leaves
# the lock a version behind, and every --locked build then refuses to run --
# including distcheck, so the breakage would surface at release time. `cargo
# metadata` re-resolves and rewrites the lock without compiling anything.
bump:
	@test -n "$(NEW)" || { echo "usage: make bump NEW=<version>" >&2; exit 1; }
	@git diff --quiet -- Cargo.toml Cargo.lock \
		|| { echo "Cargo.toml or Cargo.lock has uncommitted changes" >&2; exit 1; }
	sed -i 's/^version = "$(VERSION)"$$/version = "$(NEW)"/' Cargo.toml
	$(CARGO) metadata --format-version 1 --offline >/dev/null
	$(MAKE) --no-print-directory version | grep -qx '$(NEW)' \
		|| { echo "bump did not take; check Cargo.toml" >&2; exit 1; }
	git commit -m "release: $(NEW)" Cargo.toml Cargo.lock
	@echo "now: make test && make tag"

# Tags are the bare version, no `v` prefix. That string is not cosmetic: the
# packaging recipe fetches <forge>/archive/<tag>.tar.gz, so the tag name is
# half the source URL.
tag: version-check
	@git diff --quiet && git diff --cached --quiet \
		|| { echo "working tree is dirty; commit first" >&2; exit 1; }
	@if git rev-parse -q --verify refs/tags/$(VERSION) >/dev/null; then \
		echo "tag $(VERSION) already exists" >&2; exit 1; \
	fi
	git tag -a $(VERSION) -m "release: $(VERSION)"
	@echo "tagged $(VERSION); next: make dist"

# git archive, so the tarball is exactly the committed tree and is byte-identical
# for anyone re-rolling it from the same commit.
dist: $(TARBALL)

$(TARBALL): FORCE
	@git diff --quiet && git diff --cached --quiet \
		|| echo "warning: tree is dirty; archiving HEAD, not the working tree" >&2
	@mkdir -p $(DISTDIR)
	git archive --format=tar --prefix=$(NAME)-$(VERSION)/ HEAD | zstd -19 -T0 -f -o $@
	cd $(DISTDIR) && sha256sum $(notdir $@) > $(notdir $@).sha256
	@echo "wrote $@"

# Prove the tarball is self-sufficient: unpack it elsewhere and run the suite.
distcheck: dist
	@tmp=$$(mktemp -d) || exit 1; \
	trap 'rm -rf "$$tmp"' EXIT; \
	tar -C "$$tmp" -xf $(TARBALL) || exit 1; \
	$(MAKE) -C "$$tmp/$(NAME)-$(VERSION)" test || exit 1; \
	echo "distcheck ok: $(TARBALL)"

FORCE:

help:
	@echo "flagger $(VERSION)"
	@echo
	@echo "  build          cargo build --release --locked"
	@echo "  test           cargo test --locked"
	@echo "  clippy         lint, warnings as errors"
	@echo "  install-aux    everything but the binary; no cargo, for packaging"
	@echo "  install        DESTDIR/PREFIX install: binary, rules, units, man"
	@echo "  man            regenerate man pages from markdown (maintainer only)"
	@echo "  man-check      fail if the committed roff is stale"
	@echo "  man-read       page through each rendered page"
	@echo "  version        print the manifest version"
	@echo "  version-check  assert the built binary agrees with the manifest"
	@echo "  bump NEW=x.y.z bump the version and commit it, lock included"
	@echo "  tag            annotated tag $(VERSION), clean tree only"
	@echo "  dist           $(TARBALL) + .sha256"
	@echo "  distcheck      unpack the tarball elsewhere and run the suite"
	@echo "  clean          cargo clean, remove $(DISTDIR)/"
