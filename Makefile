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

.PHONY: all build test clippy clean install man man-check man-read version version-check \
        dist distcheck help

all: build

build:
	$(CARGO) build --release

test:
	$(CARGO) test

clippy:
	$(CARGO) clippy --all-targets -- -D warnings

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
# Units, rules and man pages are installed only once they exist, so this target
# stays usable while the tree is still being built out.

install: build
	$(INSTALL) -D -m 0755 target/release/$(NAME) $(DESTDIR)$(BINDIR)/$(NAME)
	$(INSTALL) -D -m 0644 COPYING $(DESTDIR)$(DOCDIR)/COPYING
	@test -f README.md && \
		$(INSTALL) -D -m 0644 README.md $(DESTDIR)$(DOCDIR)/README.md || true
	@for f in rules.d/*.toml; do \
		test -e "$$f" || continue; \
		$(INSTALL) -D -m 0644 "$$f" $(DESTDIR)$(RULESDIR)/$${f#rules.d/} || exit 1; \
	done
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

# --- release ----------------------------------------------------------------

version:
	@echo $(VERSION)

version-check: build
	@got=$$(./target/release/$(NAME) --version); \
	want="$(NAME) $(VERSION)"; \
	if [ "$$got" != "$$want" ]; then \
		echo "version mismatch: manifest says '$$want', binary says '$$got'" >&2; \
		exit 1; \
	fi; \
	echo "$$got"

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
	@echo "  build          cargo build --release"
	@echo "  test           cargo test"
	@echo "  clippy         lint, warnings as errors"
	@echo "  install        DESTDIR/PREFIX install: binary, rules, units, man"
	@echo "  man            regenerate man pages from markdown (maintainer only)"
	@echo "  man-check      fail if the committed roff is stale"
	@echo "  man-read       page through each rendered page"
	@echo "  version        print the manifest version"
	@echo "  version-check  assert the built binary agrees with the manifest"
	@echo "  dist           $(TARBALL) + .sha256"
	@echo "  distcheck      unpack the tarball elsewhere and run the suite"
	@echo "  clean          cargo clean, remove $(DISTDIR)/"
