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
PANDOC  ?= pandoc
DISTDIR ?= dist
TARBALL := $(DISTDIR)/$(NAME)-$(VERSION).tar.zst

MANPAGES := man/flagger.8 man/flagger.toml.5 man/flagger.rules.5

.PHONY: all build test clippy clean install man man-read version version-check \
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
	rm -rf $(DISTDIR) $(MANPAGES)

# --- man pages --------------------------------------------------------------
#
# Authored in markdown and rendered with pandoc, as tallow did: the source stays
# readable and reviewable, the install ships real roff.

man: $(MANPAGES)

man/%.8: man/%.8.md
	$(PANDOC) -s -t man $< -o $@

man/%.5: man/%.5.md
	$(PANDOC) -s -t man $< -o $@

# Read them before shipping them.
man-read: man
	@for p in $(MANPAGES); do man -l $$p || exit 1; done

# --- install ----------------------------------------------------------------
#
# Units, rules and man pages are installed only once they exist, so this target
# stays usable while the tree is still being built out.

install: build man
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
	@echo "  man            render the man pages with pandoc"
	@echo "  man-read       render them and page through each one"
	@echo "  version        print the manifest version"
	@echo "  version-check  assert the built binary agrees with the manifest"
	@echo "  dist           $(TARBALL) + .sha256"
	@echo "  distcheck      unpack the tarball elsewhere and run the suite"
	@echo "  clean          cargo clean, remove $(DISTDIR)/"
