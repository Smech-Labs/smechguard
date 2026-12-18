# This repository is archived, and SSINCL as a project is closed

Hi, I'm Smech. I'm archiving this repository today, and I'd like to tell you honestly why and what that means.

## What is happening

SSINCL was my attempt at a small, independent base system built entirely from source. I've decided not to
continue it as a standalone project. It will not resume. This repository is now read-only.

## Why

Maintaining a complete operating system from scratch (toolchains, hundreds of packages, security fixes for
all of it) was more than I can keep up with, and the part that makes SmechOS mine was getting buried under it.
So SmechOS is now a permanent fork of Fedora Rawhide. I'd rather spend my time on packaging, testing and
the build infrastructure than on re-creating what Fedora already does well.

Independence still matters to me. I'm going to get it a different way: by planning to run our own build
infrastructure (a Koji build system, with MIT Kerberos for authentication, our own signing keys and our own
package repository) instead of maintaining a separate distribution. That plan is not built yet, so please read
it as a direction, not a finished fact.

## What this is not

I'm not walking away from the ideas. The staged bootstrap, the provenance records and the checking rules
developed here, including the file checks that grew beyond ELF binaries, are things I plan to reuse in SmechOS
where they fit. The work isn't wasted. It just won't continue as its own distribution.

## What stays

This repository stays public and unchanged, so you can read it, clone it, fork it and reuse it under the
license in the repository, and so that Software Heritage can continue to preserve it. Nothing is deleted.

If you want to carry SSINCL forward yourself, you have my blessing. Please keep the license and the credits.

## Where to go next

- SmechOS: https://github.com/Smech-Labs/smechos-docs
- Questions or ideas (this archived repository can't take issues):
  https://github.com/Smech-Labs/smechlabs-issues, or smech@smech.xyz

## Thank you

Thank you to everyone who read, tested or gave feedback, and to the upstream projects this work builds on,
including Clear Linux and Auke Kok's Ur Project. See each repository's license and notice files for the full
credits.

Smech, Smech Labs
