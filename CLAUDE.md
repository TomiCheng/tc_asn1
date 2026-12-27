# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Rules

- Comments and documentation are written in English only — doc comments,
  README, changelog, and inline comments alike.
- Never wire a README into rustdoc (`#![doc = include_str!("../README.md")]`).
  The README's badges and contract tables do not survive rustdoc rendering.
  Crate documentation lives in `//!` and `///` comments; the README repeats what
  a reader on crates.io needs.
- No breaking changes outside a breaking release the maintainer has planned,
  such as the `tc_asn1` 0.3.0 redesign. Otherwise public API work is additive:
  adding items, trait implementations, or default methods. If a change cannot
  be made additively, stop and raise it rather than altering an existing
  signature or behavior.
- Every crate README opens with the badge block: crates.io, docs.rs, CI,
  license, and rustc.

The crate list and workspace-wide checks live in the root
[README.md](README.md); read it rather than restating it here. From 0.3.0
`tc_asn1` requires the standard library, since its reader and writer work over
`std::io`; it has two optional features, off by default, `zeroize` and
`chrono`, each adding one dependency (`tc_zeroize`, `chrono`), and without
them the crate has no dependencies. `tc_asn1_x500` and `tc_asn1_x509` 0.3
are ported to it and require `std` as well.
`tc_asn1_x500` has no features and depends on `tc_asn1` alone; `tc_asn1_x509`
depends on `tc_asn1` and `tc_asn1_x500`, and its optional `chrono` feature adds
`chrono` and turns on `tc_asn1`'s; `tc_asn1_cms` has no features and depends
on those three; `tc_asn1_x9` has no features and depends on `tc_asn1`
alone, with its `zeroize` feature on, so `tc_zeroize` comes too;
`tc_asn1_pkcs` has no features and depends on `tc_asn1`, also with `zeroize`
on, `tc_asn1_x500`, `tc_asn1_x509` and `tc_asn1_cms` — CI
enforces each with `cargo tree` on the `wasm32-unknown-unknown` target. `tc_asn1_x509`'s
`Time` is the RFC 5280 profile: it refuses a GeneralizedTime with fractional
seconds, which `tc_asn1` accepts, and writes its times to the second. The codec carries no protocol knowledge: OIDs, attribute types,
extensions and profiles belong to the crates built on it, such as
`tc_asn1_x500`, never to `tc_asn1` (see the "Not here" section of its crate
docs).

A crate depends on a workspace sibling through `path` plus `version`, so the
workspace builds and tests against the local crate while the published package
requires the release. When a change needs a sibling API that is not released
yet, raise the `version` requirement to the release that adds it; that release
has to be published first.

## Conventions

Each crate ships its own `README.md`, `CHANGELOG.md`, `LICENSE-MIT`,
`LICENSE-APACHE`, and an explicit `include` list in `Cargo.toml`. Changelog
entries are written as `## <version> - Unreleased` and dated in a separate
commit at release, with `### Added` and `### Compatibility` sections.

Adding a crate to the workspace means five edits beyond the crate itself: the
`members` list, a `-p <crate>` on the single `cargo package --locked` step in
the CI `quality` job (the only place package archives are verified; packaging
the crates in one invocation checks each against its siblings' local sources
rather than their releases), a `cargo tree` check of its line count and
dependencies in the CI `portable` job, a row in the root `README.md`, and
workspace inheritance for `edition`, `rust-version`, `license`, and
`repository`. A missing `rust-version` also leaves clippy suggesting APIs newer
than 1.85.

Documentation is part of the contract: crates use `#![deny(missing_docs)]`,
doctests carry the executable examples, and CI runs `cargo doc` with
`RUSTDOCFLAGS: -D warnings`. An additive public API change belongs in the crate
README's contract tables — "Tool types" and "Universal types" in
`tc_asn1/README.md`, "Types" in `tc_asn1_x500/README.md`,
`tc_asn1_x509/README.md`, `tc_asn1_x9/README.md` and
`tc_asn1_pkcs/README.md` — and in the
changelog, not only in the code.

Work happens on `feat/*` branches off `develop`; pull requests target `develop`,
which merges to `main`. Commit messages use an imperative subject and a wrapped
body that explains the reasoning, not a bullet list of the diff.

Note: the root `Cargo.toml` uses CRLF line endings while the rest of the tree
uses LF. Tools that rewrite whole files will flip it and produce a noisy diff.
