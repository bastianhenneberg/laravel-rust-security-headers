# laravel-rust-security-headers

An open-source Laravel for Rust package: browser security headers, with a strict Content Security
Policy and a nonce per request. The crate is meant to be read and reused by others, so it is held
to library standards, not application standards.

## Layout

- The crate is the repository root: `src/`, tests of the public API in `tests/` (the test
  application in `tests/common`, its base folders in `tests/fixtures`), inner workings in the
  modules' own tests.
- `.agents/skills/` — agent skills (see Skills below).

## Commands

- Lint: `cargo clippy --all-targets --all-features --locked -- -D warnings`
- Test: `cargo test --all-features --locked`
- Format: `cargo fmt --all`
- Docs: `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features --locked`
- Package: `cargo package --locked` (builds the crate on its own, as crates.io will)
- Dependencies: `cargo deny check`; `scripts/deny-like-ci.sh` runs it as CI does (needs Docker).
- CI's Rust: `scripts/rust-like-ci.sh` runs the Rust job's steps with the Rust CI pins
  (`.github/rust-version`), in Docker; a newer clippy finds more than an older one. Run it on a
  clean checkout: `cargo package` refuses uncommitted changes.
- Oldest framework: CI's `laravel-rust minimum` job lints and tests with the oldest laravel-rust
  `Cargo.toml` allows.

Tests need no database, no `.env` and no server.

## Skills

Load the relevant skill under `.agents/skills/` (Claude Code finds them through `.claude/skills`;
`skills-lock.json` pins the ones installed with `npx skills add`):

- `writing-laravel-rust-apps` — locating the version-matched framework docs
  (`scripts/docs-path.mjs`), structure and Rust style. Never guess a Laravel for Rust API from
  Laravel for PHP.
- `testing-laravel-rust-apps` — the test application and its assertions.
- `ai-sdk` — agents, tools and embeddings with `laravel::ai`; this crate uses none of it so far.
- `rust-best-practices` — general Rust: borrowing, errors, clippy, docs.

When skills disagree, the Laravel for Rust skills win for anything the framework covers.

## Rules for the crate

- Follow the [Rust API Guidelines](https://rust-lang.github.io/api-guidelines/checklist.html) and the
  [Pragmatic Rust Guidelines](https://microsoft.github.io/rust-guidelines/). The public API reads
  like Laravel's: names say the effect, no boolean arguments, every public item documented.
- Lints live in `Cargo.toml` (the Pragmatic Rust Guidelines' set, plus: no `unsafe`, no
  `unwrap`/`expect`/`panic!`/`todo!` outside tests, no `#[allow]`); `lib.rs` adds `missing_docs`.
  Fix a lint rather than silencing it; when silencing is right, use `#[expect(.., reason = "..")]`.
- Standards first: a header's default value follows OWASP ASVS 5.0 (V3.4), the OWASP Secure
  Headers Project and MDN, and the README names the source. Where they differ, say why.
- The policy types can't express `'unsafe-inline'` or `'unsafe-eval'`; keep it that way.
- A test of a policy reads it with the `content-security-policy` crate (Servo's CSP Level 3
  engine), not with string matching alone.
- No dead code, leftovers or comments that narrate the code; comments only for a non-obvious *why*.
- Every new dependency is justified (license, maintenance, why the framework doesn't cover it);
  `cargo deny check` stays green.
- Semver: anything public (types, functions, header values, configuration names) changes only in a
  new minor version while the crate is 0.x, with a `CHANGELOG.md` entry that says what an
  application does about it.
