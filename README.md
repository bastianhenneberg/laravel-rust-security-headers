# Laravel Rust Security Headers

Browser security headers for [Laravel for Rust](https://github.com/laravel/rust-framework) applications, from one
service provider: a strict Content Security Policy with a nonce per request, HSTS and the cross-origin policies.

This is a community package. It is not made, maintained or endorsed by Laravel.

[![crates.io](https://img.shields.io/crates/v/laravel-rust-security-headers.svg)](https://crates.io/crates/laravel-rust-security-headers)
[![docs.rs](https://img.shields.io/docsrs/laravel-rust-security-headers)](https://docs.rs/laravel-rust-security-headers)
[![CI](https://github.com/bastianhenneberg/laravel-rust-security-headers/actions/workflows/ci.yml/badge.svg)](https://github.com/bastianhenneberg/laravel-rust-security-headers/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/crates/l/laravel-rust-security-headers.svg)](LICENSE)

[Deutsch](README.de.md)

- **A strict Content Security Policy**: a fresh nonce for every request, for scripts and styles, with
  `'strict-dynamic'` and without `'unsafe-inline'`. The framework's `vite(..)` and `{{ csp_nonce() }}` carry it.
- **`Strict-Transport-Security`** over HTTPS, never in the `local` environment: by default for two years and with
  `includeSubDomains`, so every subdomain keeps to HTTPS too (`HSTS_MAX_AGE`, `HSTS_INCLUDE_SUBDOMAINS`).
- **`Referrer-Policy`, `Permissions-Policy`, `Cross-Origin-Opener-Policy` and `Cross-Origin-Resource-Policy`**, and
  `Cache-Control: no-store` on the pages of the `web` group.
- **Typed policies.** Directives and sources are enums, `'unsafe-inline'` and `'unsafe-eval'` don't exist as sources,
  and a malformed host or hash stops the application at boot.
- **Violation reports**, logged with no more of a URL than its origin and first path segment, and a stricter policy to
  try beside the enforced one.
- **Each header with the standard it follows**, OWASP ASVS 5.0, MDN or the OWASP Secure Headers Project, named next
  to it in the guide.

No database, no tables, no features to pick.

## Quick start

Laravel for Rust 0.5 · Rust 1.99. You need no database, and a root template for the nonce.

```sh
cargo add laravel-rust-security-headers
```

```rust
use laravel_rust_security_headers::SecurityHeadersServiceProvider;

Application::configure()
    .with_providers(|providers| {
        providers.add(SecurityHeadersServiceProvider::new());
    })
```

Put the nonce on the root template's inline scripts, and let the frontend find it:

```html
<meta property="csp-nonce" nonce="{{ csp_nonce() }}">
```

Allow what the application loads from elsewhere:

```rust
use laravel_rust_security_headers::{ContentSecurityPolicy, Directive, SecurityHeadersServiceProvider, Source};

Application::configure()
    .with_providers(|providers| {
        providers.add(SecurityHeadersServiceProvider::new().content_security_policy(
            ContentSecurityPolicy::strict().allow(Directive::ImgSrc, Source::host("https://avatars.example.com")),
        ));
    })
```

Check it with `curl -sI http://localhost:8000/`: the answer carries
`content-security-policy: default-src 'self'; script-src 'nonce-…' 'strict-dynamic'; …` and
`x-content-type-options: nosniff`, and over HTTPS outside the `local` environment `strict-transport-security` too.
Behind a proxy that ends TLS, the application sees HTTPS only once it trusts that proxy (`trust_proxies`, see the
guide).

The [guide on docs.rs](https://docs.rs/laravel-rust-security-headers) lists every header with its value and
standard, and shows the few lines a React and Inertia frontend needs, hashes, reporting and the configuration.

## Why this and not spatie-laravel-csp or the framework's own

Laravel for Rust 0.5 sends `X-Frame-Options: SAMEORIGIN` and `X-Content-Type-Options: nosniff` on every response, and
keeps a place for a nonce in templates, but sends no Content Security Policy for its pages. This package hands its
nonce to the framework's `csp_nonce()` and `vite(..)`, and keeps its `nosniff`.

[`spatie-laravel-csp`](https://crates.io/crates/spatie-laravel-csp) brings Content Security Policies with presets
for common services, and a switch to turn them off. Take it if you want those presets, or only the CSP.

This package sends the other headers as well and builds the policy from enums that have no `'unsafe-inline'` source.
It has no on/off switch: `CSP_REPORT_ONLY=true` sends the policy as report-only, to roll it out, and the other headers
stay; it warns at start when that runs in production. An application can still take the middleware out or start
from `ContentSecurityPolicy::empty()`.

## Status

Early and moving with Laravel for Rust (0.x). A minor version can break your code; every break is listed in the
[CHANGELOG](CHANGELOG.md) with the steps to upgrade. Security fixes go to the latest minor version: report a
vulnerability privately as described in [SECURITY.md](SECURITY.md).

## License

MIT, see [LICENSE](LICENSE).
