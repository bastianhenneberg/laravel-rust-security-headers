# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project follows
[Semantic Versioning](https://semver.org/).

## 0.2.2 – 2026-12-12

### Added

- `SecurityHeadersServiceProvider::report_only_policy`: a second policy, sent as
  `Content-Security-Policy-Report-Only` next to the enforced one, to try a stricter policy before enforcing it. It
  carries the request's nonce and the report address, but no `upgrade-insecure-requests`. Without
  `report_violations()` the application doesn't boot, as a policy that reports to no one changes nothing.

### Fixed

- With `CSP_REPORT_ONLY=true` the policy no longer carries `upgrade-insecure-requests`, which browsers ignore in a
  policy that only reports and warn about in the console.

## 0.2.1 – 2026-12-12

### Fixed

- A system without randomness fails the request with an error instead of a panic when the nonce is drawn.

### Changed

- The nonce is 192 bits from the system's random source, written in hex: 48 characters instead of 32 letters and
  digits.

## 0.2.0 – 2026-12-09

The package runs on laravel-rust 0.3.

### Upgrading

1. Upgrade the application to laravel-rust 0.3 first, as its `docs/upgrade.md` describes, and raise this dependency
   to `0.2` in the same step: the earlier releases of this package need laravel-rust 0.2.
2. Nothing changes in how you use the package. The framework's own error pages now carry the request's
   nonce on their inline style, so under the strict policy they show styled instead of plain.

### Changed

- Requires laravel-rust 0.3.

### Documentation

- The README warns about `HSTS_INCLUDE_SUBDOMAINS` before a first deploy: served from a bare domain, it pins every
  subdomain to HTTPS, also ones that still answer over plain HTTP.

### Semver

A minor release: the framework's types are part of the public API, and they are those of laravel-rust 0.3. Every
function of the package and its signature stay.

## 0.1.0 – 2026-12-05

First release. The headers grew inside an application built with Laravel for Rust; the `NoStore` middleware
comes from there.

### Added

- `SecurityHeadersServiceProvider`: a strict Content Security Policy with a nonce per request for scripts and
  styles, `Strict-Transport-Security` on HTTPS outside `local`, `Referrer-Policy`, `Permissions-Policy`,
  `Cross-Origin-Opener-Policy`, `Cross-Origin-Resource-Policy`, `X-Permitted-Cross-Domain-Policies` and an
  `X-Frame-Options` that matches `frame-ancestors`.
- `ContentSecurityPolicy`, `Directive` and `Source`, without sources for `'unsafe-inline'` and `'unsafe-eval'`;
  hosts and hashes are checked at boot.
- `NoStore`: `Cache-Control: no-store` on the `web` group.
- `report_violations()`: `POST /csp-reports` in the `api` group (`/api/csp-reports` by default) logs the violations browsers report.
- `SecurityHeadersConfig`: `CSP_REPORT_ONLY`, `HSTS_MAX_AGE`, `HSTS_INCLUDE_SUBDOMAINS`, `HSTS_PRELOAD`.
