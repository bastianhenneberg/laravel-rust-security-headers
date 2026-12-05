# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project follows
[Semantic Versioning](https://semver.org/).

## 0.1.0 – unreleased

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
