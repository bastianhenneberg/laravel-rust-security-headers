# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project follows
[Semantic Versioning](https://semver.org/).

## 0.6.1 – 2026-12-29

### Added

- The application warns in the log at start when no policy can name the origin of `ASSET_URL`, such as an IPv6 address.
  Browsers blocked the images and fonts from there, and nothing said why.

## 0.6.0 – 2026-12-27

The package runs on `laravel-rust` 0.7.

### Added

- Images and fonts may come from the origin of `ASSET_URL`, which laravel-rust 0.7 links the built files at. The strict
  policy blocked them there. Scripts and stylesheets already loaded, by their nonce.

### Fixed

- A visitor with a session may report violations in an application with `stateful_api()`. A browser reports without a
  CSRF token, so over plain HTTP, where it doesn't say which site the request comes from, the report was refused with
  `403`.

### Changed

- **Breaking:** the report address is `POST /csp-reports`, outside the middleware groups, and no longer below the prefix
  of the `api` group.
- **Breaking:** `SecurityHeadersConfig` is `#[non_exhaustive]`, so a new setting no longer breaks an application. Read
  and change its fields as before; only a struct literal or an exhaustive pattern no longer compiles.

### Documentation

- The guide says what a CDN has to answer with for the browser to use fonts, scripts and images from it.

### Upgrading

This release requires laravel-rust 0.7: upgrade the application first, as its `docs/upgrade.md` describes, and raise this
dependency to `0.6` in the same step.

- With `report_violations()`, the report address moves from `/api/csp-reports` to `/csp-reports`. Browsers read it from
  the policy, so pages need nothing. Change a test, a proxy rule or a rate limit that names the old address, and run
  `laravel wayfinder:generate` if you use laravel-rust-wayfinder. Middleware you added to the `api` group no longer runs
  on it.
- With `ASSET_URL`, remove the `Source::host(..)` you may have added for it to `img-src` and `font-src`.

The package has no tables and no `:ui` command, and its one route takes no parameter, so no table and no parameter gets
another name.

## 0.5.1 – 2026-12-24

### Changed

- The report address logs only reports that say what was violated, blocked or where. A body without any of it
  logged an empty warning before; it is still answered with `204`.

### Documentation

- An IPv6 client counts by its /64 at the report address, not by its single address: laravel-rust 0.5 limits requests
  that way, so 0.5.0 did too, and its notes didn't say so. The 60 requests a minute are for the whole network.
- The guide says that a secret in the first segment of a path, such as with a route `/{token}`, reaches the log.

### Upgrading

Nothing to change.

## 0.5.0 – 2026-12-23

The package runs on `laravel-rust` 0.5. Nothing else changes: the headers, the nonce and the report address stay the
same.

### Upgrading

This release requires laravel-rust 0.5. Upgrade the application to laravel-rust 0.5 first, as its `docs/upgrade.md`
describes, and raise this dependency to `0.5` in the same step: an application on laravel-rust 0.5 can't use a package
built for 0.4. Nothing else changes in the application.

## 0.4.2 – 2026-12-18

### Documentation

- The README is short: what the package does, a quick start, when spatie-laravel-csp is enough and its status, with a
  note at the top that this is a community package, not made by Laravel. The reference moved to the guide on docs.rs
  (`docs/guide.md`, the crate documentation), whose examples compile as doctests.
- The crate metadata links the documentation and says it is a community package.
- The quick start first names what the package needs, with Laravel for Rust 0.4 and Rust 1.99, and its steps run in
  the order shown.

## 0.4.1 – 2026-12-17

### Changed

- The report address takes at most 600 requests a minute from all clients together, besides 60 from each: many
  clients could each send their share and fill the log with up to 1,200 warnings a minute apiece. Above either limit
  it answers `429`, as it did for one client before, and the browser drops the report; nothing reaches the log.
  Whoever sends 600 requests a minute, from ten addresses or from one machine with many IPv6 addresses, keeps
  genuine reports out for that minute too. The limits are fixed.

## 0.4.0 – 2026-12-17

The package runs on `laravel-rust` 0.4, which closes several request and WebSocket memory amplification paths.

### Upgrading

This release requires laravel-rust 0.4. Upgrade the application to laravel-rust 0.4 first, as its `docs/upgrade.md`
describes, and raise this dependency to `0.4` in the same step: an application on laravel-rust 0.4 can't use a package
built for 0.3. The headers, the policy and the settings stay the same.

### Changed

- Requires `laravel-rust` 0.4.

### Documentation

- The README shows only the code of its examples: what they need around them to compile is in
  `docs/readme-examples.md`, which the doctests compile, and `tests/readme.rs` keeps both READMEs showing the same
  code. The crate ships the file, so its doctests compile from the published crate too.

## 0.3.0 – 2026-12-13

A route that tries a policy of its own keeps the enforced one, and what browsers report reaches the log without
control characters or credentials.

### Upgrading

Raise the version to `0.3`. A route that sends only a `Content-Security-Policy-Report-Only` of its own now gets the
enforced `Content-Security-Policy` beside it; before, it got none. If such a route needs a looser policy while it
tries one, have it send its own `Content-Security-Policy` too, which still wins over the package's. Nothing else
changes in how you use the package.

### Changed

- A response with a `Content-Security-Policy-Report-Only` of its own keeps the enforced policy: trying a policy on a
  route never takes the protection away. A response with its own `Content-Security-Policy` still decides alone and
  gets neither the enforced policy nor the one to try. This is the breaking change of the release.
- With `CSP_REPORT_ONLY=true` in the `production` environment the application logs a warning at boot: the policy
  then protects nothing.
- The README follows the steps this author's packages use: the proxy and the template are under "What only your
  application knows". Its examples compile as doctests.
- The nonce is written with `hex`, which comes with the framework, instead of a table of its own. The list of browser
  features is written out once, and the middleware's work is split into the policies and the rest.
- CI checks with `cargo shear` that no dependency and no source file goes unused.

### Fixed

- The log of a reported violation replaces control characters, the line and paragraph separators and those that
  turn the direction of text with `�`, so a report can't forge or hide a line, and drops a user name and password
  from a reported URL, however long it is: a value is cut to its length only after the URL is reduced.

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
