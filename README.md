# Laravel Rust Security Headers

The browser security headers a [Laravel for Rust](https://laravel.com/rust/docs) application should send, set the way OWASP and MDN recommend, from one service provider. At its heart is a strict Content Security Policy with a fresh nonce for every request, for scripts **and** styles, without `'unsafe-inline'`.

This is a community package. It is not made, maintained or endorsed by Laravel. Deutsch: [README.de.md](https://github.com/bastianhenneberg/laravel-rust-security-headers/blob/main/README.de.md).

**Early release.** This package is young, and its API may still change before 1.0. Versions follow semver: a change that breaks your code comes with a new minor version (0.x) and a note in CHANGELOG.md. It is already in use in a real application. Report vulnerabilities privately as described in [SECURITY.md](https://github.com/bastianhenneberg/laravel-rust-security-headers/blob/main/SECURITY.md).

```rust
providers.add(SecurityHeadersServiceProvider::new());
```

| Header | Value | Standard |
| --- | --- | --- |
| `Content-Security-Policy` | `default-src 'self'; script-src 'nonce-…' 'strict-dynamic'; style-src 'self' 'nonce-…'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`, plus `upgrade-insecure-requests` on HTTPS | ASVS 5.0 3.4.3 (L3: a nonce per response), 3.4.6 |
| `Strict-Transport-Security` | `max-age=63072000; includeSubDomains`, only on HTTPS and never in the `local` environment | ASVS 3.4.1, OWASP Secure Headers Project |
| `Referrer-Policy` | `strict-origin-when-cross-origin` | ASVS 3.4.5 |
| `Permissions-Policy` | every feature off, except clipboard writing, fullscreen and passkeys for the own pages | OWASP Secure Headers Project |
| `Cross-Origin-Opener-Policy` | `same-origin` | ASVS 3.4.8 |
| `Cross-Origin-Resource-Policy` | `same-origin` | ASVS 3.5.8 |
| `X-Frame-Options` | `DENY`, matching `frame-ancestors 'none'`, for browsers without CSP | ASVS 3.4.6 |
| `X-Permitted-Cross-Domain-Policies` | `none` | OWASP Secure Headers Project |
| `Cache-Control` | `no-store` on the `web` group's responses that don't set their own | ASVS 14.3 |

`X-Content-Type-Options: nosniff` already comes with the framework's `SecurityHeaders`.

## The Laravel idea, the Rust way

The model is [spatie/laravel-csp](https://github.com/spatie/laravel-csp): a policy is a value the application builds once, every request gets a nonce, and the templates read it. Where it differs:

- **Directives and sources are enums**, not strings. `scirpt-src` doesn't compile.
- **`'unsafe-inline'` and `'unsafe-eval'` don't exist** as sources, so a policy built with this crate can't loosen itself that way.
- **A wrong host or hash stops the application at boot**, instead of silently blocking a file in a visitor's browser.
- **No switch to turn it off** (no feature flag, no `CSP_ENABLED`): a switch that disables protection is itself something to attack. Report-only is a setting for rolling a policy out.

## Requirements

- Rust 1.99 or newer
- `laravel-rust` 0.4
- No database.

## 1. Install

```sh
cargo add laravel-rust-security-headers
```

## 2. Register the provider

```rust
use laravel_rust_security_headers::SecurityHeadersServiceProvider;

Application::configure()
    .with_providers(|providers| {
        providers.add(SecurityHeadersServiceProvider::new());
    })
```

The provider appends `AddSecurityHeaders` to the global middleware (so error pages, `404`s and files from `public/` carry the headers too) and `NoStore` to the `web` group.

## 3. Migrate

Nothing to migrate: the package has no tables.

## 4. Connect users

Nothing to connect: every visitor gets the same headers, signed in or not.

## 5. What only your application knows

### Your proxy

`Strict-Transport-Security` and `upgrade-insecure-requests` are only sent when the request came over HTTPS. Behind a load balancer that terminates TLS, the application only knows that when it [trusts the proxy](https://laravel.com/rust/docs/middleware#trusting-proxies):

```rust
.with_middleware(|middleware, _| {
    middleware.trust_proxies(["127.0.0.1"]);
})
```

Browsers ignore HSTS over plain HTTP anyway (MDN). `includeSubDomains` is on by default, as OWASP recommends; read `HSTS_INCLUDE_SUBDOMAINS` under Configuration before you serve the application from a bare domain. The `local` environment never gets it, so `localhost` isn't pinned to HTTPS for a year.

### The template and the frontend

The nonce reaches MiniJinja templates as `{{ csp_nonce() }}`, and `vite(..)` and `vite_react_refresh()` write it on the tags they emit. Two lines in the root template:

```html
<head>
    <meta property="csp-nonce" nonce="{{ csp_nonce() }}">
    <script nonce="{{ csp_nonce() }}">
        // An inline script, such as applying the theme before the page paints...
    </script>
    {{ vite_react_refresh() }}
    {{ vite("resources/js/app.tsx") }}
</head>
```

The `<meta property="csp-nonce">` is the one place frontend code finds the nonce. Vite reads exactly this tag for the `modulepreload` links of lazily loaded pages and, while its dev server runs, for the styles it injects. Libraries that add `<style>` elements at run time need it handed over:

```ts
import { createInertiaApp } from '@inertiajs/react';
import { setNonce } from 'get-nonce';

const nonce = document.querySelector<HTMLMetaElement>('meta[property="csp-nonce"]')?.nonce;

setNonce(nonce ?? ''); // Radix UI (react-remove-scroll) reads it through get-nonce
createInertiaApp({ nonce /* , ... */ }); // Inertia v3: the progress bar and dialog styles
```

Read the nonce through the element's `nonce` property, not `getAttribute`: browsers hide the attribute's value once the page has loaded.

React's `style={…}` props go through the CSSOM, which CSP doesn't restrict. A library that inserts a `<style>` without a nonce (Sonner 2 does) is blocked; allow exactly its text with a hash, see [Hashes](#hashes).

## 6. Switch it on

It is on once the provider is registered. There is no flag to switch it off: to roll out a policy, send it as report-only first (`CSP_REPORT_ONLY=true`), or try a stricter one beside it ([Trying a stricter policy](#trying-a-stricter-policy)); to take a middleware out, `middleware.remove::<AddSecurityHeaders>()` or `web.remove::<NoStore>()` in `with_middleware`.

## The policy

Start from `ContentSecurityPolicy::strict()` and allow what the application needs:

```rust
use laravel_rust_security_headers::{ContentSecurityPolicy, Directive, SecurityHeadersServiceProvider, Source};

let provider = SecurityHeadersServiceProvider::new().content_security_policy(
    ContentSecurityPolicy::strict()
        .allow(Directive::ImgSrc, Source::host("https://avatars.example.com"))
        .allow(Directive::FrameAncestors, Source::SelfOrigin),
);
```

Allowing a source in a directive that was `'none'` replaces the `'none'`; `X-Frame-Options` follows `frame-ancestors` (`'none'` is `DENY`, `'self'` is `SAMEORIGIN`).

With `'strict-dynamic'`, a script the nonce allowed may load further scripts, and browsers ignore host lists and `'self'` in `script-src` (MDN). So bundles and lazily loaded pages need nothing more than the nonced entry script.

### Hashes

An inline `<style>` or `<script>` whose text never changes can be allowed by its SHA-256 hash instead of a nonce:

```rust
use laravel_rust_security_headers::{ContentSecurityPolicy, Directive, Source};

let policy = ContentSecurityPolicy::strict()
    .allow(Directive::StyleSrc, Source::sha256("47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="));
```

`printf '%s' "$TEXT" | openssl dgst -sha256 -binary | base64` prints it. A library that first inserts an empty `<style>` and fills it afterwards is checked twice by the browser, so it needs the hash of its text and the hash of the empty string above. Pin the hash with a test that computes it from the installed library, so an update that changes the text turns the test red instead of leaving the styles blocked.

### While Vite's dev server runs

In debug mode, while `public/hot` exists, Vite's origin joins `img-src`, `font-src` and `connect-src`, and its WebSocket origin `connect-src`. Scripts need nothing: the dev server's entry script carries the nonce, and `'strict-dynamic'` trusts what it loads.

## Reporting violations

```rust
use laravel_rust_security_headers::SecurityHeadersServiceProvider;

let provider = SecurityHeadersServiceProvider::new().report_violations();
```

The policy then names `POST /csp-reports` in the `api` group, under its prefix (`/api/csp-reports` by default): as `report-uri`, and on HTTPS also through `Reporting-Endpoints` as `report-to`. Chromium delivers to `report-to` only over HTTPS and then ignores `report-uri`, so over plain HTTP the policy names only `report-uri`. The handler takes both report formats, logs each violation as a `tracing` warning and answers `204`. It reads at most 16 KB a report, 60 requests to it a minute per client and 600 a minute from all clients together, so that many clients can't fill the log either. Above either limit it answers `429`, and the browser drops the report. That cap can also keep genuine reports out: an attacker who sends 600 requests a minute, from ten addresses or from one machine with many IPv6 addresses, uses it up, and the reports of that minute are lost. The limits are fixed, so read the log as a hint of what is blocked, not as a complete record. A path may hold a secret, like the token of a password reset link, so the log keeps only the first path segment of the page (`/reset-password/…`) and only the origin of a blocked URL, without a user name and password. What a browser reports is the sender's text: the log replaces control characters, line separators and those that turn the direction of text with `�`, so a report can't forge or hide a line.

### Trying a stricter policy

```rust
use laravel_rust_security_headers::{ContentSecurityPolicy, Directive, SecurityHeadersServiceProvider, Source};

let provider = SecurityHeadersServiceProvider::new()
    // `img-src 'self'`, without `data:`: `'none'` empties the directive, `'self'` replaces it.
    .report_only_policy(
        ContentSecurityPolicy::strict()
            .allow(Directive::ImgSrc, Source::None)
            .allow(Directive::ImgSrc, Source::SelfOrigin),
    )
    .report_violations();
```

The second policy goes out as `Content-Security-Policy-Report-Only` next to the enforced one (CSP Level 3, §3.2; OWASP's CSP cheat sheet rolls out a stricter policy this way): browsers report what it would block and block nothing, so the log shows what tightening the policy would break before it is enforced. It carries the request's nonce, Vite's origin while the dev server runs and the same report address, but no `upgrade-insecure-requests`, which browsers ignore in a policy that only reports. Its reports reach the log with the disposition `report`, the enforced policy's with `enforce`. It needs `report_violations()`: a policy that reports to no one changes nothing, so the application doesn't boot without it. With `CSP_REPORT_ONLY=true`, both go out as report-only.

## The other headers

```rust
use laravel_rust_security_headers::{
    Allow, CrossOriginOpenerPolicy, CrossOriginResourcePolicy, Feature, PermissionsPolicy, ReferrerPolicy,
    SecurityHeadersServiceProvider,
};

let provider = SecurityHeadersServiceProvider::new()
    .referrer_policy(ReferrerPolicy::NoReferrer)
    .permissions_policy(PermissionsPolicy::strict().allow(Feature::Camera, Allow::SelfOrigin))
    .cross_origin_opener_policy(CrossOriginOpenerPolicy::SameOriginAllowPopups)
    .cross_origin_resource_policy(CrossOriginResourcePolicy::SameSite);
```

A header a response already carries wins, as with the framework's `SecurityHeaders`: a route that sets its own `Content-Security-Policy` or `Cache-Control` keeps it, and gets no [policy to try](#trying-a-stricter-policy) either. A route that sends only a `Content-Security-Policy-Report-Only` of its own, to try out a policy, keeps that one and still gets the enforced policy: trying never takes the protection away.

`Permissions-Policy` lists only features Chromium knows on every platform: it logs an unknown name as an error in every page's console (`bluetooth` and `web-share` are unknown on Linux). Not sent on purpose: `Cross-Origin-Embedder-Policy` (it blocks every image from another origin and only pays off for cross-origin isolation) and `X-DNS-Prefetch-Control` (not a standard).

## The routes

| Method | Path | When |
| --- | --- | --- |
| `POST` | `/csp-reports` in the `api` group, so `/api/csp-reports` with the default prefix | with `report_violations()` |

## Without Inertia

The headers and the nonce work for any response. A MiniJinja page without a bundler needs only the nonce on its inline scripts and styles:

```html
<style nonce="{{ csp_nonce() }}">body { font-family: system-ui; }</style>
<script nonce="{{ csp_nonce() }}">document.body.dataset.ready = 'yes';</script>
```

## Configuration

| Variable | Default | What it does |
| --- | --- | --- |
| `CSP_REPORT_ONLY` | `false` | Sends the policy as `Content-Security-Policy-Report-Only`: browsers report what it would block and block nothing. It then carries no `upgrade-insecure-requests`, which browsers ignore there. In the `production` environment the application logs a warning at boot, as the policy then protects nothing. |
| `HSTS_MAX_AGE` | `63072000` (two years) | How long browsers keep to HTTPS. `0` makes them forget it. |
| `HSTS_INCLUDE_SUBDOMAINS` | `true` | Every subdomain keeps to HTTPS too. **Check before the first deploy:** served from a bare domain (`example.com`), this pins every subdomain to HTTPS for as long as `HSTS_MAX_AGE`, also ones you don't run yourself or that still answer over plain HTTP (an old intranet, a device's web page); browsers then refuse them. From a subdomain (`app.example.com`) it covers only the subdomains below it. Set it to `false` if you can't vouch for all of them. |
| `HSTS_PRELOAD` | `false` | Adds `preload`. Needs `HSTS_MAX_AGE` of at least a year and `HSTS_INCLUDE_SUBDOMAINS`, or the application doesn't boot. Read [hstspreload.org](https://hstspreload.org) first: leaving the list takes months. |

In code, `config.section_mut::<SecurityHeadersConfig>()` in `with_config` changes the same values.

## Limitations

- The health route (`routing.health(..)`) runs outside the middleware and carries no headers; it serves no HTML.
- Outside the `local` environment, the framework answers a request for an unknown host with `400` before the middleware runs; that answer carries only the framework's own headers.
- A library that inserts `<style>` or `<script>` elements without a nonce is blocked until it is handed the nonce or allowed by a hash.
- The framework's own `SecurityHeaders` keeps sending `X-Content-Type-Options`; this package doesn't replace it.

## Developing

- `cargo test --all-features --locked`: unit tests, and feature tests against a test application; every policy is read with Servo's CSP engine (`content-security-policy`).
- `cargo clippy --all-targets --all-features --locked -- -D warnings`, `cargo fmt --all`
- `scripts/rust-like-ci.sh`: CI's Rust job with the pinned Rust, in Docker. `scripts/deny-like-ci.sh`: `cargo deny` as CI runs it.

## License

MIT. See [LICENSE](LICENSE).
