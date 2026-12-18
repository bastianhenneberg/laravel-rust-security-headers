# Laravel Rust Security Headers

Sicherheits-Header für Browser in Anwendungen mit [Laravel for Rust](https://github.com/laravel/rust-framework), aus
einem Service-Provider: eine strenge Content Security Policy mit einer Nonce je Anfrage, HSTS und die
Cross-Origin-Policies.

Das ist ein Community-Paket. Laravel stellt es nicht her, pflegt es nicht und befürwortet es nicht.

[![crates.io](https://img.shields.io/crates/v/laravel-rust-security-headers.svg)](https://crates.io/crates/laravel-rust-security-headers)
[![docs.rs](https://img.shields.io/docsrs/laravel-rust-security-headers)](https://docs.rs/laravel-rust-security-headers)
[![CI](https://github.com/bastianhenneberg/laravel-rust-security-headers/actions/workflows/ci.yml/badge.svg)](https://github.com/bastianhenneberg/laravel-rust-security-headers/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/crates/l/laravel-rust-security-headers.svg)](LICENSE)

[English](README.md)

- **Eine strenge Content Security Policy**: eine frische Nonce für jede Anfrage, für Skripte und Styles, mit
  `'strict-dynamic'` und ohne `'unsafe-inline'`. `vite(..)` und `{{ csp_nonce() }}` des Frameworks tragen sie.
- **`Strict-Transport-Security`** über HTTPS, nie in der Umgebung `local`: ab Werk für zwei Jahre und mit
  `includeSubDomains`, sodass auch jede Subdomain bei HTTPS bleibt (`HSTS_MAX_AGE`, `HSTS_INCLUDE_SUBDOMAINS`).
- **`Referrer-Policy`, `Permissions-Policy`, `Cross-Origin-Opener-Policy` und `Cross-Origin-Resource-Policy`**, dazu
  `Cache-Control: no-store` auf den Seiten der Gruppe `web`.
- **Typisierte Policies.** Direktiven und Quellen sind Enums, `'unsafe-inline'` und `'unsafe-eval'` gibt es als
  Quelle nicht, und ein fehlerhaft geschriebener Host oder Hash hält die Anwendung beim Start an.
- **Meldungen über Verstöße**, protokolliert mit nicht mehr von einer URL als Origin und erstem Pfadsegment, und eine
  strengere Policy zum Ausprobieren neben der geltenden.
- **Jeder Header mit dem Standard, dem er folgt**, OWASP ASVS 5.0, MDN oder das OWASP Secure Headers Project, daneben
  genannt in der Anleitung.

Keine Datenbank, keine Tabellen, keine Features zur Auswahl.

## Schnellstart

Laravel for Rust 0.4 · Rust 1.99. Du brauchst keine Datenbank, und ein Root-Template für die Nonce.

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

Die Nonce gehört an die Inline-Skripte des Wurzel-Templates, und das Frontend muss sie finden:

```html
<meta property="csp-nonce" nonce="{{ csp_nonce() }}">
```

Erlaubt wird, was die Anwendung von anderswo lädt:

```rust
use laravel_rust_security_headers::{ContentSecurityPolicy, Directive, SecurityHeadersServiceProvider, Source};

Application::configure()
    .with_providers(|providers| {
        providers.add(SecurityHeadersServiceProvider::new().content_security_policy(
            ContentSecurityPolicy::strict().allow(Directive::ImgSrc, Source::host("https://avatars.example.com")),
        ));
    })
```

Prüf es mit `curl -sI http://localhost:8000/`: Die Antwort trägt
`content-security-policy: default-src 'self'; script-src 'nonce-…' 'strict-dynamic'; …` und
`x-content-type-options: nosniff`, und über HTTPS außerhalb der Umgebung `local` auch `strict-transport-security`.
Hinter einem Proxy, der TLS beendet, sieht die Anwendung HTTPS erst, wenn sie ihm vertraut (`trust_proxies`, siehe
Anleitung).

Die [Anleitung auf docs.rs](https://docs.rs/laravel-rust-security-headers) nennt jeden Header mit Wert und Standard
(auf Englisch) und zeigt die wenigen Zeilen für ein Frontend mit React und Inertia, Hashes, Meldungen und die
Konfiguration.

## Warum dieses Paket und nicht spatie-laravel-csp oder die Header des Frameworks

Laravel for Rust 0.4 sendet `X-Frame-Options: SAMEORIGIN` und `X-Content-Type-Options: nosniff` mit jeder Antwort und
hält in Templates einen Platz für eine Nonce bereit, sendet aber für seine Seiten keine Content Security Policy. Dieses
Paket gibt seine Nonce an `csp_nonce()` und `vite(..)` des Frameworks und lässt sein `nosniff` stehen.

[`spatie-laravel-csp`](https://crates.io/crates/spatie-laravel-csp) bringt Content Security Policies mit Vorlagen für
verbreitete Dienste und einen Schalter, der sie abschaltet. Nimm es, wenn du diese Vorlagen willst oder nur die CSP.

Dieses Paket sendet auch die übrigen Header und baut die Policy aus Enums, die keine Quelle `'unsafe-inline'` haben.
Einen Schalter zum Abschalten hat es nicht: `CSP_REPORT_ONLY=true` sendet die Policy im Modus „nur melden“, um sie
einzuführen, und die übrigen Header bleiben; läuft das in Produktion, warnt es beim Start. Eine Anwendung kann die
Middleware trotzdem herausnehmen oder mit `ContentSecurityPolicy::empty()` beginnen.

## Stand

Früh und in Bewegung mit Laravel for Rust (0.x). Eine Minor-Version kann bestehenden Code brechen; jeder Bruch steht im
[CHANGELOG](CHANGELOG.md), mit den Schritten zum Umstieg. Sicherheitskorrekturen gibt es für die neueste Minor-Version:
Sicherheitslücken bitte vertraulich melden, wie in [SECURITY.md](SECURITY.md) beschrieben.

## Lizenz

MIT, siehe [LICENSE](LICENSE).
