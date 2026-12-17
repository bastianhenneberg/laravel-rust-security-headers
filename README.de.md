# Laravel Rust Security Headers

Die Browser-Schutz-Header, die eine [Laravel-for-Rust](https://laravel.com/rust/docs)-Anwendung senden sollte, so gesetzt, wie OWASP und MDN es empfehlen, aus einem einzigen Service-Provider. Im Kern steht eine strenge Content Security Policy mit einem frischen Nonce für jede Anfrage, für Skripte **und** Stile, ohne `'unsafe-inline'`.

Dies ist ein Community-Paket. Es wird nicht von Laravel gemacht, gepflegt oder empfohlen. English: [README.md](https://github.com/bastianhenneberg/laravel-rust-security-headers/blob/main/README.md).

**Frühe Version.** Dieses Paket ist jung, seine API kann sich bis 1.0 noch ändern. Die Versionen folgen semver: Eine Änderung, die bestehenden Code bricht, kommt mit einer neuen Minor-Version (0.x) und einem Eintrag in CHANGELOG.md. Es ist bereits in einer echten Anwendung im Einsatz. Sicherheitslücken bitte vertraulich melden, wie in [SECURITY.md](https://github.com/bastianhenneberg/laravel-rust-security-headers/blob/main/SECURITY.md) beschrieben.

```rust
providers.add(SecurityHeadersServiceProvider::new());
```

| Header | Wert | Standard |
| --- | --- | --- |
| `Content-Security-Policy` | `default-src 'self'; script-src 'nonce-…' 'strict-dynamic'; style-src 'self' 'nonce-…'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`, dazu `upgrade-insecure-requests` bei HTTPS | ASVS 5.0 3.4.3 (L3: Nonce je Antwort), 3.4.6 |
| `Strict-Transport-Security` | `max-age=63072000; includeSubDomains`, nur bei HTTPS und nie in der Umgebung `local` | ASVS 3.4.1, OWASP Secure Headers Project |
| `Referrer-Policy` | `strict-origin-when-cross-origin` | ASVS 3.4.5 |
| `Permissions-Policy` | jede Funktion aus, außer Schreiben in die Zwischenablage, Vollbild und Passkeys für die eigenen Seiten | OWASP Secure Headers Project |
| `Cross-Origin-Opener-Policy` | `same-origin` | ASVS 3.4.8 |
| `Cross-Origin-Resource-Policy` | `same-origin` | ASVS 3.5.8 |
| `X-Frame-Options` | `DENY`, passend zu `frame-ancestors 'none'`, für Browser ohne CSP | ASVS 3.4.6 |
| `X-Permitted-Cross-Domain-Policies` | `none` | OWASP Secure Headers Project |
| `Cache-Control` | `no-store` auf den Antworten der `web`-Gruppe, die keinen eigenen setzen | ASVS 14.3 |

`X-Content-Type-Options: nosniff` bringt das Framework mit seinem `SecurityHeaders` schon mit.

## Die Laravel-Idee, auf die Rust-Art

Vorbild ist [spatie/laravel-csp](https://github.com/spatie/laravel-csp): Eine Policy ist ein Wert, den die Anwendung einmal baut, jede Anfrage bekommt einen Nonce, und die Templates lesen ihn. Was anders ist:

- **Direktiven und Quellen sind Enums**, keine Strings. `scirpt-src` kompiliert nicht.
- **`'unsafe-inline'` und `'unsafe-eval'` gibt es nicht** als Quelle. Eine Policy aus diesem Crate kann sich also nicht auf diesem Weg lockern.
- **Ein falscher Host oder Hash hält die Anwendung beim Start an**, statt im Browser eines Besuchers still eine Datei zu blockieren.
- **Kein Schalter zum Abschalten** (kein Feature-Flag, kein `CSP_ENABLED`): Ein Schalter, der Schutz abschaltet, ist selbst ein Angriffsziel. Report-Only ist eine Einstellung, um eine Policy einzuführen.

## Voraussetzungen

- Rust 1.99 oder neuer
- `laravel-rust` 0.4
- Keine Datenbank.

## 1. Installieren

```sh
cargo add laravel-rust-security-headers
```

## 2. Provider registrieren

```rust
use laravel_rust_security_headers::SecurityHeadersServiceProvider;

Application::configure()
    .with_providers(|providers| {
        providers.add(SecurityHeadersServiceProvider::new());
    })
```

Der Provider hängt `AddSecurityHeaders` an die globale Middleware (so tragen auch Fehlerseiten, `404` und Dateien aus `public/` die Header) und `NoStore` an die `web`-Gruppe.

## 3. Migrieren

Nichts zu migrieren: Das Paket hat keine Tabellen.

## 4. Benutzer anbinden

Nichts anzubinden: Jeder Besucher bekommt dieselben Header, angemeldet oder nicht.

## 5. Was nur deine Anwendung weiß

### Dein Proxy

`Strict-Transport-Security` und `upgrade-insecure-requests` kommen nur, wenn die Anfrage über HTTPS kam. Hinter einem Load Balancer, der TLS beendet, weiß die Anwendung das nur, wenn sie [dem Proxy vertraut](https://laravel.com/rust/docs/middleware#trusting-proxies):

```rust
.with_middleware(|middleware, _| {
    middleware.trust_proxies(["127.0.0.1"]);
})
```

Über einfaches HTTP ignorieren Browser HSTS ohnehin (MDN). `includeSubDomains` ist standardmäßig an, wie OWASP es empfiehlt; lies `HSTS_INCLUDE_SUBDOMAINS` unter Konfiguration, bevor du die Anwendung von einer nackten Domain auslieferst. Die Umgebung `local` bekommt es nie, damit `localhost` nicht ein Jahr lang an HTTPS gebunden ist.

### Template und Frontend

Der Nonce kommt in MiniJinja-Templates als `{{ csp_nonce() }}` an, und `vite(..)` und `vite_react_refresh()` schreiben ihn auf die Tags, die sie ausgeben. Zwei Zeilen im Wurzel-Template:

```html
<head>
    <meta property="csp-nonce" nonce="{{ csp_nonce() }}">
    <script nonce="{{ csp_nonce() }}">
        // Ein Inline-Skript, etwa um das Theme zu setzen, bevor die Seite zeichnet...
    </script>
    {{ vite_react_refresh() }}
    {{ vite("resources/js/app.tsx") }}
</head>
```

Das `<meta property="csp-nonce">` ist die eine Stelle, an der Frontend-Code den Nonce findet. Vite liest genau diesen Tag für die `modulepreload`-Links nachgeladener Seiten und, solange sein Dev-Server läuft, für die Stile, die er einfügt. Bibliotheken, die zur Laufzeit `<style>`-Elemente anlegen, bekommen ihn übergeben:

```ts
import { createInertiaApp } from '@inertiajs/react';
import { setNonce } from 'get-nonce';

const nonce = document.querySelector<HTMLMetaElement>('meta[property="csp-nonce"]')?.nonce;

setNonce(nonce ?? ''); // Radix UI (react-remove-scroll) liest ihn über get-nonce
createInertiaApp({ nonce /* , ... */ }); // Inertia v3: Fortschrittsbalken und Dialog-Stile
```

Den Nonce über die Eigenschaft `nonce` des Elements lesen, nicht über `getAttribute`: Browser verbergen den Wert des Attributs, sobald die Seite geladen ist.

Reacts `style={…}`-Props laufen über das CSSOM, das CSP nicht einschränkt. Eine Bibliothek, die ein `<style>` ohne Nonce einfügt (Sonner 2 tut das), wird blockiert. Erlaube genau ihren Text mit einem Hash, siehe [Hashes](#hashes).

## 6. Einschalten

Es ist an, sobald der Provider registriert ist. Einen Flag zum Abschalten gibt es nicht. Um eine Policy einzuführen, sende sie zuerst als Report-Only (`CSP_REPORT_ONLY=true`), oder erprobe eine strengere daneben ([Eine strengere Policy erproben](#eine-strengere-policy-erproben)). Um eine Middleware herauszunehmen: `middleware.remove::<AddSecurityHeaders>()` oder `web.remove::<NoStore>()` in `with_middleware`.

## Die Policy

Beginne mit `ContentSecurityPolicy::strict()` und erlaube, was die Anwendung braucht:

```rust
use laravel_rust_security_headers::{ContentSecurityPolicy, Directive, SecurityHeadersServiceProvider, Source};

let provider = SecurityHeadersServiceProvider::new().content_security_policy(
    ContentSecurityPolicy::strict()
        .allow(Directive::ImgSrc, Source::host("https://avatars.example.com"))
        .allow(Directive::FrameAncestors, Source::SelfOrigin),
);
```

Eine Quelle in einer Direktive zu erlauben, die `'none'` war, ersetzt das `'none'`. `X-Frame-Options` folgt `frame-ancestors` (`'none'` ist `DENY`, `'self'` ist `SAMEORIGIN`).

Mit `'strict-dynamic'` darf ein Skript, das der Nonce erlaubt hat, weitere Skripte laden, und Browser ignorieren Host-Listen und `'self'` in `script-src` (MDN). Bundles und nachgeladene Seiten brauchen also nichts außer dem Einstiegsskript mit Nonce.

### Hashes

Ein Inline-`<style>` oder -`<script>`, dessen Text sich nie ändert, lässt sich statt mit einem Nonce über seinen SHA-256-Hash erlauben:

```rust
use laravel_rust_security_headers::{ContentSecurityPolicy, Directive, Source};

let policy = ContentSecurityPolicy::strict()
    .allow(Directive::StyleSrc, Source::sha256("47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="));
```

`printf '%s' "$TEXT" | openssl dgst -sha256 -binary | base64` gibt ihn aus. Eine Bibliothek, die erst ein leeres `<style>` einfügt und es danach füllt, prüft der Browser zweimal. Sie braucht also den Hash ihres Textes und den Hash des leeren Strings oben. Halte den Hash mit einem Test fest, der ihn aus der installierten Bibliothek errechnet. Dann macht ein Update, das den Text ändert, den Test rot, statt die Stile blockiert zu lassen.

### Solange Vites Dev-Server läuft

Im Debug-Modus kommt, solange `public/hot` existiert, Vites Origin zu `img-src`, `font-src` und `connect-src` dazu, sein WebSocket-Origin zu `connect-src`. Skripte brauchen nichts: Das Einstiegsskript des Dev-Servers trägt den Nonce, und `'strict-dynamic'` vertraut dem, was es lädt.

## Verstöße melden

```rust
use laravel_rust_security_headers::SecurityHeadersServiceProvider;

let provider = SecurityHeadersServiceProvider::new().report_violations();
```

Die Policy nennt dann `POST /csp-reports` in der `api`-Gruppe, unter deren Präfix (Standard: `/api/csp-reports`): als `report-uri` und über HTTPS zusätzlich über `Reporting-Endpoints` als `report-to`. Chromium liefert an `report-to` nur über HTTPS und übergeht dann `report-uri`, deshalb nennt die Policy über reines HTTP nur `report-uri`. Der Handler nimmt beide Berichtsformate an, schreibt jeden Verstoß als `tracing`-Warnung ins Log und antwortet mit `204`. Er liest höchstens 16 KB je Bericht, 60 Anfragen daran je Minute und Client und 600 je Minute von allen Clients zusammen, damit auch viele Clients das Log nicht füllen. Über einer der beiden Grenzen antwortet er mit `429`, und der Browser verwirft den Bericht. Diese Obergrenze kann auch echte Berichte verdrängen: Wer 600 Anfragen je Minute schickt, von zehn Adressen oder von einem Rechner mit vielen IPv6-Adressen, schöpft sie aus, und die Berichte dieser Minute gehen verloren. Die Grenzen sind fest. Lies das Log deshalb als Hinweis darauf, was blockiert wird, nicht als vollständige Aufzeichnung. Ein Pfad kann ein Geheimnis tragen, etwa das Token eines Links zum Zurücksetzen des Passworts. Deshalb behält das Log von der Seite nur den ersten Pfadabschnitt (`/reset-password/…`) und von einer blockierten URL nur den Origin, ohne Benutzername und Passwort. Was ein Browser meldet, ist Text des Absenders: Das Log ersetzt Steuerzeichen, Zeilentrenner und Zeichen, die die Schreibrichtung umkehren, durch `�`, damit ein Bericht keine Zeile fälschen oder verstecken kann.

### Eine strengere Policy erproben

```rust
use laravel_rust_security_headers::{ContentSecurityPolicy, Directive, SecurityHeadersServiceProvider, Source};

let provider = SecurityHeadersServiceProvider::new()
    // `img-src 'self'` ohne `data:`: `'none'` leert die Direktive, `'self'` ersetzt es.
    .report_only_policy(
        ContentSecurityPolicy::strict()
            .allow(Directive::ImgSrc, Source::None)
            .allow(Directive::ImgSrc, Source::SelfOrigin),
    )
    .report_violations();
```

Die zweite Policy geht als `Content-Security-Policy-Report-Only` neben der erzwungenen hinaus (CSP Level 3, §3.2; das CSP-Cheat-Sheet von OWASP führt eine strengere Policy so ein): Browser melden, was sie blockieren würde, und blockieren nichts. So zeigt das Log, was eine strengere Policy kaputt machen würde, bevor sie erzwungen wird. Sie trägt den Nonce der Anfrage, Vites Origin, solange der Dev-Server läuft, und dieselbe Berichtsadresse, aber kein `upgrade-insecure-requests`, das Browser in einer Policy, die nur meldet, übergehen. Ihre Berichte kommen mit der Disposition `report` ins Log, die der erzwungenen mit `enforce`. Sie braucht `report_violations()`: Eine Policy, die niemandem meldet, bewirkt nichts, deshalb startet die Anwendung ohne es nicht. Mit `CSP_REPORT_ONLY=true` gehen beide als Report-Only hinaus.

## Die übrigen Header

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

Ein Header, den die Antwort schon trägt, gewinnt, wie beim `SecurityHeaders` des Frameworks: Eine Route, die ihre eigene `Content-Security-Policy` oder ihr eigenes `Cache-Control` setzt, behält sie und bekommt auch keine [Policy zum Erproben](#eine-strengere-policy-erproben). Eine Route, die nur eine eigene `Content-Security-Policy-Report-Only` sendet, um eine Policy zu erproben, behält diese und bekommt trotzdem die erzwungene: Erproben nimmt den Schutz nie weg.

`Permissions-Policy` nennt nur Funktionen, die Chromium auf jeder Plattform kennt: Einen unbekannten Namen meldet es auf jeder Seite als Fehler in der Konsole (`bluetooth` und `web-share` kennt es unter Linux nicht). Bewusst nicht gesendet:
- `Cross-Origin-Embedder-Policy`: blockiert jedes Bild eines anderen Origins und lohnt sich nur für Cross-Origin-Isolation.
- `X-DNS-Prefetch-Control`: kein Standard.

## Die Routen

| Methode | Pfad | Wann |
| --- | --- | --- |
| `POST` | `/csp-reports` in der `api`-Gruppe, mit dem Standard-Präfix also `/api/csp-reports` | mit `report_violations()` |

## Ohne Inertia

Header und Nonce wirken für jede Antwort. Eine MiniJinja-Seite ohne Bundler braucht nur den Nonce an ihren Inline-Skripten und -Stilen:

```html
<style nonce="{{ csp_nonce() }}">body { font-family: system-ui; }</style>
<script nonce="{{ csp_nonce() }}">document.body.dataset.ready = 'yes';</script>
```

## Konfiguration

| Variable | Standard | Was sie tut |
| --- | --- | --- |
| `CSP_REPORT_ONLY` | `false` | Sendet die Policy als `Content-Security-Policy-Report-Only`: Browser melden, was sie blockieren würde, und blockieren nichts. Sie trägt dann kein `upgrade-insecure-requests`, das Browser dort übergehen. In der Umgebung `production` warnt die Anwendung beim Start im Log, denn die Policy schützt dann nichts. |
| `HSTS_MAX_AGE` | `63072000` (zwei Jahre) | Wie lange Browser bei HTTPS bleiben. `0` lässt sie es vergessen. |
| `HSTS_INCLUDE_SUBDOMAINS` | `true` | Auch jede Subdomain bleibt bei HTTPS. **Vor dem ersten Deploy prüfen:** Von einer nackten Domain (`example.com`) ausgeliefert, bindet das jede Subdomain so lange wie `HSTS_MAX_AGE` an HTTPS, auch solche, die du nicht selbst betreibst oder die noch über einfaches HTTP antworten (ein altes Intranet, die Weboberfläche eines Geräts); Browser verweigern sie dann. Von einer Subdomain (`app.example.com`) aus gilt es nur für die Subdomains darunter. Setze es auf `false`, wenn du nicht für alle einstehen kannst. |
| `HSTS_PRELOAD` | `false` | Fügt `preload` hinzu. Braucht `HSTS_MAX_AGE` von mindestens einem Jahr und `HSTS_INCLUDE_SUBDOMAINS`, sonst startet die Anwendung nicht. Vorher [hstspreload.org](https://hstspreload.org) lesen: Von der Liste herunterzukommen dauert Monate. |

Im Code ändert `config.section_mut::<SecurityHeadersConfig>()` in `with_config` dieselben Werte.

## Grenzen

- Die Health-Route (`routing.health(..)`) läuft außerhalb der Middleware und trägt keine Header. Sie liefert kein HTML.
- Außerhalb der Umgebung `local` beantwortet das Framework eine Anfrage an einen unbekannten Host mit `400`, bevor die Middleware läuft. Diese Antwort trägt nur die Header des Frameworks.
- Eine Bibliothek, die `<style>`- oder `<script>`-Elemente ohne Nonce einfügt, bleibt blockiert, bis sie den Nonce bekommt oder per Hash erlaubt ist.
- Das `SecurityHeaders` des Frameworks sendet weiter `X-Content-Type-Options`. Dieses Paket ersetzt es nicht.

## Entwickeln

- `cargo test --all-features --locked`: Unit-Tests und Feature-Tests gegen eine Test-Anwendung. Jede Policy liest die CSP-Engine von Servo (`content-security-policy`).
- `cargo clippy --all-targets --all-features --locked -- -D warnings`, `cargo fmt --all`
- `scripts/rust-like-ci.sh`: der Rust-Job der CI mit der festgelegten Rust-Version, in Docker. `scripts/deny-like-ci.sh`: `cargo deny` so, wie die CI es ausführt.

## Lizenz

MIT. Siehe [LICENSE](LICENSE).
