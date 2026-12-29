//! The Content Security Policy: which directives allow which sources.

use std::collections::BTreeMap;
use std::fmt;

/// A fetch, document or navigation directive of a Content Security Policy.
///
/// The order of the variants is the order the header lists them in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Directive {
    /// `default-src`: the fallback for every fetch directive the policy leaves out.
    DefaultSrc,
    /// `script-src`: scripts.
    ScriptSrc,
    /// `style-src`: stylesheets and `<style>` elements.
    StyleSrc,
    /// `img-src`: images and favicons.
    ImgSrc,
    /// `font-src`: fonts loaded with `@font-face`.
    FontSrc,
    /// `connect-src`: `fetch`, `XMLHttpRequest`, `WebSocket` and `EventSource`.
    ConnectSrc,
    /// `media-src`: `<audio>`, `<video>` and `<track>`.
    MediaSrc,
    /// `worker-src`: web, shared and service workers.
    WorkerSrc,
    /// `manifest-src`: web app manifests.
    ManifestSrc,
    /// `frame-src`: what the page may show in an `<iframe>`.
    FrameSrc,
    /// `object-src`: `<object>` and `<embed>`.
    ObjectSrc,
    /// `base-uri`: the URLs a `<base>` element may set.
    BaseUri,
    /// `form-action`: where forms may submit to.
    FormAction,
    /// `frame-ancestors`: who may show the page in a frame.
    FrameAncestors,
}

impl Directive {
    /// The directive's name in the header, such as `script-src`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DefaultSrc => "default-src",
            Self::ScriptSrc => "script-src",
            Self::StyleSrc => "style-src",
            Self::ImgSrc => "img-src",
            Self::FontSrc => "font-src",
            Self::ConnectSrc => "connect-src",
            Self::MediaSrc => "media-src",
            Self::WorkerSrc => "worker-src",
            Self::ManifestSrc => "manifest-src",
            Self::FrameSrc => "frame-src",
            Self::ObjectSrc => "object-src",
            Self::BaseUri => "base-uri",
            Self::FormAction => "form-action",
            Self::FrameAncestors => "frame-ancestors",
        }
    }
}

impl fmt::Display for Directive {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// What a directive allows.
///
/// There is no `'unsafe-inline'` and no `'unsafe-eval'`: a policy built from these sources can't allow inline
/// scripts or styles without a nonce or hash, nor `eval`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Source {
    /// `'self'`: the page's own origin.
    SelfOrigin,
    /// `'none'`: nothing. Allowing any other source in the same directive replaces it.
    None,
    /// `'nonce-…'` with the nonce of the request being answered.
    Nonce,
    /// `'strict-dynamic'`: a script the nonce allowed may load further scripts.
    StrictDynamic,
    /// `data:` URLs.
    Data,
    /// `blob:` URLs.
    Blob,
    /// A host, with or without scheme, port and path, such as `https://cdn.example.com`. Checked when the
    /// application boots; see [`Source::host`].
    Host(String),
    /// The SHA-256 hash of an inline script's or `<style>` element's text, base64 encoded; see [`Source::sha256`].
    Sha256(String),
}

/// `ASSET_URL` has an origin that isn't a host source of the CSP grammar, such as an IPv6 address.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct UnnamedOrigin;

impl Source {
    /// A host the directive allows, such as `https://cdn.example.com` or `https://*.example.com:8443/assets/`.
    ///
    /// The application refuses to boot when the text isn't a host source of the CSP grammar, so a typo shows up at
    /// start instead of as a blocked file in a visitor's browser.
    pub fn host(host: impl Into<String>) -> Self {
        Self::Host(host.into())
    }

    /// The base64-encoded SHA-256 hash of an inline `<script>` or `<style>` element's exact text, as
    /// `openssl dgst -sha256 -binary | base64` prints it.
    ///
    /// The application refuses to boot when the text isn't 44 base64 characters.
    pub fn sha256(hash: impl Into<String>) -> Self {
        Self::Sha256(hash.into())
    }

    /// The origin of `asset_url`, the `ASSET_URL` that built files are linked at; `None` for a path on the own origin.
    ///
    /// # Errors
    ///
    /// When a policy can't name the origin.
    pub(crate) fn of_assets(asset_url: &str) -> Result<Option<Self>, UnnamedOrigin> {
        let Some((scheme, rest)) = asset_url.split_once("//") else {
            return Ok(None);
        };
        let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
        let origin = if scheme.is_empty() {
            Self::host(host)
        } else {
            Self::host(format!("{scheme}//{host}"))
        };

        // The reason names the address, which may hold a password.
        if origin.check().is_err() {
            return Err(UnnamedOrigin);
        }
        Ok(Some(origin))
    }

    pub(crate) fn check(&self) -> Result<(), String> {
        match self {
            Self::Host(host) if !is_host_source(host) => Err(format!("`{host}` isn't a host source")),
            Self::Sha256(hash) if !is_sha256(hash) => {
                Err(format!("`{hash}` isn't a base64-encoded SHA-256 hash (44 characters)"))
            }
            _ => Ok(()),
        }
    }

    fn write(&self, nonce: &str, out: &mut String) {
        match self {
            Self::SelfOrigin => out.push_str("'self'"),
            Self::None => out.push_str("'none'"),
            Self::Nonce => {
                out.push_str("'nonce-");
                out.push_str(nonce);
                out.push('\'');
            }
            Self::StrictDynamic => out.push_str("'strict-dynamic'"),
            Self::Data => out.push_str("data:"),
            Self::Blob => out.push_str("blob:"),
            Self::Host(host) => out.push_str(host),
            Self::Sha256(hash) => {
                out.push_str("'sha256-");
                out.push_str(hash);
                out.push('\'');
            }
        }
    }
}

/// A Content Security Policy: the sources each directive allows.
///
/// Start from [`ContentSecurityPolicy::strict`] and allow what the application needs on top:
///
/// ```
/// use laravel_rust_security_headers::{ContentSecurityPolicy, Directive, Source};
///
/// let policy = ContentSecurityPolicy::strict()
///     .allow(Directive::ImgSrc, Source::host("https://avatars.example.com"));
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContentSecurityPolicy {
    directives: BTreeMap<Directive, Vec<Source>>,
}

impl ContentSecurityPolicy {
    /// The policy of OWASP's and Google's strict CSP: scripts only with the request's nonce, which may load further
    /// scripts (`'strict-dynamic'`); styles from the own origin or with the nonce; no plugins, no `<base>`, forms
    /// only to the own origin, and no framing at all.
    ///
    /// ```text
    /// default-src 'self'; script-src 'nonce-…' 'strict-dynamic'; style-src 'self' 'nonce-…';
    /// img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none';
    /// form-action 'self'; frame-ancestors 'none'
    /// ```
    #[must_use]
    pub fn strict() -> Self {
        Self::empty()
            .allow(Directive::DefaultSrc, Source::SelfOrigin)
            .allow(Directive::ScriptSrc, Source::Nonce)
            .allow(Directive::ScriptSrc, Source::StrictDynamic)
            .allow(Directive::StyleSrc, Source::SelfOrigin)
            .allow(Directive::StyleSrc, Source::Nonce)
            .allow(Directive::ImgSrc, Source::SelfOrigin)
            .allow(Directive::ImgSrc, Source::Data)
            .allow(Directive::FontSrc, Source::SelfOrigin)
            .allow(Directive::ConnectSrc, Source::SelfOrigin)
            .allow(Directive::ObjectSrc, Source::None)
            .allow(Directive::BaseUri, Source::None)
            .allow(Directive::FormAction, Source::SelfOrigin)
            .allow(Directive::FrameAncestors, Source::None)
    }

    /// A policy without any directive, which allows everything until directives are added.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            directives: BTreeMap::new(),
        }
    }

    /// Allow `source` in `directive`. Allowing anything but [`Source::None`] replaces a `'none'` the directive had,
    /// and allowing [`Source::None`] replaces everything the directive had.
    #[must_use]
    pub fn allow(mut self, directive: Directive, source: Source) -> Self {
        let sources = self.directives.entry(directive).or_default();

        if source == Source::None {
            sources.clear();
        } else {
            sources.retain(|allowed| *allowed != Source::None);
        }
        if !sources.contains(&source) {
            sources.push(source);
        }

        self
    }

    /// The sources `directive` allows, empty when the policy leaves it out.
    #[must_use]
    pub fn sources(&self, directive: Directive) -> &[Source] {
        self.directives.get(&directive).map_or(&[], Vec::as_slice)
    }

    pub(crate) fn check(&self) -> Result<(), String> {
        self.directives.values().flatten().try_for_each(Source::check)
    }

    pub(crate) fn with_sources(&self, directives: &[Directive], sources: &[Source]) -> Self {
        let mut policy = self.clone();
        for directive in directives {
            if policy.directives.contains_key(directive) {
                for source in sources {
                    policy = policy.allow(*directive, source.clone());
                }
            }
        }
        policy
    }

    /// The policy for built files that come from another origin: images and fonts may come from `assets` wherever they
    /// may come from the page's own origin. Scripts and stylesheets need no source, as `vite(..)` gives their tags the
    /// nonce.
    pub(crate) fn with_assets_from(&self, assets: &Source) -> Self {
        let own_files: Vec<Directive> = [Directive::ImgSrc, Directive::FontSrc]
            .into_iter()
            .filter(|directive| self.sources(*directive).contains(&Source::SelfOrigin))
            .collect();

        self.with_sources(&own_files, std::slice::from_ref(assets))
    }

    pub(crate) fn render(&self, nonce: &str) -> String {
        let mut out = String::new();
        for (directive, sources) in &self.directives {
            if !out.is_empty() {
                out.push_str("; ");
            }
            out.push_str(directive.name());
            for source in sources {
                out.push(' ');
                source.write(nonce, &mut out);
            }
        }
        out
    }
}

/// `[scheme "://"] host [":" port] [path]` from CSP Level 3, §2.3.1, without the characters that would end the
/// source or the directive.
fn is_host_source(source: &str) -> bool {
    let rest = match source.split_once("://") {
        Some((scheme, rest)) => {
            let mut letters = scheme.chars();
            let scheme_ok = letters.next().is_some_and(|first| first.is_ascii_alphabetic())
                && letters.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
            if !scheme_ok {
                return false;
            }
            rest
        }
        None => source,
    };

    let (authority, path) = rest.find('/').map_or((rest, ""), |slash| rest.split_at(slash));
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (authority, None),
    };

    let host_ok = host == "*" || {
        let labels = host.strip_prefix("*.").unwrap_or(host);
        !labels.is_empty()
            && labels
                .split('.')
                .all(|label| !label.is_empty() && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'))
    };
    let port_ok = port.is_none_or(|port| port == "*" || (!port.is_empty() && port.chars().all(|c| c.is_ascii_digit())));
    let path_ok = path.chars().all(|c| c.is_ascii_graphic() && !matches!(c, ';' | ','));

    host_ok && port_ok && path_ok
}

fn is_sha256(hash: &str) -> bool {
    match hash.as_bytes().split_last() {
        Some((b'=', digits)) => {
            digits.len() == 43
                && digits
                    .iter()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/'))
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_strict_policy_reads_as_documented() {
        assert_eq!(
            ContentSecurityPolicy::strict().render("abc"),
            "default-src 'self'; script-src 'nonce-abc' 'strict-dynamic'; style-src 'self' 'nonce-abc'; \
             img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; \
             form-action 'self'; frame-ancestors 'none'"
        );
    }

    #[test]
    fn allowing_a_source_replaces_none_and_none_replaces_everything() {
        let policy = ContentSecurityPolicy::strict().allow(Directive::FrameAncestors, Source::SelfOrigin);
        assert_eq!(policy.sources(Directive::FrameAncestors), [Source::SelfOrigin]);

        let policy = policy.allow(Directive::FrameAncestors, Source::None);
        assert_eq!(policy.sources(Directive::FrameAncestors), [Source::None]);
    }

    #[test]
    fn allowing_a_source_twice_lists_it_once() {
        let policy = ContentSecurityPolicy::strict().allow(Directive::ImgSrc, Source::Data);
        assert_eq!(policy.sources(Directive::ImgSrc), [Source::SelfOrigin, Source::Data]);
    }

    #[test]
    fn the_asset_url_gives_its_origin() {
        for (asset_url, origin) in [
            ("https://cdn.example.com", Some("https://cdn.example.com")),
            (
                "https://cdn.example.com:8443/app/v2?x",
                Some("https://cdn.example.com:8443"),
            ),
            ("//cdn.example.com/app", Some("cdn.example.com")),
            ("/assets", None),
            ("", None),
        ] {
            assert_eq!(
                Source::of_assets(asset_url),
                Ok(origin.map(Source::host)),
                "{asset_url}"
            );
        }
        for asset_url in [
            "https://",
            "https://cdn.example.com;script-src",
            "http://[::1]:9000/app",
        ] {
            assert_eq!(Source::of_assets(asset_url), Err(UnnamedOrigin), "{asset_url}");
        }
    }

    #[test]
    fn assets_from_elsewhere_open_only_what_takes_the_own_files() {
        let policy = ContentSecurityPolicy::strict()
            .allow(Directive::FontSrc, Source::None)
            .with_assets_from(&Source::host("https://cdn.example.com"));

        assert!(
            policy
                .sources(Directive::ImgSrc)
                .contains(&Source::host("https://cdn.example.com"))
        );
        assert_eq!(policy.sources(Directive::FontSrc), [Source::None]);
    }

    #[test]
    fn host_sources_follow_the_grammar() {
        for good in [
            "example.com",
            "https://example.com",
            "https://*.example.com",
            "https://example.com:8443",
            "wss://localhost:5173",
            "https://example.com/assets/",
            "*",
            "http://127.0.0.1:*",
        ] {
            assert!(is_host_source(good), "{good}");
        }
        for bad in [
            "",
            "https://",
            "'self'",
            "https://exa mple.com",
            "https://example.com; script-src *",
            "https://example.com,evil.com",
            "https://*example.com",
            "https://example.com:port",
            "1http://example.com",
            "https://example..com",
            // Without a space a `;` or `,` in the path still ends the source list or the policy.
            "https://cdn.example.com/a;script-src",
            "https://example.com/a,b",
        ] {
            assert!(!is_host_source(bad), "{bad}");
        }
    }

    #[test]
    fn hashes_are_44_base64_characters() {
        assert!(is_sha256("47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="));
        assert!(!is_sha256("47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"));
        assert!(!is_sha256("47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSu'="));
    }
}
