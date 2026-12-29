//! The two middleware the provider adds: the headers on every response, and `no-store` on the `web` group's.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use laravel::http::header::HeaderName;
use laravel::http::{HeaderMap, HeaderValue, Middleware, Next, Request, Response, header};
use laravel::view;

use crate::config::SecurityHeadersConfig;
use crate::headers::{CrossOriginOpenerPolicy, CrossOriginResourcePolicy, PermissionsPolicy, ReferrerPolicy};
use crate::policy::{ContentSecurityPolicy, Directive, Source};
use crate::reports;

/// The name `report-to` points at, defined in the `Reporting-Endpoints` header.
const REPORT_GROUP: &str = "csp-endpoint";

/// Adds the security headers to every response, and gives every request a fresh nonce that `csp_nonce()` returns
/// in templates and that `vite(..)` writes on the tags it emits.
///
/// The [`SecurityHeadersServiceProvider`](crate::SecurityHeadersServiceProvider) appends it to the global
/// middleware, so error pages and files from `public/` carry the headers too. A header the response already has
/// wins, as with the framework's own `SecurityHeaders`. To take it out: `middleware.remove::<AddSecurityHeaders>()`.
#[derive(Clone, Debug)]
pub struct AddSecurityHeaders {
    headers: Arc<Headers>,
}

#[derive(Debug)]
struct Headers {
    policy: ContentSecurityPolicy,
    report_only_policy: Option<ContentSecurityPolicy>,
    report_only: bool,
    report_violations: bool,
    strict_transport_security: Option<String>,
    referrer_policy: ReferrerPolicy,
    permissions_policy: String,
    cross_origin_opener_policy: CrossOriginOpenerPolicy,
    cross_origin_resource_policy: CrossOriginResourcePolicy,
    frame_options: Option<&'static str>,
    vite_hot_file: Option<PathBuf>,
}

pub(crate) struct Settings<'a> {
    pub policy: &'a ContentSecurityPolicy,
    pub report_only_policy: Option<&'a ContentSecurityPolicy>,
    pub config: &'a SecurityHeadersConfig,
    pub report_violations: bool,
    pub referrer_policy: ReferrerPolicy,
    pub permissions_policy: &'a PermissionsPolicy,
    pub cross_origin_opener_policy: CrossOriginOpenerPolicy,
    pub cross_origin_resource_policy: CrossOriginResourcePolicy,
    pub is_local: bool,
    pub asset_url: Option<&'a str>,
    pub vite_hot_file: Option<PathBuf>,
}

impl AddSecurityHeaders {
    pub(crate) fn new(settings: Settings<'_>) -> Self {
        let frame_options = match settings.policy.sources(Directive::FrameAncestors) {
            [Source::None] => Some("DENY"),
            [Source::SelfOrigin] => Some("SAMEORIGIN"),
            _ => None,
        };

        // The provider warns about an origin no policy can name.
        let assets = settings.asset_url.and_then(|url| Source::of_assets(url).ok().flatten());
        let with_assets = |policy: &ContentSecurityPolicy| match &assets {
            Some(assets) => policy.with_assets_from(assets),
            None => policy.clone(),
        };

        Self {
            headers: Arc::new(Headers {
                policy: with_assets(settings.policy),
                report_only_policy: settings.report_only_policy.map(with_assets),
                report_only: settings.config.csp_report_only,
                report_violations: settings.report_violations,
                strict_transport_security: (!settings.is_local).then(|| settings.config.strict_transport_security()),
                referrer_policy: settings.referrer_policy,
                permissions_policy: settings.permissions_policy.value(),
                cross_origin_opener_policy: settings.cross_origin_opener_policy,
                cross_origin_resource_policy: settings.cross_origin_resource_policy,
                frame_options,
                vite_hot_file: settings.vite_hot_file,
            }),
        }
    }
}

impl Middleware for AddSecurityHeaders {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let headers = &self.headers;
        let nonce = fresh_nonce()?;
        view::use_csp_nonce(&nonce);

        let is_secure = request.is_secure();
        let vite_origin = match &headers.vite_hot_file {
            Some(hot_file) => vite_origin(hot_file).await,
            None => None,
        };
        let report_url = if headers.report_violations {
            Some(laravel::url::route(reports::store, ())?)
        } else {
            None
        };

        let mut response = next.run(request).await;
        let rendered = Rendered {
            nonce: &nonce,
            is_secure,
            vite_origin: vite_origin.as_deref(),
            report_url: report_url.as_deref(),
        };
        headers.set_policies(response.headers_mut(), &rendered)?;
        headers.set_others(response.headers_mut(), is_secure, report_url.as_deref())?;

        Ok(response)
    }
}

impl Headers {
    /// The Content Security Policy, and the one to try beside it. A response with a policy of its own decides alone;
    /// one with only a policy that reports of its own still gets the enforced one, so trying something on a route
    /// never takes the protection away.
    fn set_policies(&self, response_headers: &mut HeaderMap, rendered: &Rendered<'_>) -> laravel::Result<()> {
        if response_headers.contains_key(header::CONTENT_SECURITY_POLICY) {
            return Ok(());
        }
        let reports_of_its_own = response_headers.contains_key(header::CONTENT_SECURITY_POLICY_REPORT_ONLY);

        if !self.report_only {
            response_headers.insert(
                header::CONTENT_SECURITY_POLICY,
                HeaderValue::try_from(rendered.policy(&self.policy, true))?,
            );
        }
        if reports_of_its_own {
            return Ok(());
        }
        if self.report_only {
            response_headers.append(
                header::CONTENT_SECURITY_POLICY_REPORT_ONLY,
                HeaderValue::try_from(rendered.policy(&self.policy, false))?,
            );
        }
        if let Some(policy) = &self.report_only_policy {
            response_headers.append(
                header::CONTENT_SECURITY_POLICY_REPORT_ONLY,
                HeaderValue::try_from(rendered.policy(policy, false))?,
            );
        }

        Ok(())
    }

    /// Every header besides the policies, each unless the response has its own.
    fn set_others(
        &self,
        response_headers: &mut HeaderMap,
        is_secure: bool,
        report_url: Option<&str>,
    ) -> laravel::Result<()> {
        if is_secure && let Some(url) = report_url {
            keep_or_set(
                response_headers,
                HeaderName::from_static("reporting-endpoints"),
                &format!("{REPORT_GROUP}=\"{url}\""),
            )?;
        }
        if is_secure && let Some(value) = &self.strict_transport_security {
            keep_or_set(response_headers, header::STRICT_TRANSPORT_SECURITY, value)?;
        }
        keep_or_set(response_headers, header::REFERRER_POLICY, self.referrer_policy.value())?;
        keep_or_set(
            response_headers,
            HeaderName::from_static("permissions-policy"),
            &self.permissions_policy,
        )?;
        keep_or_set(
            response_headers,
            HeaderName::from_static("cross-origin-opener-policy"),
            self.cross_origin_opener_policy.value(),
        )?;
        keep_or_set(
            response_headers,
            HeaderName::from_static("cross-origin-resource-policy"),
            self.cross_origin_resource_policy.value(),
        )?;
        keep_or_set(
            response_headers,
            HeaderName::from_static("x-permitted-cross-domain-policies"),
            "none",
        )?;
        if let Some(frame_options) = self.frame_options {
            keep_or_set(response_headers, header::X_FRAME_OPTIONS, frame_options)?;
        }

        Ok(())
    }
}

/// What a policy is written with for one request.
struct Rendered<'a> {
    nonce: &'a str,
    is_secure: bool,
    vite_origin: Option<&'a str>,
    report_url: Option<&'a str>,
}

impl Rendered<'_> {
    /// `policy` as its header's value. Only an `enforced` one upgrades insecure requests: browsers ignore
    /// `upgrade-insecure-requests` in a policy that only reports, and warn about it.
    fn policy(&self, policy: &ContentSecurityPolicy, enforced: bool) -> String {
        let mut value = match self.vite_origin {
            Some(origin) => policy
                .with_sources(
                    &[Directive::ImgSrc, Directive::FontSrc, Directive::ConnectSrc],
                    &[Source::host(origin)],
                )
                .with_sources(&[Directive::ConnectSrc], &[Source::host(websocket_origin(origin))])
                .render(self.nonce),
            None => policy.render(self.nonce),
        };
        if self.is_secure && enforced {
            value.push_str("; upgrade-insecure-requests");
        }
        if let Some(url) = self.report_url {
            value.push_str("; report-uri ");
            value.push_str(url);
            // Chromium delivers to `report-to` only over HTTPS and then ignores `report-uri`: over HTTP it would
            // report nothing.
            if self.is_secure {
                value.push_str("; report-to ");
                value.push_str(REPORT_GROUP);
            }
        }
        value
    }
}

/// The origin of Vite's dev server, from the hot file it writes while it runs. Only looked for in debug mode.
async fn vite_origin(hot_file: &Path) -> Option<String> {
    let origin = tokio::fs::read_to_string(hot_file).await.ok()?;
    let origin = origin.trim().trim_end_matches('/');

    Source::host(origin).check().is_ok().then(|| origin.to_owned())
}

fn websocket_origin(origin: &str) -> String {
    match origin.split_once("://") {
        Some(("https", rest)) => format!("wss://{rest}"),
        Some((_, rest)) => format!("ws://{rest}"),
        None => origin.to_owned(),
    }
}

fn keep_or_set(headers: &mut HeaderMap, name: HeaderName, value: &str) -> laravel::Result<()> {
    if !headers.contains_key(&name) {
        headers.insert(name, HeaderValue::try_from(value)?);
    }
    Ok(())
}

/// Sends `Cache-Control: no-store` on every response of the `web` group that doesn't say otherwise.
///
/// Neither the browser nor a proxy then keeps a copy of a page with personal data or a secret shown once (OWASP
/// ASVS 14.3.2). A response with its own `Cache-Control`, like an avatar's, keeps it.
///
/// The [`SecurityHeadersServiceProvider`](crate::SecurityHeadersServiceProvider) appends it to the `web` group. To
/// take it out: `web.remove::<NoStore>()`.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoStore;

impl Middleware for NoStore {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let mut response = next.run(request).await;
        keep_or_set(response.headers_mut(), header::CACHE_CONTROL, "no-store")?;

        Ok(response)
    }
}

/// A nonce of 192 bits from the system's random source, in hex; CSP Level 3 asks for 128 at least. A system without
/// randomness fails the request instead of ending it in a panic.
fn fresh_nonce() -> Result<String, getrandom::Error> {
    let mut bytes = [0; 24];
    getrandom::fill(&mut bytes)?;

    Ok(hex::encode(bytes))
}
