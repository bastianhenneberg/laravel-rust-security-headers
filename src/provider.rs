//! The service provider: the one place an application chooses its headers.

use laravel::config::{Config, Env};
use laravel::container::{Container, Registrar};
use laravel::foundation::ServiceProvider;
use laravel::http::middleware::{LimitBody, Throttle};

use crate::config::SecurityHeadersConfig;
use crate::headers::{CrossOriginOpenerPolicy, CrossOriginResourcePolicy, PermissionsPolicy, ReferrerPolicy};
use crate::middleware::{AddSecurityHeaders, NoStore, Settings};
use crate::policy::{ContentSecurityPolicy, Source};
use crate::reports;

/// The largest report body the report address reads. A browser's report is about a kilobyte.
const LARGEST_REPORT: usize = 16 * 1024;

/// The requests a minute the report address takes from one client.
const REPORTS_PER_CLIENT: u32 = 60;

/// The requests a minute the report address takes from all clients together, so that many of them can't fill the log:
/// a request logs several violations. A client's requests over its own limit don't count here.
const REPORTS_IN_ALL: u32 = 600;

/// Adds the security headers to every response and `no-store` to the `web` group's.
///
/// ```
/// use laravel_rust_security_headers::{ContentSecurityPolicy, Directive, SecurityHeadersServiceProvider, Source};
///
/// let provider = SecurityHeadersServiceProvider::new()
///     .content_security_policy(
///         ContentSecurityPolicy::strict().allow(Directive::ImgSrc, Source::host("https://avatars.example.com")),
///     )
///     .report_violations();
/// ```
///
/// Without changes it sends [`ContentSecurityPolicy::strict`], [`ReferrerPolicy::StrictOriginWhenCrossOrigin`],
/// [`PermissionsPolicy::strict`], `Cross-Origin-Opener-Policy: same-origin`,
/// `Cross-Origin-Resource-Policy: same-origin`, `X-Permitted-Cross-Domain-Policies: none`, an `X-Frame-Options`
/// that matches `frame-ancestors`, and `Strict-Transport-Security` on HTTPS outside the `local` environment.
#[derive(Clone, Debug)]
pub struct SecurityHeadersServiceProvider {
    content_security_policy: ContentSecurityPolicy,
    referrer_policy: ReferrerPolicy,
    permissions_policy: PermissionsPolicy,
    cross_origin_opener_policy: CrossOriginOpenerPolicy,
    cross_origin_resource_policy: CrossOriginResourcePolicy,
    report_violations: bool,
    report_only_policy: Option<ContentSecurityPolicy>,
}

impl Default for SecurityHeadersServiceProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl SecurityHeadersServiceProvider {
    /// The provider with the strict defaults.
    #[must_use]
    pub fn new() -> Self {
        Self {
            content_security_policy: ContentSecurityPolicy::strict(),
            referrer_policy: ReferrerPolicy::default(),
            permissions_policy: PermissionsPolicy::strict(),
            cross_origin_opener_policy: CrossOriginOpenerPolicy::default(),
            cross_origin_resource_policy: CrossOriginResourcePolicy::default(),
            report_violations: false,
            report_only_policy: None,
        }
    }

    /// Send `policy` as the Content Security Policy.
    #[must_use]
    pub fn content_security_policy(mut self, policy: ContentSecurityPolicy) -> Self {
        self.content_security_policy = policy;
        self
    }

    /// Also send `policy` as `Content-Security-Policy-Report-Only`, next to the enforced one: browsers report what it
    /// would block and block nothing, so a stricter policy can be tried before it is enforced (CSP Level 3, §3.2). It
    /// carries the request's nonce like the enforced one, but no `upgrade-insecure-requests`, which browsers ignore
    /// in a policy that only reports.
    ///
    /// ```
    /// use laravel_rust_security_headers::{ContentSecurityPolicy, Directive, SecurityHeadersServiceProvider, Source};
    ///
    /// let provider = SecurityHeadersServiceProvider::new()
    ///     .report_only_policy(
    ///         ContentSecurityPolicy::strict()
    ///             .allow(Directive::ImgSrc, Source::None)
    ///             .allow(Directive::ImgSrc, Source::SelfOrigin),
    ///     )
    ///     .report_violations();
    /// ```
    ///
    /// A policy that reports to no one changes nothing, so the application doesn't boot without
    /// [`report_violations`](Self::report_violations). With `CSP_REPORT_ONLY=true` both policies only report.
    #[must_use]
    pub fn report_only_policy(mut self, policy: ContentSecurityPolicy) -> Self {
        self.report_only_policy = Some(policy);
        self
    }

    /// Send `policy` as the `Referrer-Policy`.
    #[must_use]
    pub fn referrer_policy(mut self, policy: ReferrerPolicy) -> Self {
        self.referrer_policy = policy;
        self
    }

    /// Send `policy` as the `Permissions-Policy`.
    #[must_use]
    pub fn permissions_policy(mut self, policy: PermissionsPolicy) -> Self {
        self.permissions_policy = policy;
        self
    }

    /// Send `policy` as the `Cross-Origin-Opener-Policy`.
    #[must_use]
    pub fn cross_origin_opener_policy(mut self, policy: CrossOriginOpenerPolicy) -> Self {
        self.cross_origin_opener_policy = policy;
        self
    }

    /// Send `policy` as the `Cross-Origin-Resource-Policy`.
    #[must_use]
    pub fn cross_origin_resource_policy(mut self, policy: CrossOriginResourcePolicy) -> Self {
        self.cross_origin_resource_policy = policy;
        self
    }

    /// Have browsers report every violation of the Content Security Policy to `POST /csp-reports`, which logs it
    /// (see [`reports::store`]). The address runs in no middleware group, so it needs no session and no CSRF token. It
    /// takes at most 16 KB per report, 60 reports a minute per client, an IPv6 client counted by its /64, and 600 a
    /// minute from all clients together.
    /// Whoever sends 600 a minute keeps genuine reports out for that minute: the log hints at what is blocked, it
    /// doesn't record all of it.
    #[must_use]
    pub fn report_violations(mut self) -> Self {
        self.report_violations = true;
        self
    }
}

impl SecurityHeadersServiceProvider {
    fn check(&self, config: &SecurityHeadersConfig) -> laravel::Result<()> {
        config.check().map_err(laravel::Error::msg)?;
        self.content_security_policy
            .check()
            .map_err(|problem| laravel::Error::msg(format!("The Content Security Policy is invalid: {problem}")))?;
        let Some(policy) = &self.report_only_policy else {
            return Ok(());
        };
        if !self.report_violations {
            return Err(laravel::Error::msg(
                "The report-only Content Security Policy reports to no one: add report_violations().",
            ));
        }
        policy.check().map_err(|problem| {
            laravel::Error::msg(format!("The report-only Content Security Policy is invalid: {problem}"))
        })
    }
}

impl ServiceProvider for SecurityHeadersServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        let config = app.config();
        let headers = AddSecurityHeaders::new(Settings {
            policy: &self.content_security_policy,
            report_only_policy: self.report_only_policy.as_ref(),
            config: config.section::<SecurityHeadersConfig>(),
            report_violations: self.report_violations,
            referrer_policy: self.referrer_policy,
            permissions_policy: &self.permissions_policy,
            cross_origin_opener_policy: self.cross_origin_opener_policy,
            cross_origin_resource_policy: self.cross_origin_resource_policy,
            is_local: config.app.env.is_local(),
            asset_url: config.app.asset_url.as_deref(),
            vite_hot_file: config.app.debug.then(|| config.app.public_path("hot")),
        });

        app.middleware().append(headers).web(|web| {
            web.append(NoStore);
        });

        if self.report_violations {
            // Outside the groups: a browser sends the session's cookie along but no CSRF token, which
            // `stateful_api()` on the `api` group would refuse.
            app.routing().routes(|route| {
                route
                    .post("/csp-reports", reports::store)
                    .middleware(LimitBody::bytes(LARGEST_REPORT))
                    .middleware(Throttle::per_minute(REPORTS_PER_CLIENT).bucket("csp-reports"))
                    .middleware(Throttle::per_minute(REPORTS_IN_ALL).bucket("csp-reports-all").global());
            });
        }
    }

    fn boot(&self, app: &Container) -> impl Future<Output = laravel::Result<()>> + Send {
        let config = app.config().section::<SecurityHeadersConfig>();
        if let Some(warning) = config.warning(app.config().app.env.is_production()) {
            tracing::warn!("{warning}");
        }
        let asset_url = app.config().app.asset_url.as_deref().unwrap_or_default();
        if Source::of_assets(asset_url).is_err() {
            tracing::warn!(
                "A Content Security Policy can't name the origin of ASSET_URL. Unless yours allows images and fonts \
                 from everywhere, browsers block those from there, or only report them with CSP_REPORT_ONLY=true. Use \
                 a host name, as in https://cdn.example.com."
            );
        }

        std::future::ready(self.check(config))
    }
}
