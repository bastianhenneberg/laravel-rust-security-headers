//! The settings that change from one environment to the next.

use laravel::config::Section;

/// What differs between environments: whether the Content Security Policy only reports, and how long browsers
/// remember to use HTTPS.
///
/// Read from the environment; an application may also change it in `with_config` with
/// `config.section_mut::<SecurityHeadersConfig>()`.
#[derive(Clone, Debug, Section)]
pub struct SecurityHeadersConfig {
    /// `CSP_REPORT_ONLY`: send the policy as `Content-Security-Policy-Report-Only`, so browsers report what it
    /// would block and block nothing. For rolling a policy out; `false` by default.
    #[env("CSP_REPORT_ONLY", default = false)]
    pub csp_report_only: bool,
    /// `HSTS_MAX_AGE`: how many seconds browsers keep to HTTPS after a visit; two years by default. `0` tells
    /// browsers to forget it.
    #[env("HSTS_MAX_AGE", default = 63_072_000)]
    pub hsts_max_age: u64,
    /// `HSTS_INCLUDE_SUBDOMAINS`: whether every subdomain keeps to HTTPS too; `true` by default.
    #[env("HSTS_INCLUDE_SUBDOMAINS", default = true)]
    pub hsts_include_subdomains: bool,
    /// `HSTS_PRELOAD`: ask to be listed in the browsers' preload list; `false` by default. Needs a `max-age` of at
    /// least a year and `includeSubDomains`, or the application doesn't boot.
    #[env("HSTS_PRELOAD", default = false)]
    pub hsts_preload: bool,
}

const ONE_YEAR: u64 = 31_536_000;

impl SecurityHeadersConfig {
    pub(crate) fn check(&self) -> Result<(), String> {
        if self.hsts_preload && (self.hsts_max_age < ONE_YEAR || !self.hsts_include_subdomains) {
            return Err(format!(
                "HSTS_PRELOAD needs HSTS_MAX_AGE of at least {ONE_YEAR} and HSTS_INCLUDE_SUBDOMAINS, as the preload \
                 list requires"
            ));
        }
        Ok(())
    }

    pub(crate) fn strict_transport_security(&self) -> String {
        let mut value = format!("max-age={}", self.hsts_max_age);
        if self.hsts_include_subdomains {
            value.push_str("; includeSubDomains");
        }
        if self.hsts_preload {
            value.push_str("; preload");
        }
        value
    }
}
