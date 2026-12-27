//! The settings that change from one environment to the next.

use laravel::config::Section;

/// What differs between environments: whether the Content Security Policy only reports, and how long browsers
/// remember to use HTTPS.
///
/// Read from the environment; an application may also change it in `with_config` with
/// `config.section_mut::<SecurityHeadersConfig>()`.
#[derive(Clone, Debug, Section)]
#[non_exhaustive]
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

    /// What to warn about at boot: `CSP_REPORT_ONLY` in production, where the policy then protects nothing.
    pub(crate) fn warning(&self, is_production: bool) -> Option<&'static str> {
        (self.csp_report_only && is_production).then_some(
            "CSP_REPORT_ONLY=true in production: the Content Security Policy only reports and blocks nothing. Set it \
             to false once the reports are clean.",
        )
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

#[cfg(test)]
mod tests {
    use super::*;

    fn reporting_only(csp_report_only: bool) -> SecurityHeadersConfig {
        SecurityHeadersConfig {
            csp_report_only,
            hsts_max_age: ONE_YEAR,
            hsts_include_subdomains: true,
            hsts_preload: false,
        }
    }

    #[test]
    fn a_policy_that_only_reports_is_warned_about_in_production_only() {
        assert!(
            reporting_only(true)
                .warning(true)
                .is_some_and(|warning| warning.contains("CSP_REPORT_ONLY"))
        );
        assert_eq!(reporting_only(true).warning(false), None);
        assert_eq!(reporting_only(false).warning(true), None);
    }
}
