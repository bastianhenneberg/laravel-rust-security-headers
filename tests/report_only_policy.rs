//! A second, stricter policy that browsers only report on, next to the enforced one.

#![cfg(test)]

mod common;

use content_security_policy::{CspList, PolicyDisposition, PolicySource};
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use laravel_rust_security_headers::{ContentSecurityPolicy, Directive, SecurityHeadersServiceProvider, Source};

/// The policy to try: the strict one without `data:` images.
fn stricter() -> ContentSecurityPolicy {
    ContentSecurityPolicy::strict().allow(Directive::ImgSrc, Source::None)
}

fn trying() -> SecurityHeadersServiceProvider {
    SecurityHeadersServiceProvider::new()
        .report_only_policy(stricter())
        .report_violations()
}

fn create() -> Application {
    common::configure(trying()).create()
}

fn values<'a>(response: &'a TestResponse, name: &str) -> Vec<&'a str> {
    response
        .headers()
        .get_all(name)
        .iter()
        .map(|value| value.to_str().expect("a visible header value"))
        .collect()
}

// The stricter policy only reports: it carries the request's nonce, so it judges the page as the enforced one does,
// and reports where the enforced one reports, but it doesn't upgrade requests, which browsers ignore in it.
#[laravel::test(app = create)]
async fn the_stricter_policy_is_sent_beside_the_enforced_one_and_only_reports(app: Application) {
    let response = app.get("/page").header("x-forwarded-proto", "https").await;

    let nonce = response.text();
    let report = "report-uri https://localhost/api/csp-reports; report-to csp-endpoint";
    let enforced = values(&response, "content-security-policy");
    assert_eq!(enforced.len(), 1);
    assert_eq!(
        enforced[0],
        format!(
            "default-src 'self'; script-src 'nonce-{nonce}' 'strict-dynamic'; style-src 'self' 'nonce-{nonce}'; \
             img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; \
             form-action 'self'; frame-ancestors 'none'; upgrade-insecure-requests; {report}"
        )
    );
    assert_eq!(
        values(&response, "content-security-policy-report-only"),
        [format!(
            "default-src 'self'; script-src 'nonce-{nonce}' 'strict-dynamic'; style-src 'self' 'nonce-{nonce}'; \
             img-src 'none'; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; \
             form-action 'self'; frame-ancestors 'none'; {report}"
        )]
    );
    let trial = CspList::parse(
        values(&response, "content-security-policy-report-only")[0],
        PolicySource::Header,
        PolicyDisposition::Report,
    );
    assert!(trial.is_valid());
}

#[laravel::test(app = common::create)]
async fn without_a_policy_to_try_only_the_enforced_one_is_sent(app: Application) {
    let response = app.get("/page").header("x-forwarded-proto", "https").await;

    assert_eq!(values(&response, "content-security-policy").len(), 1);
    response.assert_header_missing("content-security-policy-report-only");
}

// With `CSP_REPORT_ONLY` both policies only report, and neither upgrades requests.
#[laravel::test]
async fn reporting_only_sends_both_policies_as_reports() {
    let app = common::configure(trying())
        .with_envs([("CSP_REPORT_ONLY", "true")])
        .create();

    let response = app.get("/page").header("x-forwarded-proto", "https").await;

    response.assert_header_missing("content-security-policy");
    let reports = values(&response, "content-security-policy-report-only");
    assert_eq!(reports.len(), 2, "{reports:?}");
    assert!(reports[0].contains("img-src 'self' data:"), "{reports:?}");
    assert!(reports[1].contains("img-src 'none'"), "{reports:?}");
    assert!(
        reports
            .iter()
            .all(|policy| !policy.contains("upgrade-insecure-requests")),
        "{reports:?}"
    );
}

// A route that sends a policy of its own decides alone, also over the policy to try.
#[laravel::test(app = create)]
async fn a_policy_the_response_sets_itself_keeps_the_stricter_one_out(app: Application) {
    let response = app.get("/own-policy").await;

    assert_eq!(
        values(&response, "content-security-policy"),
        ["frame-ancestors https://partner.example"]
    );
    response.assert_header_missing("content-security-policy-report-only");
}

// A route that only tries a policy of its own keeps the enforced one: trying never takes the protection away.
#[laravel::test(app = create)]
async fn a_policy_to_try_of_the_response_keeps_the_enforced_one(app: Application) {
    let response = app.get("/own-trial").await;

    assert_eq!(values(&response, "content-security-policy").len(), 1);
    assert!(values(&response, "content-security-policy")[0].contains("script-src 'nonce-"));
    assert_eq!(
        values(&response, "content-security-policy-report-only"),
        ["script-src 'none'"]
    );
}

#[laravel::test(app = common::create)]
async fn a_policy_to_try_of_the_response_keeps_the_enforced_one_without_one_to_try(app: Application) {
    let response = app.get("/own-trial").await;

    assert_eq!(values(&response, "content-security-policy").len(), 1);
    assert_eq!(
        values(&response, "content-security-policy-report-only"),
        ["script-src 'none'"]
    );
}

async fn boot_error(provider: SecurityHeadersServiceProvider) -> String {
    common::configure(provider)
        .create()
        .boot()
        .await
        .expect_err("booting should fail")
        .to_string()
}

// A policy that reports to no one changes nothing, so it can't be left without the address.
#[laravel::test]
async fn a_policy_to_try_without_reporting_stops_the_application_from_booting() {
    let error = boot_error(SecurityHeadersServiceProvider::new().report_only_policy(stricter())).await;

    assert!(
        error.contains("The report-only Content Security Policy reports to no one: add report_violations()."),
        "{error}"
    );
}

#[laravel::test]
async fn an_invalid_policy_to_try_stops_the_application_from_booting() {
    let error = boot_error(trying().report_only_policy(
        ContentSecurityPolicy::strict().allow(Directive::ImgSrc, Source::host("https://cdn.example.com; script-src *")),
    ))
    .await;

    assert!(
        error.contains("The report-only Content Security Policy is invalid"),
        "{error}"
    );
    assert!(error.contains("isn't a host source"), "{error}");
}

// While Vite's dev server runs, the policy to try lets it in as the enforced one does, so it reports only what the
// stricter policy itself would block.
#[laravel::test]
async fn the_policy_to_try_lets_vites_dev_server_in_too() {
    let app = common::configure_in(&format!("{}/tests/fixtures/vite", env!("CARGO_MANIFEST_DIR")), trying()).create();

    let response = app.get("/page").await;

    let trial = values(&response, "content-security-policy-report-only")[0];
    assert!(trial.contains("img-src http://localhost:5173;"), "{trial}");
    assert!(
        trial.contains("connect-src 'self' http://localhost:5173 ws://localhost:5173;"),
        "{trial}"
    );
}
