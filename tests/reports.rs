//! The address browsers report violations to.

#![cfg(test)]

#[expect(dead_code, reason = "the shared test application; this file takes only part of it")]
mod common;

use laravel::testing::prelude::*;
use laravel_rust_security_headers::SecurityHeadersServiceProvider;

fn create() -> Application {
    common::configure(SecurityHeadersServiceProvider::new().report_violations()).create()
}

const REPORT_URI: &str = r#"{"csp-report": {"document-uri": "http://localhost/reset-password/secret", "effective-directive": "style-src-elem", "blocked-uri": "inline"}}"#;
const REPORTING_API: &str = r#"[{"type": "csp-violation", "url": "http://localhost/login", "body": {"documentURL": "http://localhost/login", "effectiveDirective": "script-src-elem", "blockedURL": "https://evil.example/x.js"}}]"#;

#[laravel::test(app = create)]
async fn the_policy_names_where_to_report(app: Application) {
    let response = app.get("/page").header("x-forwarded-proto", "https").await;

    let policy = response.header("content-security-policy").expect("a policy");
    assert!(
        policy.ends_with("; report-uri https://localhost/csp-reports; report-to csp-endpoint"),
        "{policy}"
    );
    response.assert_header("reporting-endpoints", "csp-endpoint=\"https://localhost/csp-reports\"");
}

// Chromium delivers to `report-to` only over HTTPS and then ignores `report-uri`.
#[laravel::test(app = create)]
async fn over_http_only_report_uri_is_named(app: Application) {
    let response = app.get("/page").await;

    let policy = response.header("content-security-policy").expect("a policy");
    assert!(
        policy.ends_with("; report-uri http://localhost/csp-reports"),
        "{policy}"
    );
    response.assert_header_missing("reporting-endpoints");
}

#[laravel::test(app = create)]
async fn both_report_formats_are_taken(app: Application) {
    app.post("/csp-reports")
        .header("content-type", "application/csp-report")
        .body(REPORT_URI)
        .await
        .assert_no_content();
    app.post("/csp-reports")
        .header("content-type", "application/reports+json")
        .body(REPORTING_API)
        .await
        .assert_no_content();
}

#[laravel::test(app = create)]
async fn another_content_type_is_refused(app: Application) {
    app.post("/csp-reports")
        .header("content-type", "text/plain")
        .body(REPORT_URI)
        .await
        .assert_status(415);
}

#[laravel::test(app = create)]
async fn a_body_that_isnt_json_is_refused(app: Application) {
    app.post("/csp-reports")
        .header("content-type", "application/csp-report")
        .body("not json")
        .await
        .assert_status(400);
}

#[laravel::test(app = create)]
async fn a_large_body_is_refused(app: Application) {
    app.post("/csp-reports")
        .header("content-type", "application/csp-report")
        .body(format!(
            r#"{{"csp-report": {{"blocked-uri": "{}"}}}}"#,
            "a".repeat(20 * 1024)
        ))
        .await
        .assert_status(413);
}

#[laravel::test(app = create)]
async fn many_clients_together_are_throttled_as_well(app: Application) {
    // The limit gives one request back every tenth of a second.
    app.freeze_time();
    let report = |client: usize| {
        app.post("/csp-reports")
            .header("x-forwarded-for", format!("10.0.{}.{}", client / 256, client % 256))
            .header("content-type", "application/csp-report")
            .body(REPORT_URI)
    };
    for client in 0..600 {
        report(client).await.assert_no_content();
    }

    report(600).await.assert_status(429);
}

#[laravel::test(app = create)]
async fn one_client_flooding_leaves_the_limit_for_all_to_the_others(app: Application) {
    app.freeze_time();
    let report = |client: &'static str| {
        app.post("/csp-reports")
            .header("x-forwarded-for", client)
            .header("content-type", "application/csp-report")
            .body(REPORT_URI)
    };

    for sent in 0..700 {
        let expected = if sent < 60 { 204 } else { 429 };
        report("10.0.0.1").await.assert_status(expected);
    }

    // The flood's refused requests never counted towards the limit for all clients together.
    report("10.0.0.2").await.assert_no_content();
}

// One connection usually gets a whole /64, so addresses within one are one client.
#[laravel::test(app = create)]
async fn an_ipv6_client_is_counted_by_its_network(app: Application) {
    app.freeze_time();
    let report = |client: String| {
        app.post("/csp-reports")
            .header("x-forwarded-for", client)
            .header("content-type", "application/csp-report")
            .body(REPORT_URI)
    };

    for host in 1..=60 {
        report(format!("2001:db8:1:1::{host:x}")).await.assert_no_content();
    }

    report("2001:db8:1:1:ffff::1".to_owned()).await.assert_status(429);
    report("2001:db8:1:2::1".to_owned()).await.assert_no_content();
}

#[laravel::test(app = create)]
async fn a_flood_of_reports_is_throttled(app: Application) {
    app.freeze_time();
    for _ in 0..60 {
        app.post("/csp-reports")
            .header("content-type", "application/csp-report")
            .body(REPORT_URI)
            .await
            .assert_no_content();
    }
    app.post("/csp-reports")
        .header("content-type", "application/csp-report")
        .body(REPORT_URI)
        .await
        .assert_status(429);
}

#[laravel::test(app = common::create)]
async fn without_reporting_there_is_no_address_and_no_report_directive(app: Application) {
    let response = app.get("/page").await;

    assert!(
        !response
            .header("content-security-policy")
            .expect("a policy")
            .contains("report-")
    );
    response.assert_header_missing("reporting-endpoints");
    app.post("/csp-reports")
        .header("content-type", "application/csp-report")
        .body(REPORT_URI)
        .await
        .assert_not_found();
}

/// An application whose own frontend uses the session on the `api` routes.
fn with_a_stateful_api() -> Application {
    common::configure(SecurityHeadersServiceProvider::new().report_violations())
        .with_middleware(|middleware, _| {
            middleware.stateful_api();
        })
        .with_routing(|routing, _| {
            routing.api(|route| {
                route.post("/echo", async || "echo");
            });
        })
        .create()
}

// The browser sends the session's cookie along, but no CSRF token, and names no site where a page isn't on HTTPS or
// localhost. The test client calls every request same-origin unless told otherwise.
#[laravel::test(app = with_a_stateful_api)]
async fn a_visitor_with_a_session_may_report_without_a_csrf_token(app: Application) {
    let post = |path: &str| {
        app.post(path)
            .header("cookie", "laravel_session=any")
            .header("sec-fetch-site", "none")
            .header("content-type", "application/csp-report")
            .body(REPORT_URI)
    };

    post("/api/echo").await.assert_forbidden();
    post("/csp-reports").await.assert_no_content();
}
