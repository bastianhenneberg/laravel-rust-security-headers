//! The headers on the responses of an application with the provider.

#![cfg(test)]

mod common;

use std::borrow::Cow;

use content_security_policy::{CheckResult, CspList, Element, InlineCheckType, PolicyDisposition, PolicySource};
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use laravel_rust_security_headers::{
    Allow, ContentSecurityPolicy, CrossOriginOpenerPolicy, CrossOriginResourcePolicy, Directive, Feature,
    PermissionsPolicy, ReferrerPolicy, SecurityHeadersServiceProvider, Source,
};

fn policy_of(response: &TestResponse) -> String {
    response
        .header("content-security-policy")
        .expect("a Content-Security-Policy header")
        .to_owned()
}

/// The nonce in a policy's `script-src`.
fn nonce_of(policy: &str) -> &str {
    let start = policy.find("'nonce-").expect("a nonce in the policy") + "'nonce-".len();
    let end = policy[start..].find('\'').expect("the nonce's closing quote");
    &policy[start..start + end]
}

fn inline(policy: &str, kind: InlineCheckType, nonce: Option<&str>, source: &str) -> CheckResult {
    let list = CspList::parse(policy, PolicySource::Header, PolicyDisposition::Enforce);
    let element = Element {
        nonce: nonce.map(Cow::Borrowed),
    };
    list.should_elements_inline_type_behavior_be_blocked(&element, kind, source)
        .0
}

#[laravel::test(app = common::create)]
async fn every_request_gets_a_fresh_nonce_that_templates_see(app: Application) {
    let first = app.get("/page").await;
    let second = app.get("/page").await;

    let first_policy = policy_of(&first);
    let nonce = nonce_of(&first_policy);
    first.assert_ok().assert_see(nonce);
    assert_eq!(nonce.len(), 48, "192 bits in hex: {nonce}");
    assert!(nonce.bytes().all(|byte| byte.is_ascii_hexdigit()), "{nonce}");
    assert_ne!(nonce, nonce_of(&policy_of(&second)));
    assert_eq!(
        first_policy,
        format!(
            "default-src 'self'; script-src 'nonce-{nonce}' 'strict-dynamic'; style-src 'self' 'nonce-{nonce}'; \
             img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; \
             form-action 'self'; frame-ancestors 'none'"
        )
    );
}

#[laravel::test(app = common::create)]
async fn a_browser_engine_runs_only_what_carries_the_nonce(app: Application) {
    let policy = policy_of(&app.get("/page").await);
    let nonce = nonce_of(&policy);

    let list = CspList::parse(&policy, PolicySource::Header, PolicyDisposition::Enforce);
    assert!(list.is_valid(), "{policy}");
    assert!(!policy.contains("unsafe"), "{policy}");

    assert_eq!(
        inline(&policy, InlineCheckType::Script, Some(nonce), "app()"),
        CheckResult::Allowed
    );
    assert_eq!(
        inline(&policy, InlineCheckType::Script, None, "alert(1)"),
        CheckResult::Blocked
    );
    assert_eq!(
        inline(&policy, InlineCheckType::Script, Some("guessed"), "alert(1)"),
        CheckResult::Blocked
    );
    assert_eq!(
        inline(&policy, InlineCheckType::Style, Some(nonce), "body{}"),
        CheckResult::Allowed
    );
    assert_eq!(
        inline(&policy, InlineCheckType::Style, None, "body{}"),
        CheckResult::Blocked
    );
    assert_eq!(
        inline(&policy, InlineCheckType::StyleAttribute, None, "color:red"),
        CheckResult::Blocked
    );
    assert_eq!(
        inline(&policy, InlineCheckType::ScriptAttribute, None, "alert(1)"),
        CheckResult::Blocked
    );
    assert_eq!(list.is_js_evaluation_allowed("1 + 1").0, CheckResult::Blocked);
}

#[laravel::test]
async fn a_hash_allows_exactly_that_style_element() {
    // `printf '' | openssl dgst -sha256 -binary | base64`: the empty stylesheet.
    let empty = "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=";
    let app = common::configure(
        SecurityHeadersServiceProvider::new()
            .content_security_policy(ContentSecurityPolicy::strict().allow(Directive::StyleSrc, Source::sha256(empty))),
    )
    .create();

    let policy = policy_of(&app.get("/page").await);

    assert!(policy.contains(&format!(
        "style-src 'self' 'nonce-{}' 'sha256-{empty}'",
        nonce_of(&policy)
    )));
    assert_eq!(inline(&policy, InlineCheckType::Style, None, ""), CheckResult::Allowed);
    assert_eq!(
        inline(&policy, InlineCheckType::Style, None, "body{}"),
        CheckResult::Blocked
    );
}

#[laravel::test]
async fn allowed_hosts_join_their_directive() {
    let app = common::configure(
        SecurityHeadersServiceProvider::new().content_security_policy(
            ContentSecurityPolicy::strict()
                .allow(Directive::ImgSrc, Source::host("https://avatars.example.com"))
                .allow(Directive::FrameAncestors, Source::SelfOrigin),
        ),
    )
    .create();

    let response = app.get("/page").await;

    let policy = policy_of(&response);
    assert!(
        policy.contains("img-src 'self' data: https://avatars.example.com;"),
        "{policy}"
    );
    assert!(policy.ends_with("frame-ancestors 'self'"), "{policy}");
    response.assert_header("x-frame-options", "SAMEORIGIN");
}

#[laravel::test]
async fn an_invalid_host_stops_the_application_from_booting() {
    let error = common::boot_error(common::configure(
        SecurityHeadersServiceProvider::new().content_security_policy(
            ContentSecurityPolicy::strict()
                .allow(Directive::ImgSrc, Source::host("https://cdn.example.com; script-src *")),
        ),
    ))
    .await;

    assert!(error.contains("The Content Security Policy is invalid"), "{error}");
    assert!(error.contains("isn't a host source"), "{error}");
}

#[laravel::test]
async fn an_invalid_hash_stops_the_application_from_booting() {
    let error = common::boot_error(common::configure(
        SecurityHeadersServiceProvider::new().content_security_policy(
            ContentSecurityPolicy::strict().allow(Directive::StyleSrc, Source::sha256("not-a-hash")),
        ),
    ))
    .await;

    assert!(error.contains("isn't a base64-encoded SHA-256 hash"), "{error}");
}

#[laravel::test]
async fn report_only_sends_the_policy_under_the_other_name() {
    let app = common::configure(SecurityHeadersServiceProvider::new())
        .with_envs([("CSP_REPORT_ONLY", "true")])
        .create();

    let response = app.get("/page").await;

    response.assert_header_missing("content-security-policy");
    let policy = response
        .header("content-security-policy-report-only")
        .expect("a Content-Security-Policy-Report-Only header");
    response.assert_see(nonce_of(policy));
}

#[laravel::test(app = common::create)]
async fn the_other_headers_carry_the_standards_values(app: Application) {
    app.get("/page")
        .await
        .assert_header("referrer-policy", "strict-origin-when-cross-origin")
        .assert_header("cross-origin-opener-policy", "same-origin")
        .assert_header("cross-origin-resource-policy", "same-origin")
        .assert_header("x-permitted-cross-domain-policies", "none")
        .assert_header("x-frame-options", "DENY")
        .assert_header("x-content-type-options", "nosniff")
        .assert_header_contains(
            "permissions-policy",
            "camera=(), clipboard-read=(), clipboard-write=(self)",
        )
        .assert_header_contains("permissions-policy", "geolocation=()")
        .assert_header_contains("permissions-policy", "microphone=()")
        .assert_header_contains("permissions-policy", "payment=()")
        .assert_header_contains("permissions-policy", "usb=()");
}

#[laravel::test]
async fn each_header_can_be_chosen() {
    let app = common::configure(
        SecurityHeadersServiceProvider::new()
            .referrer_policy(ReferrerPolicy::NoReferrer)
            .permissions_policy(PermissionsPolicy::strict().allow(Feature::Camera, Allow::SelfOrigin))
            .cross_origin_opener_policy(CrossOriginOpenerPolicy::SameOriginAllowPopups)
            .cross_origin_resource_policy(CrossOriginResourcePolicy::SameSite),
    )
    .create();

    app.get("/page")
        .await
        .assert_header("referrer-policy", "no-referrer")
        .assert_header_contains("permissions-policy", "camera=(self)")
        .assert_header("cross-origin-opener-policy", "same-origin-allow-popups")
        .assert_header("cross-origin-resource-policy", "same-site");
}

#[laravel::test(app = common::create)]
async fn a_header_the_response_sets_itself_wins(app: Application) {
    let response = app.get("/own-policy").await;

    response
        .assert_header("content-security-policy", "frame-ancestors https://partner.example")
        .assert_header("referrer-policy", "no-referrer")
        .assert_header("cross-origin-opener-policy", "same-origin");
    assert_eq!(response.headers().get_all("content-security-policy").iter().count(), 1);
}

#[laravel::test(app = common::create)]
async fn not_found_pages_static_files_and_the_api_carry_the_headers_too(app: Application) {
    for path in ["/missing", "/robots.txt", "/api/ping"] {
        let response = app.get(path).await;
        assert!(response.header("content-security-policy").is_some(), "{path}");
        response
            .assert_header("x-frame-options", "DENY")
            .assert_header("cross-origin-opener-policy", "same-origin");
    }
}

#[laravel::test(app = common::create)]
async fn the_frameworks_error_pages_style_themselves_with_the_nonce(app: Application) {
    let response = app.get("/missing").header("accept", "text/html").await;
    let policy = policy_of(&response);
    let nonce = nonce_of(&policy);

    response
        .assert_not_found()
        .assert_see(&format!(r#"<style nonce="{nonce}">"#));
    assert_eq!(
        inline(&policy, InlineCheckType::Style, Some(nonce), "body{margin:0}"),
        CheckResult::Allowed
    );
}

#[laravel::test(app = common::create)]
async fn https_through_a_trusted_proxy_gets_hsts_and_upgrades_requests(app: Application) {
    let response = app.get("/page").header("x-forwarded-proto", "https").await;

    response.assert_header("strict-transport-security", "max-age=63072000; includeSubDomains");
    assert!(policy_of(&response).ends_with("; upgrade-insecure-requests"));
}

#[laravel::test(app = common::create)]
async fn plain_http_gets_no_hsts(app: Application) {
    let response = app.get("/page").await;

    response.assert_header_missing("strict-transport-security");
    assert!(!policy_of(&response).contains("upgrade-insecure-requests"));
}

#[laravel::test(app = common::create)]
async fn a_forged_https_header_from_an_untrusted_client_gets_no_hsts(app: Application) {
    app.get("/page")
        .header("x-forwarded-proto", "https")
        .with_ip([203, 0, 113, 7])
        .await
        .assert_header_missing("strict-transport-security");
}

#[laravel::test]
async fn the_local_environment_gets_no_hsts() {
    let app = common::configure(SecurityHeadersServiceProvider::new())
        .with_envs([("APP_ENV", "local")])
        .create();

    app.get("/page")
        .header("x-forwarded-proto", "https")
        .await
        .assert_header_missing("strict-transport-security");
}

#[laravel::test]
async fn hsts_follows_the_configuration() {
    let app = common::configure(SecurityHeadersServiceProvider::new())
        .with_envs([
            ("HSTS_MAX_AGE", "31536000"),
            ("HSTS_INCLUDE_SUBDOMAINS", "true"),
            ("HSTS_PRELOAD", "true"),
        ])
        .create();

    app.get("/page")
        .header("x-forwarded-proto", "https")
        .await
        .assert_header(
            "strict-transport-security",
            "max-age=31536000; includeSubDomains; preload",
        );

    let app = common::configure(SecurityHeadersServiceProvider::new())
        .with_envs([("HSTS_INCLUDE_SUBDOMAINS", "false")])
        .create();

    app.get("/page")
        .header("x-forwarded-proto", "https")
        .await
        .assert_header("strict-transport-security", "max-age=63072000");
}

#[laravel::test]
async fn preload_without_its_requirements_stops_the_application_from_booting() {
    let error = common::boot_error(
        common::configure(SecurityHeadersServiceProvider::new())
            .with_envs([("HSTS_MAX_AGE", "86400"), ("HSTS_PRELOAD", "true")]),
    )
    .await;

    assert!(error.contains("HSTS_PRELOAD needs"), "{error}");
}

#[laravel::test]
async fn vites_dev_server_may_connect_while_it_runs() {
    let app = common::configure_in(
        &format!("{}/tests/fixtures/vite", env!("CARGO_MANIFEST_DIR")),
        SecurityHeadersServiceProvider::new(),
    )
    .create();

    let policy = policy_of(&app.get("/page").await);

    assert!(
        policy.contains("img-src 'self' data: http://localhost:5173;"),
        "{policy}"
    );
    assert!(policy.contains("font-src 'self' http://localhost:5173;"), "{policy}");
    assert!(
        policy.contains("connect-src 'self' http://localhost:5173 ws://localhost:5173;"),
        "{policy}"
    );
    assert!(
        policy.contains("script-src 'nonce-"),
        "scripts stay with the nonce alone: {policy}"
    );
}

#[laravel::test]
async fn images_and_fonts_may_come_from_the_asset_url() {
    let with = |envs: &'static [(&'static str, &'static str)]| {
        common::configure(SecurityHeadersServiceProvider::new())
            .with_envs(envs.iter().copied())
            .create()
    };

    let elsewhere = policy_of(&with(&[("ASSET_URL", "https://cdn.example.com/app")]).get("/page").await);
    assert!(
        elsewhere.contains("img-src 'self' data: https://cdn.example.com; font-src 'self' https://cdn.example.com;"),
        "{elsewhere}"
    );
    assert_eq!(elsewhere.matches("cdn.example.com").count(), 2, "{elsewhere}");

    let own = policy_of(&with(&[]).get("/page").await);
    assert!(own.contains("img-src 'self' data:; font-src 'self';"), "{own}");
}

#[laravel::test]
async fn without_debug_mode_the_hot_file_is_ignored() {
    let app = common::configure_in(
        &format!("{}/tests/fixtures/vite", env!("CARGO_MANIFEST_DIR")),
        SecurityHeadersServiceProvider::new(),
    )
    .with_envs([("APP_DEBUG", "false")])
    .create();

    assert!(!policy_of(&app.get("/page").await).contains("localhost:5173"));
}

#[laravel::test(app = common::create)]
async fn pages_of_the_web_group_are_not_stored(app: Application) {
    app.get("/page").await.assert_header("cache-control", "no-store");
    app.get("/cached")
        .await
        .assert_header("cache-control", "private, max-age=60");
    app.get("/api/ping").await.assert_header_missing("cache-control");
}
