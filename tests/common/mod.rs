//! The test application: the provider, a trusted proxy on 127.0.0.1, and a few routes.

// Helpers outside `#[test]` count as test code for clippy only inside `cfg(test)`, where they may `expect`.
#![cfg(test)]

use laravel::foundation::ApplicationBuilder;
use laravel::testing::prelude::*;
use laravel::view;
use laravel_rust_security_headers::SecurityHeadersServiceProvider;

pub fn app_dir() -> String {
    format!("{}/tests/fixtures/app", env!("CARGO_MANIFEST_DIR"))
}

pub fn configure(provider: SecurityHeadersServiceProvider) -> ApplicationBuilder {
    configure_in(&app_dir(), provider)
}

pub fn configure_in(base_path: &str, provider: SecurityHeadersServiceProvider) -> ApplicationBuilder {
    Application::configure()
        .for_testing(base_path)
        .with_providers(move |providers| {
            providers.add(provider.clone());
        })
        .with_middleware(|middleware, _| {
            middleware.trust_proxies(["127.0.0.1"]);
        })
        .with_routing(|routing, _| {
            routing.web(|route| {
                route.get("/page", async || view::csp_nonce().unwrap_or_default());
                route.get("/cached", async || {
                    "avatar".with_header("cache-control", "private, max-age=60")
                });
                route.get("/own-trial", async || {
                    "trial".with_header("content-security-policy-report-only", "script-src 'none'")
                });
                route.get("/own-policy", async || {
                    "widget".with_headers([
                        ("content-security-policy", "frame-ancestors https://partner.example"),
                        ("referrer-policy", "no-referrer"),
                    ])
                });
            });
            routing.api(|route| {
                route.get("/api/ping", async || "pong");
            });
        })
}

pub fn create() -> Application {
    configure(SecurityHeadersServiceProvider::new()).create()
}

/// Why the application built by `builder` fails to boot.
pub async fn boot_error(builder: ApplicationBuilder) -> String {
    builder
        .create()
        .boot()
        .await
        .expect_err("booting should fail")
        .to_string()
}
