//! Browser security headers for Laravel for Rust applications.
//!
//! Early release: the API may still change before 1.0. Versions follow semver, so a change that breaks your code
//! comes with a new minor version (0.x) and a note in CHANGELOG.md. It is already in use in a real application.
//! Report vulnerabilities privately as described in [SECURITY.md].
//!
//! [SECURITY.md]: https://github.com/bastianhenneberg/laravel-rust-security-headers/blob/main/SECURITY.md
//!
//! One provider sends a strict Content Security Policy with a fresh nonce for every request, for scripts and styles
//! alike and without `'unsafe-inline'`; `Strict-Transport-Security` on HTTPS; `Referrer-Policy`,
//! `Permissions-Policy` and the cross-origin policies; and `Cache-Control: no-store` on the pages of the `web`
//! group.
//!
//! ```
//! use laravel_rust_security_headers::SecurityHeadersServiceProvider;
//!
//! # fn providers(providers: &mut laravel::foundation::Providers) {
//! providers.add(SecurityHeadersServiceProvider::new());
//! # }
//! ```
//!
//! The nonce reaches templates as `{{ csp_nonce() }}`, and `vite(..)` writes it on the tags it emits. See the
//! README for the template and the few lines of frontend code a React and Inertia application adds.

#![warn(missing_docs, missing_debug_implementations)]

mod config;
mod headers;
mod middleware;
mod policy;
mod provider;
pub mod reports;

pub use config::SecurityHeadersConfig;
pub use headers::{
    Allow, CrossOriginOpenerPolicy, CrossOriginResourcePolicy, Feature, PermissionsPolicy, ReferrerPolicy,
};
pub use middleware::{AddSecurityHeaders, NoStore};
pub use policy::{ContentSecurityPolicy, Directive, Source};
pub use provider::SecurityHeadersServiceProvider;

#[doc = include_str!("../docs/readme-examples.md")]
#[cfg(doctest)]
struct ReadmeExamples;
