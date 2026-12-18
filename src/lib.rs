//! Browser security headers for Laravel for Rust applications.
//!
//! This is a community package. It is not made, maintained or endorsed by Laravel.
//!
//! Early and moving with Laravel for Rust (0.x). A minor version can break your code; every break is listed in the
//! [CHANGELOG] with the steps to upgrade. Security fixes go to the latest minor version: report a vulnerability
//! privately as described in [SECURITY.md].
//!
//! [CHANGELOG]: https://github.com/bastianhenneberg/laravel-rust-security-headers/blob/main/CHANGELOG.md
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
//! The nonce reaches templates as `{{ csp_nonce() }}`, and `vite(..)` writes it on the tags it emits. The sections
//! below set the package up step by step, with the template and the few lines of frontend code a React and Inertia
//! application adds, and then say what each header does.
//!
#![doc = include_str!("../docs/guide.md")]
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
