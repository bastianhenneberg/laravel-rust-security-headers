//! What the provider warns about when the application boots. In a file of its own, as the log's subscriber counts for
//! the whole process.

#![cfg(test)]

#[expect(dead_code, reason = "the shared test application; this file takes only part of it")]
mod common;

use std::fmt::Debug;
use std::sync::Mutex;

use laravel_rust_security_headers::SecurityHeadersServiceProvider;
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Metadata, Subscriber};

static WARNED: Mutex<Vec<String>> = Mutex::new(Vec::new());

struct Log;

impl Subscriber for Log {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        metadata.target() == "laravel_rust_security_headers::provider"
    }

    fn new_span(&self, _: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }

    fn record(&self, _: &Id, _: &Record<'_>) {}

    fn record_follows_from(&self, _: &Id, _: &Id) {}

    fn event(&self, event: &Event<'_>) {
        event.record(&mut Message);
    }

    fn enter(&self, _: &Id) {}

    fn exit(&self, _: &Id) {}
}

struct Message;

impl Visit for Message {
    fn record_debug(&mut self, field: &Field, value: &dyn Debug) {
        if field.name() == "message" {
            WARNED.lock().unwrap().push(format!("{value:?}"));
        }
    }
}

/// What the log says after an application with this `ASSET_URL` booted.
async fn warned(asset_url: &str) -> Vec<String> {
    WARNED.lock().unwrap().clear();
    common::configure(SecurityHeadersServiceProvider::new())
        .with_env("ASSET_URL", asset_url)
        .create()
        .boot()
        .await
        .unwrap();

    WARNED.lock().unwrap().clone()
}

#[laravel::test]
async fn an_asset_url_no_policy_can_name_is_warned_about() {
    tracing::subscriber::set_global_default(Log).unwrap();

    let warnings = warned("http://anna:secret@[::1]:9000/app").await;
    assert_eq!(warnings.len(), 1);
    assert!(warnings[0].contains("ASSET_URL"), "{warnings:?}");
    assert!(!warnings[0].contains("secret"), "{warnings:?}");

    for asset_url in ["https://cdn.example.com/app", "/assets"] {
        assert_eq!(warned(asset_url).await, Vec::<String>::new(), "{asset_url}");
    }
}
