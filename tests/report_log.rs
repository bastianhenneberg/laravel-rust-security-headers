//! What the report address writes to the log. In a file of its own, as the log's subscriber counts for the whole
//! process.

#![cfg(test)]

#[expect(dead_code, reason = "the shared test application; this file takes only part of it")]
mod common;

use std::fmt::Debug;
use std::sync::Mutex;

use laravel::testing::prelude::*;
use laravel_rust_security_headers::SecurityHeadersServiceProvider;
use serde_json::{Value, json};
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Metadata, Subscriber};

/// The blocked sources of the logged violations, in order.
static LOGGED: Mutex<Vec<String>> = Mutex::new(Vec::new());

struct Log;

impl Subscriber for Log {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        metadata.target() == "laravel_rust_security_headers::reports"
    }

    fn new_span(&self, _: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }

    fn record(&self, _: &Id, _: &Record<'_>) {}

    fn record_follows_from(&self, _: &Id, _: &Id) {}

    fn event(&self, event: &Event<'_>) {
        event.record(&mut Blocked);
    }

    fn enter(&self, _: &Id) {}

    fn exit(&self, _: &Id) {}
}

struct Blocked;

impl Visit for Blocked {
    fn record_debug(&mut self, field: &Field, value: &dyn Debug) {
        if field.name() == "blocked" {
            LOGGED.lock().unwrap().push(format!("{value:?}"));
        }
    }
}

/// What the log says after a browser sent `violations` in one request.
async fn logged(app: &Application, violations: Vec<Value>) -> Vec<String> {
    let reports: Vec<Value> = violations
        .into_iter()
        .map(|body| json!({ "type": "csp-violation", "body": body }))
        .collect();
    LOGGED.lock().unwrap().clear();

    app.post("/csp-reports")
        .header("content-type", "application/reports+json")
        .body(json!(reports).to_string())
        .await
        .assert_no_content();

    LOGGED.lock().unwrap().clone()
}

#[laravel::test]
async fn a_request_logs_its_violations_without_the_empty_ones_and_at_most_twenty() {
    tracing::subscriber::set_global_default(Log).unwrap();
    let app = common::configure(SecurityHeadersServiceProvider::new().report_violations()).create();
    let violation = |number: usize| json!({ "blockedURL": format!("https://{number}.example") });

    assert_eq!(
        logged(&app, vec![json!({}), violation(1), json!({ "lineNumber": 3 })]).await,
        ["https://1.example"]
    );

    let many = logged(&app, (0..25).map(violation).collect()).await;
    assert_eq!(many.len(), 20);
    assert_eq!(many.last().map(String::as_str), Some("https://19.example"));
}
