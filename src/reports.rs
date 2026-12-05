//! The address browsers send Content Security Policy violation reports to.

use laravel::http::{NoContent, Request};
use serde_json::Value;

/// The most reports one request may log; a browser bundles reports, a flood shouldn't fill the log.
const MOST_REPORTS: usize = 20;
/// The most characters of a reported value that go into the log.
const LONGEST_VALUE: usize = 200;

/// `POST /csp-reports` in the `api` group (`/api/csp-reports` by default): logs each violation a browser reports,
/// as a `tracing` warning with the target `laravel_rust_security_headers::reports`, and answers `204`.
///
/// Takes both report formats: `application/csp-report` from `report-uri` (Firefox, Safari) and
/// `application/reports+json` from the Reporting API's `report-to` (Chromium). A path may hold a secret, like the
/// token of a password reset link, so the log keeps of the page only its first path segment
/// (`https://example.com/reset-password/…`) and of a blocked URL only its origin.
///
/// # Errors
///
/// `415` for another content type, `400` for a body that isn't JSON.
pub async fn store(request: Request) -> laravel::Result<NoContent> {
    let content_type = request.header("content-type").unwrap_or_default();
    let media_type = content_type
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();

    let reports: Vec<Value> = match media_type.as_str() {
        "application/csp-report" => {
            let body: Value = request.json()?;
            vec![body.get("csp-report").cloned().unwrap_or(Value::Null)]
        }
        "application/reports+json" => {
            let body: Vec<Value> = request.json()?;
            body.into_iter()
                .filter(|report| report.get("type").and_then(Value::as_str) == Some("csp-violation"))
                .map(|report| report.get("body").cloned().unwrap_or(Value::Null))
                .collect()
        }
        _ => laravel::abort!(415),
    };

    for report in reports.iter().take(MOST_REPORTS) {
        log(report);
    }

    Ok(NoContent)
}

/// What the log keeps of one report.
#[derive(Debug, PartialEq, Eq)]
struct Violation {
    directive: String,
    blocked: String,
    page: String,
    source: String,
    line: String,
    disposition: String,
}

impl Violation {
    fn read(report: &Value) -> Self {
        let field = |names: &[&str]| {
            let value = names
                .iter()
                .find_map(|name| report.get(*name))
                .map_or_else(String::new, |value| match value {
                    Value::String(text) => text.clone(),
                    other => other.to_string(),
                });
            shortened(&value)
        };

        Self {
            directive: field(&["effectiveDirective", "effective-directive", "violated-directive"]),
            blocked: origin(&field(&["blockedURL", "blocked-uri"])).to_owned(),
            page: first_segment(&field(&["documentURL", "document-uri"])),
            source: first_segment(&field(&["sourceFile", "source-file"])),
            line: field(&["lineNumber", "line-number"]),
            disposition: field(&["disposition"]),
        }
    }
}

fn log(report: &Value) {
    let violation = Violation::read(report);
    tracing::warn!(
        directive = %violation.directive,
        blocked = %violation.blocked,
        page = %violation.page,
        source = %violation.source,
        line = %violation.line,
        disposition = %violation.disposition,
        "Content Security Policy violation",
    );
}

/// `https://example.com` of `https://example.com/a/b?c`; a keyword such as `inline` or `eval` as it is.
fn origin(url: &str) -> &str {
    let Some((_, rest)) = url.split_once("://") else {
        return url.split(['?', '#']).next().unwrap_or_default();
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    &url[..url.len() - rest.len() + authority.len()]
}

/// `https://example.com/reset-password/…` of `https://example.com/reset-password/secret?x`.
fn first_segment(url: &str) -> String {
    if url.is_empty() {
        return String::new();
    }
    let origin = origin(url);
    let path = url[origin.len()..].split(['?', '#']).next().unwrap_or_default();
    let mut segments = path.trim_start_matches('/').splitn(2, '/');
    let first = segments.next().unwrap_or_default();
    let more = segments.next().is_some_and(|rest| !rest.is_empty());

    match (first.is_empty(), more) {
        (true, _) => format!("{origin}/"),
        (false, false) => format!("{origin}/{first}"),
        (false, true) => format!("{origin}/{first}/…"),
    }
}

fn shortened(value: &str) -> String {
    value.chars().take(LONGEST_VALUE).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_blocked_url_keeps_only_its_origin() {
        assert_eq!(
            origin("https://cdn.example.com/a/secret?token=1"),
            "https://cdn.example.com"
        );
        assert_eq!(origin("https://example.com:8443"), "https://example.com:8443");
        assert_eq!(origin("inline"), "inline");
        assert_eq!(origin("data"), "data");
    }

    #[test]
    fn a_page_keeps_only_its_first_path_segment() {
        assert_eq!(
            first_segment("https://example.com/reset-password/secret?email=a"),
            "https://example.com/reset-password/…"
        );
        assert_eq!(
            first_segment("https://example.com/login?next=/x"),
            "https://example.com/login"
        );
        assert_eq!(first_segment("https://example.com/#x"), "https://example.com/");
        assert_eq!(first_segment("https://example.com"), "https://example.com/");
        assert_eq!(first_segment(""), "");
    }

    #[test]
    fn both_report_formats_read_alike() {
        let reporting_api = serde_json::json!({
            "documentURL": "https://example.com/reset-password/secret?email=a",
            "effectiveDirective": "style-src-elem",
            "blockedURL": "inline",
            "sourceFile": "https://example.com/build/assets/app.js",
            "lineNumber": 3,
            "disposition": "enforce",
        });
        let report_uri = serde_json::json!({
            "document-uri": "https://example.com/reset-password/secret?email=a",
            "effective-directive": "style-src-elem",
            "blocked-uri": "inline",
            "source-file": "https://example.com/build/assets/app.js",
            "line-number": 3,
            "disposition": "enforce",
        });
        let expected = Violation {
            directive: "style-src-elem".to_owned(),
            blocked: "inline".to_owned(),
            page: "https://example.com/reset-password/…".to_owned(),
            source: "https://example.com/build/…".to_owned(),
            line: "3".to_owned(),
            disposition: "enforce".to_owned(),
        };

        assert_eq!(Violation::read(&reporting_api), expected);
        assert_eq!(Violation::read(&report_uri), expected);
    }

    #[test]
    fn long_values_are_cut_at_a_character() {
        assert_eq!(shortened(&"ä".repeat(LONGEST_VALUE + 5)).chars().count(), LONGEST_VALUE);
    }
}
