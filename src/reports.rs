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
/// (`https://example.com/reset-password/…`) and of a blocked URL only its origin. A route with the secret in that first
/// segment, such as `/{token}`, would still log it. A report without a violation in it logs nothing.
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
            body.get("csp-report").cloned().into_iter().collect()
        }
        "application/reports+json" => {
            let body: Vec<Value> = request.json()?;
            body.into_iter()
                .filter(|report| report.get("type").and_then(Value::as_str) == Some("csp-violation"))
                .filter_map(|report| report.get("body").cloned())
                .collect()
        }
        _ => laravel::abort!(415),
    };

    let violations = reports.iter().map(Violation::read).filter(Violation::is_told);
    for violation in violations.take(MOST_REPORTS) {
        log(&violation);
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
            names
                .iter()
                .find_map(|name| report.get(*name))
                .map_or_else(String::new, |value| match value {
                    Value::String(text) => text.clone(),
                    Value::Null => String::new(),
                    other => other.to_string(),
                })
        };

        Self {
            directive: loggable(&field(&[
                "effectiveDirective",
                "effective-directive",
                "violated-directive",
            ])),
            blocked: loggable(&origin(&field(&["blockedURL", "blocked-uri"]))),
            page: loggable(&first_segment(&field(&["documentURL", "document-uri"]))),
            source: loggable(&first_segment(&field(&["sourceFile", "source-file"]))),
            line: loggable(&field(&["lineNumber", "line-number"])),
            disposition: loggable(&field(&["disposition"])),
        }
    }

    /// Whether the report says what was violated, what was blocked or where; one that doesn't would only fill the log.
    fn is_told(&self) -> bool {
        !(self.directive.is_empty() && self.blocked.is_empty() && self.page.is_empty())
    }
}

fn log(violation: &Violation) {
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

/// The scheme, the host without a user name and password, and what follows it, of a URL; nothing of a keyword such as
/// `inline`.
fn parts(url: &str) -> Option<(&str, &str, &str)> {
    let (scheme, rest) = url.split_once("://")?;
    let (authority, after) = rest.split_at(rest.find(['/', '?', '#']).unwrap_or(rest.len()));
    let host = authority.rsplit_once('@').map_or(authority, |(_, host)| host);

    Some((scheme, host, after))
}

/// `https://example.com` of `https://user:secret@example.com/a/b?c`; a keyword such as `inline` or `eval` as it is.
fn origin(url: &str) -> String {
    match parts(url) {
        Some((scheme, host, _)) => format!("{scheme}://{host}"),
        None => url.split(['?', '#']).next().unwrap_or_default().to_owned(),
    }
}

/// `https://example.com/reset-password/…` of `https://example.com/reset-password/secret?x`.
fn first_segment(url: &str) -> String {
    if url.is_empty() {
        return String::new();
    }
    let path = parts(url).map_or("", |(_, _, after)| after);
    let path = path.split(['?', '#']).next().unwrap_or_default();
    let mut segments = path.trim_start_matches('/').splitn(2, '/');
    let first = segments.next().unwrap_or_default();
    let more = segments.next().is_some_and(|rest| !rest.is_empty());
    let origin = origin(url);

    match (first.is_empty(), more) {
        (true, _) => format!("{origin}/"),
        (false, false) => format!("{origin}/{first}"),
        (false, true) => format!("{origin}/{first}/…"),
    }
}

/// At most [`LONGEST_VALUE`] characters of `value`, with each control character and each that turns the direction of
/// text replaced by `�`: what a browser reports is the sender's text, and a line break or a right-to-left override in
/// it would forge or hide a line of the log.
fn loggable(value: &str) -> String {
    value
        .chars()
        .take(LONGEST_VALUE)
        .map(|character| {
            if character.is_control() || is_line_break(character) || is_bidi_control(character) {
                char::REPLACEMENT_CHARACTER
            } else {
                character
            }
        })
        .collect()
}

/// The line and paragraph separators, which aren't control characters but end a line where a log viewer follows
/// Unicode.
fn is_line_break(character: char) -> bool {
    matches!(character, '\u{2028}' | '\u{2029}')
}

/// The characters Unicode's bidirectional algorithm (UAX #9) takes as explicit formatting: the marks, embeddings,
/// overrides and isolates.
fn is_bidi_control(character: char) -> bool {
    matches!(character, '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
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
    fn a_report_that_names_no_violation_isnt_told() {
        for empty in [
            Value::Null,
            serde_json::json!({}),
            serde_json::json!("text"),
            serde_json::json!({ "blockedURL": null, "lineNumber": 3 }),
        ] {
            assert!(!Violation::read(&empty).is_told(), "{empty}");
        }
        for report in [
            serde_json::json!({ "blocked-uri": "inline" }),
            serde_json::json!({ "effectiveDirective": "style-src-elem" }),
            serde_json::json!({ "documentURL": "https://example.com/" }),
        ] {
            assert!(Violation::read(&report).is_told(), "{report}");
        }
    }

    #[test]
    fn long_values_are_cut_at_a_character() {
        assert_eq!(loggable(&"ä".repeat(LONGEST_VALUE + 5)).chars().count(), LONGEST_VALUE);
    }

    #[test]
    fn a_long_user_name_and_password_never_reach_the_log() {
        let password = "S".repeat(300);
        let report = serde_json::json!({
            "blockedURL": format!("https://ada:{password}@cdn.example.com/x"),
            "documentURL": format!("https://ada:{password}@example.com/reset-password/tok"),
        });
        let violation = Violation::read(&report);
        assert!(!violation.blocked.contains("SSS"), "{}", violation.blocked);
        assert!(!violation.page.contains("SSS"), "{}", violation.page);
    }

    #[test]
    fn a_long_host_doesnt_push_the_path_into_the_log() {
        let report = serde_json::json!({
            "documentURL": format!("https://{}.example.com/reset-password/secrettoken", "a".repeat(185)),
        });
        let violation = Violation::read(&report);
        assert!(!violation.page.contains("secret"), "{}", violation.page);
    }

    #[test]
    fn a_user_name_and_password_never_reach_the_log() {
        assert_eq!(
            origin("https://ada:secret@cdn.example.com/a?b"),
            "https://cdn.example.com"
        );
        assert_eq!(
            first_segment("https://ada:secret@example.com/reset-password/token"),
            "https://example.com/reset-password/…"
        );
        assert_eq!(origin("https://a@b@example.com"), "https://example.com");
    }

    #[test]
    fn control_and_direction_characters_never_reach_the_log() {
        let report = serde_json::json!({
            "effectiveDirective": "script-src\nWARN forged line",
            "blockedURL": "https://evil.example\u{202E}moc.elpmaxe",
            "lineNumber": "3\r\u{1b}[31m",
            "disposition": "enforce\u{2028}WARN forged\u{2029}",
        });

        let violation = Violation::read(&report);

        assert_eq!(violation.directive, "script-src\u{FFFD}WARN forged line");
        assert_eq!(violation.blocked, "https://evil.example\u{FFFD}moc.elpmaxe");
        assert_eq!(violation.line, "3\u{FFFD}\u{FFFD}[31m");
        assert_eq!(violation.disposition, "enforce\u{FFFD}WARN forged\u{FFFD}");
    }
}
