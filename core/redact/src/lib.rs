//! Scrubbing of secrets and personal data (THREAT_MODEL T-7).
//!
//! One rule set, used everywhere text leaves HOUND's control or is kept as
//! evidence: AI requests, captured HTTP exchanges, and report exports.
#![forbid(unsafe_code)]

use std::sync::OnceLock;

use regex::Regex;

/// Scrubbed text and how many replacements were made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scrubbed {
    pub text: String,
    pub count: u32,
}

struct Rule {
    re: Regex,
    label: &'static str,
    /// Capture group whose text is kept (e.g. the "api_key=" prefix); 0 = replace all.
    keep_group: usize,
}

fn rules() -> &'static [Rule] {
    static R: OnceLock<Vec<Rule>> = OnceLock::new();
    R.get_or_init(|| {
        let r = |p: &str, label, keep_group| Rule {
            re: Regex::new(p).expect("valid redaction regex"),
            label,
            keep_group,
        };
        vec![
            r(
                r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----",
                "private_key",
                0,
            ),
            r(
                r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}",
                "jwt",
                0,
            ),
            r(
                r"(?i)(\bauthorization\s*:\s*)(?:bearer\s+|basic\s+|token\s+)?[A-Za-z0-9._~+/=-]{8,}",
                "auth_header",
                1,
            ),
            // Cookie headers: keep the cookie name, drop the value (flags are
            // kept by egress's own Set-Cookie redaction).
            r(r"(?im)(^[ \t]*cookie\s*:\s*)[^\r\n]+", "cookie", 1),
            r(
                r"(?im)(\bset-cookie\s*:\s*[^=\s;]+=)(?:[^;\r\n«]|«[^»]*»)*",
                "cookie_value",
                1,
            ),
            r(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", "aws_key", 0),
            r(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b", "github_token", 0),
            r(r"\bxox[abprs]-[A-Za-z0-9-]{10,}", "slack_token", 0),
            r(r"\bAIza[0-9A-Za-z_-]{35}\b", "google_api_key", 0),
            r(r"\bsk-[A-Za-z0-9_-]{20,}", "api_key", 0),
            r(
                r#"(?i)(\b(?:api[_-]?key|secret|access[_-]?token|auth[_-]?token|session[_-]?id|password|passwd|pwd)\b["']?\s*[:=]\s*["']?)[^\s"',;&<]{6,}"#,
                "secret",
                1,
            ),
            r(
                r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
                "email",
                0,
            ),
            // Long random-looking tokens (letters AND digits, 32+ chars, no dots).
            r(
                r"\b(?:[A-Za-z]+[0-9]+|[0-9]+[A-Za-z]+)[A-Za-z0-9_+/=-]{30,}",
                "token",
                0,
            ),
        ]
    })
}

/// Replace every secret-looking span with `[REDACTED:<kind>]`.
pub fn scrub(input: &str) -> Scrubbed {
    let mut text = input.to_owned();
    let mut count = 0u32;
    for rule in rules() {
        let mut n = 0;
        text = rule
            .re
            .replace_all(&text, |c: &regex::Captures<'_>| {
                n += 1;
                let keep = if rule.keep_group > 0 {
                    c.get(rule.keep_group).map_or("", |m| m.as_str())
                } else {
                    ""
                };
                format!("{keep}[REDACTED:{}]", rule.label)
            })
            .into_owned();
        count += n;
    }
    Scrubbed { text, count }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Canary secrets: none may survive scrubbing.
    pub const CANARIES: &[&str] = &[
        "abcdefghijklmnop12345",
        "deadbeefcafe",
        "s3cr3tvalue99",
        "AKIAABCDEFGHIJKLMNOP",
        "eyJhbGci",
        "security@acme.com",
        "MIIB",
        "ghp_0123456789abcdefghijklmnopqrstuvwxyzAB",
        "sk-live0123456789abcdefghij",
    ];

    #[test]
    fn redacts_common_secrets() {
        let input = "Authorization: Bearer abcdefghijklmnop12345\n\
                     Cookie: session=deadbeefcafe; other=1\n\
                     api_key = \"s3cr3tvalue99\"\n\
                     AKIAABCDEFGHIJKLMNOP\n\
                     eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnopqrstuv\n\
                     contact: security@acme.com\n\
                     ghp_0123456789abcdefghijklmnopqrstuvwxyzAB sk-live0123456789abcdefghij\n\
                     -----BEGIN RSA PRIVATE KEY-----\nMIIB\n-----END RSA PRIVATE KEY-----";
        let r = scrub(input);
        for leaked in CANARIES {
            assert!(!r.text.contains(leaked), "{leaked} leaked:\n{}", r.text);
        }
        assert!(r.text.contains("Authorization: [REDACTED:auth_header]"));
        assert!(r.text.contains("api_key = \"[REDACTED:secret]"));
        assert!(r.count >= 9);
    }

    #[test]
    fn set_cookie_keeps_name_and_flags() {
        let r = scrub(
            "Set-Cookie: sid=abc123def456; Path=/; HttpOnly\nSet-Cookie: x=«redacted»; Secure",
        );
        assert!(!r.text.contains("abc123def456"));
        assert!(
            r.text
                .contains("Set-Cookie: sid=[REDACTED:cookie_value]; Path=/; HttpOnly"),
            "{}",
            r.text
        );
        assert!(
            r.text
                .contains("Set-Cookie: x=[REDACTED:cookie_value]; Secure"),
            "{}",
            r.text
        );
    }

    #[test]
    fn keeps_policy_text_and_probe_markers_intact() {
        let policy =
            "In scope: *.api.acme.com and https://app.acme.com/login. Max 5 requests per second.\n\
                      Include X-Bug-Bounty: hackername in requests. Probe hnd352670cb67'\"<>";
        let r = scrub(policy);
        assert_eq!(r.text, policy);
        assert_eq!(r.count, 0);
    }
}
