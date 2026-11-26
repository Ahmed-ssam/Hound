//! AI report drafting (Auto mode): turn an already-verified finding into a
//! submission-style write-up. Pure helpers only — building the prompt and
//! validating the answer. The model call happens in the shell through the AI
//! router (redaction, budget, logging); no raw response bodies are sent, only
//! HOUND's own structured finding and the request summaries.
//!
//! Grounding: the draft is kept only if it is plain text, within a length
//! bound, and mentions the finding's target host — so the model writes about
//! the finding it was given, not something it invented. The draft is advisory:
//! it never changes a finding's state, severity or verification.

pub const PROMPT_VERSION: &str = "report-draft-v1";
const MAX_DRAFT_CHARS: usize = 2400;

pub const SYSTEM_PROMPT: &str = "You are a bug bounty researcher writing a clear, honest vulnerability report for a triage team.\n\
You are given one finding that an automated tool already confirmed on captured evidence: its type, the exact target, a short technical description, the impact, and the request(s) that were made.\n\
Write a concise submission with these sections, as plain text (no markdown headers, no preamble):\n\
Summary: one or two sentences.\n\
Steps to reproduce: a short numbered list using only the request(s) given.\n\
Impact: who is affected and how, realistically.\n\
Remediation: the concrete fix.\n\
Rules: use only the facts given; do not invent URLs, parameters, payloads or results; do not claim you ran anything beyond the request(s) shown; do not overstate severity. If the evidence is weak, say what still needs manual confirmation. Keep it under 300 words. Output only the report itself, starting with the word Summary.";

/// The non-sensitive facts handed to the model for one finding.
pub struct DraftInput<'a> {
    pub program: Option<&'a str>,
    pub kind: &'a str,
    pub title: &'a str,
    pub target: &'a str,
    pub severity: &'a str,
    pub description: &'a str,
    pub impact: &'a str,
    pub remediation: &'a str,
    /// Request summaries such as `GET /go?next -> HTTP 302`. No response bodies.
    pub evidence: &'a [String],
}

/// Host portion of a target URL or `host:port`, lowercased. Used for grounding.
pub fn target_host(target: &str) -> String {
    let rest = target.split_once("://").map_or(target, |(_, r)| r);
    rest.split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
}

/// Compose the (redactable) prompt input for one finding.
pub fn build_input(d: &DraftInput<'_>) -> String {
    let mut s = String::new();
    if let Some(p) = d.program {
        s.push_str(&format!("Program: {p}\n"));
    }
    s.push_str(&format!(
        "Finding type: {}\nTitle: {}\nTarget: {}\nSeverity (as rated by the tool): {}\n\nTechnical description:\n{}\n\nImpact (tool's note):\n{}\n\nSuggested remediation (tool's note):\n{}\n\nRequests made (no response bodies are included):\n",
        d.kind, d.title, d.target, d.severity, d.description, d.impact, d.remediation
    ));
    if d.evidence.is_empty() {
        s.push_str("- (none recorded)\n");
    } else {
        for e in d.evidence {
            s.push_str(&format!("- {e}\n"));
        }
    }
    s.push_str(
        "
Write the submission now, starting with \"Summary:\".
",
    );
    s
}

/// Validate and tidy the model's answer. Returns the draft, or a reason it was
/// rejected (kept out of the report rather than trusted blindly).
pub fn validate(target: &str, answer: &str) -> Result<String, String> {
    let text: String = answer
        .trim()
        .chars()
        .filter(|c| !c.is_control() || *c == '\n' || *c == '\t')
        .collect();
    let text = text.trim();
    if text.len() < 40 {
        return Err("the model returned too little text".into());
    }
    // Reject prompt echo: weaker models sometimes restate the instructions and
    // the given facts instead of writing the report. These phrases appear only
    // in what we send, never in a genuine submission.
    let lower = text.to_ascii_lowercase();
    const ECHO: &[&str] = &[
        "as rated by the tool",
        "do not invent",
        "no markdown",
        "we are given",
        "we are to write",
        "requests made (no response bodies",
        "tool's note",
        "finding type:",
    ];
    if let Some(p) = ECHO.iter().find(|p| lower.contains(**p)) {
        return Err(format!(
            "the model echoed the prompt instead of writing a report (\"{p}\")"
        ));
    }
    let host = target_host(target);
    if !host.is_empty() && !lower.contains(&host) {
        return Err(format!("the draft does not mention the target ({host})"));
    }
    let capped: String = if text.chars().count() > MAX_DRAFT_CHARS {
        text.chars().take(MAX_DRAFT_CHARS).collect::<String>() + "\n[… truncated]"
    } else {
        text.to_owned()
    };
    Ok(capped)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_extraction() {
        assert_eq!(
            target_host("http://127.0.0.1:8781/go?next"),
            "127.0.0.1:8781"
        );
        assert_eq!(
            target_host("https://Ginandjuice.shop/catalog?searchTerm"),
            "ginandjuice.shop"
        );
        assert_eq!(target_host("127.0.0.1:8781"), "127.0.0.1:8781");
    }

    #[test]
    fn input_has_no_bodies_and_lists_requests() {
        let d = DraftInput {
            program: Some("Example"),
            kind: "redirect.open",
            title: "Open redirect through next",
            target: "https://app.example.test/go?next",
            severity: "high",
            description: "The next parameter is used as a redirect target.",
            impact: "Phishing.",
            remediation: "Allow-list targets.",
            evidence: &["GET /go?next -> HTTP 302".to_string()],
        };
        let s = build_input(&d);
        assert!(s.contains("Program: Example"));
        assert!(s.contains("GET /go?next -> HTTP 302"));
        assert!(!s.to_lowercase().contains("set-cookie") && !s.contains("<html"));
    }

    #[test]
    fn validate_grounds_on_target_and_bounds_length() {
        let target = "https://app.example.test/go?next";
        let good = "Summary: app.example.test redirects to any URL in next. Steps: 1. open /go?next=https://evil. Impact: phishing. Remediation: allow-list.";
        assert!(validate(target, good).is_ok());
        // Off-target hallucination is rejected.
        assert!(validate(
            target,
            "Summary: found SQL injection on other-site.test with full dump."
        )
        .is_err());
        // Empty / tiny is rejected.
        assert!(validate(target, "ok").is_err());
        // Prompt echo is rejected.
        assert!(validate(target, "Finding type: redirect.open on app.example.test. Severity (as rated by the tool): high.").is_err());
        // Over-long is capped.
        let long = format!("app.example.test {}", "word ".repeat(2000));
        let out = validate(target, &long).unwrap();
        assert!(out.ends_with("[… truncated]") && out.chars().count() <= MAX_DRAFT_CHARS + 20);
    }
}
