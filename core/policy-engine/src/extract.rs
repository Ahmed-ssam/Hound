//! Deterministic rule extraction (`deterministic.v1`).
//!
//! Works without AI. Every candidate cites the exact passage it came from.
//! Hosts are only proposed when their context (section heading or the line
//! itself) says whether they are in or out of scope; anything else is
//! reported as a warning, never guessed.

use std::sync::OnceLock;

use hound_types::policy::{CandidateRule, RuleBody, RuleEvidence, TestCategory};
use regex::Regex;

use crate::parse::Document;
use crate::target::parse_target;

pub const EXTRACTOR_ID: &str = "deterministic.v1";

#[derive(Debug, Default)]
pub struct Extraction {
    pub rules: Vec<CandidateRule>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ctx {
    None,
    Include,
    Exclude,
    Rules,
}

fn host_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(
            r"(?i)(?:\bhttps?://)?(?:\*\.)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}(?::\d{1,5})?(?:/[^\s)\]}>'`<,;|]*)?",
        )
        .expect("valid regex")
    })
}

fn rate_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(r"(?i)\b(\d+(?:\.\d+)?)\s*(?:requests?|reqs?|calls?|rps)\s*(?:/|per|a|an|each)?\s*(second|sec|s|minute|min|m|hour|hr|h)?\b")
            .expect("valid regex")
    })
}

fn header_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(r"(?i)\b(x-[a-z0-9][a-z0-9-]{0,63})\s*:\s*([^\s,;`]{1,128})")
            .expect("valid regex")
    })
}

/// File extensions that look like TLDs in prose ("report.pdf").
const NOT_TLDS: &[&str] = &[
    "pdf", "png", "jpg", "jpeg", "gif", "svg", "html", "htm", "txt", "md", "js", "json", "xml",
    "php", "asp", "aspx", "jsp", "zip", "tar", "gz", "exe", "dll", "css", "csv", "doc", "docx",
    "xls", "xlsx", "ppt", "yml", "yaml", "py", "rb", "java", "go", "rs", "ts", "sh", "log", "ini",
    "conf", "bak", "sql", "ipa", "apk", "mp4", "mov",
];

const EXCLUDE_PHRASES: &[&str] = &[
    "out of scope",
    "out-of-scope",
    "not in scope",
    "outside the scope",
    "outside of scope",
    "excluded",
    "exclusion",
    "do not test",
    "don't test",
    "must not be tested",
    "not eligible",
    "ineligible",
    "non-qualifying",
];
const INCLUDE_PHRASES: &[&str] = &[
    "in scope", "in-scope", "scope", "targets", "assets", "eligible", "covered",
];
const RULE_PHRASES: &[&str] = &[
    "rules",
    "restriction",
    "prohibited",
    "guidelines",
    "rules of engagement",
    "conduct",
    "testing policy",
    "requirements",
];
const NEGATIVE_MODALS: &[&str] = &[
    "not allowed",
    "not permitted",
    "prohibited",
    "forbidden",
    "do not",
    "don't",
    "must not",
    "never",
    "may not",
    "should not",
    "are not authorized",
    "is not authorized",
    "strictly",
    "no ",
    "avoid",
    "out of scope",
    "out-of-scope",
];
/// Permissive phrasing. A line that explicitly *allows* a category — and carries
/// no negative modal — must not be turned into a prohibition (e.g. "Automated
/// testing is allowed."). Negative modals still win, so a mixed or restrictive
/// line stays fail-closed.
const AFFIRMATIVE_MODALS: &[&str] = &[
    "allowed",
    "permitted",
    "acceptable",
    "encouraged",
    "is fine",
    "are fine",
    "is okay",
    "are okay",
    "we permit",
    "we allow",
];

fn classify(s: &str) -> Ctx {
    let l = s.to_lowercase();
    if EXCLUDE_PHRASES.iter().any(|p| l.contains(p)) {
        Ctx::Exclude
    } else if RULE_PHRASES.iter().any(|p| l.contains(p)) {
        Ctx::Rules
    } else if INCLUDE_PHRASES.iter().any(|p| l.contains(p)) {
        Ctx::Include
    } else {
        Ctx::None
    }
}

fn category_keywords(c: TestCategory) -> &'static [&'static str] {
    match c {
        TestCategory::DenialOfService => &[
            "denial of service",
            "denial-of-service",
            "dos",
            "ddos",
            "load test",
            "stress test",
            "volumetric",
        ],
        TestCategory::SocialEngineering => {
            &["social engineering", "phishing", "vishing", "pretexting"]
        }
        TestCategory::Physical => &["physical"],
        TestCategory::Spam => &["spam", "spamming"],
        TestCategory::BruteForce => &[
            "brute force",
            "brute-force",
            "bruteforce",
            "credential stuffing",
            "password spraying",
        ],
        TestCategory::AutomatedScanning => &[
            "automated scan",
            "automated scanner",
            "automated tool",
            "vulnerability scanner",
            "mass scan",
            "automated testing",
        ],
        TestCategory::ThirdPartyServices => &[
            "third-party",
            "third party",
            "third parties",
            "3rd party",
            "3rd-party",
        ],
        TestCategory::DataExfiltration => &[
            "other users' data",
            "other users data",
            "exfiltrat",
            "access data of other",
            "accessing other users",
            "pii of other",
        ],
    }
}

fn phrase_ctx(s: &str) -> Ctx {
    let l = s.to_lowercase();
    if EXCLUDE_PHRASES.iter().any(|p| l.contains(p)) {
        Ctx::Exclude
    } else if l.contains("in scope") || l.contains("in-scope") {
        Ctx::Include
    } else {
        Ctx::None
    }
}

/// The sentence of `line` containing byte offset `pos`. Sentence ends are
/// `.;!?` followed by whitespace or end of line, so dots inside host names
/// don't split sentences.
fn sentence_at(line: &str, pos: usize) -> &str {
    static R: OnceLock<Regex> = OnceLock::new();
    let re = R.get_or_init(|| Regex::new(r"[.;!?](?:\s+|$)").expect("valid regex"));
    let mut start = 0;
    for m in re.find_iter(line) {
        if m.end() > pos {
            return &line[start..m.end()];
        }
        start = m.end();
    }
    &line[start..]
}

/// Inflections accepted after a keyword ("scanner" → "scanners", "scan" → "scanning").
const SUFFIXES: &[&str] = &["s", "es", "ing", "ning", "ed", "er", "ers", "ies"];

fn contains_word(hay: &str, needle: &str) -> bool {
    // Word-boundary match for short keywords like "dos" or "spam".
    let mut start = 0;
    while let Some(i) = hay[start..].find(needle) {
        let a = start + i;
        let b = a + needle.len();
        let before = hay[..a]
            .chars()
            .next_back()
            .is_none_or(|c| !c.is_alphanumeric());
        let rest: String = hay[b..]
            .chars()
            .take_while(|c| c.is_alphanumeric())
            .collect();
        // Short keywords ("dos") must match exactly, so "doses" is not denial of service.
        let after = rest.is_empty() || (needle.len() > 4 && SUFFIXES.contains(&rest.as_str()));
        if before && after {
            return true;
        }
        start = b;
    }
    false
}

struct Spans {
    /// byte offset → char offset, for all char boundaries.
    chars: Vec<usize>,
}

impl Spans {
    fn new(text: &str) -> Self {
        let mut chars = vec![0; text.len() + 1];
        let mut n = 0;
        for (b, _) in text.char_indices() {
            chars[b] = n;
            n += 1;
        }
        chars[text.len()] = n;
        Self { chars }
    }
    fn ev(&self, snapshot_id: &str, text: &str, start: usize, end: usize) -> RuleEvidence {
        RuleEvidence {
            snapshot_id: snapshot_id.to_owned(),
            span_start: self.chars[start] as u32,
            span_end: self.chars[end] as u32,
            passage: text[start..end].trim().to_owned(),
        }
    }
}

pub fn extract(doc: &Document, snapshot_id: &str) -> Extraction {
    let text = &doc.text;
    let spans = Spans::new(text);
    let mut out = Extraction::default();
    let mut ignored_hosts: Vec<String> = Vec::new();
    let push = |out: &mut Extraction, body: RuleBody, confidence: f32, ev: RuleEvidence| {
        if let Some(existing) = out
            .rules
            .iter_mut()
            .find(|r| r.body.dedup_key() == body.dedup_key())
        {
            existing.confidence = existing.confidence.max(confidence);
            if existing.evidence.len() < 5 {
                existing.evidence.push(ev);
            }
        } else {
            out.rules.push(CandidateRule {
                body,
                extractor: EXTRACTOR_ID.into(),
                confidence,
                evidence: vec![ev],
            });
        }
    };

    let mut offset = 0;
    for raw_line in text.split_inclusive('\n') {
        let line_start = offset;
        offset += raw_line.len();
        let line = raw_line.trim_end_matches('\n');
        if line.trim().is_empty() {
            continue;
        }
        let lower = line.to_lowercase();
        let section_ctx = doc
            .section_at(line_start)
            .map(|s| {
                // A heading line is classified by itself, not by its own section.
                if s.start == line_start {
                    Ctx::None
                } else {
                    classify(&s.heading)
                }
            })
            .unwrap_or(Ctx::None);
        let is_heading_line = doc.sections.iter().any(|s| s.start == line_start);

        // ── Hosts ────────────────────────────────────────────────────────
        if !is_heading_line {
            for m in host_re().find_iter(line) {
                let preceded_by = line[..m.start()].chars().next_back();
                if matches!(preceded_by, Some('@') | Some('.') | Some('-'))
                    || preceded_by.is_some_and(|c| c.is_alphanumeric())
                {
                    continue; // e-mail address or part of a longer token
                }
                let raw = m.as_str().trim_end_matches(['.', ':', '!', '?', '"']);
                let host_part = raw
                    .split("://")
                    .last()
                    .unwrap_or(raw)
                    .split(['/', ':'])
                    .next()
                    .unwrap_or("");
                let tld = host_part
                    .rsplit('.')
                    .next()
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if NOT_TLDS.contains(&tld.as_str()) {
                    continue;
                }
                let Ok(target) = parse_target(raw) else {
                    continue;
                };
                // Scope phrases apply to the sentence they are in, so "A is in
                // scope. B is out of scope." classifies A and B differently.
                let line_ctx = phrase_ctx(sentence_at(line, m.start()));
                let ctx = if line_ctx != Ctx::None {
                    line_ctx
                } else {
                    section_ctx
                };
                let confidence = match (line_ctx != Ctx::None, section_ctx == ctx) {
                    (true, true) => 0.9,
                    (false, true) => 0.8,
                    _ => 0.7,
                };
                let ev = spans.ev(snapshot_id, text, line_start, line_start + line.len());
                match ctx {
                    Ctx::Include => {
                        push(&mut out, RuleBody::ScopeInclude { target }, confidence, ev)
                    }
                    Ctx::Exclude => {
                        push(&mut out, RuleBody::ScopeExclude { target }, confidence, ev)
                    }
                    _ => ignored_hosts.push(target.to_string()),
                }
            }
        }

        // ── Prohibited categories ────────────────────────────────────────
        let negative = NEGATIVE_MODALS.iter().any(|p| lower.contains(p));
        // A line that explicitly permits a category (and is not itself negative)
        // must not become a prohibition just because it sits in a Rules section.
        let affirmative = !negative && AFFIRMATIVE_MODALS.iter().any(|p| lower.contains(p));
        let in_restrictive_section = matches!(section_ctx, Ctx::Exclude | Ctx::Rules);
        if negative || (in_restrictive_section && !affirmative) {
            for c in TestCategory::ALL {
                if category_keywords(c)
                    .iter()
                    .any(|k| contains_word(&lower, k))
                {
                    let confidence = if negative { 0.85 } else { 0.7 };
                    let ev = spans.ev(snapshot_id, text, line_start, line_start + line.len());
                    push(
                        &mut out,
                        RuleBody::ProhibitCategory { category: c },
                        confidence,
                        ev,
                    );
                }
            }
        }

        // ── Rate limits ──────────────────────────────────────────────────
        if lower.contains("request") || lower.contains("rate") || lower.contains("rps") {
            for cap in rate_re().captures_iter(line) {
                let Ok(n) = cap[1].parse::<f64>() else {
                    continue;
                };
                let unit = cap.get(2).map(|u| u.as_str().to_lowercase());
                let per_second = match unit.as_deref() {
                    Some("second" | "sec" | "s") => n,
                    Some("minute" | "min" | "m") => n / 60.0,
                    Some("hour" | "hr" | "h") => n / 3600.0,
                    None if cap[0].to_lowercase().contains("rps") => n,
                    _ => continue,
                };
                if per_second > 0.0 && per_second.is_finite() {
                    let rps = (per_second * 1000.0).round() / 1000.0;
                    let ev = spans.ev(snapshot_id, text, line_start, line_start + line.len());
                    push(
                        &mut out,
                        RuleBody::RateLimit {
                            requests_per_second: rps,
                        },
                        0.8,
                        ev,
                    );
                }
            }
        }

        // ── Required headers ─────────────────────────────────────────────
        if lower.contains("header") || lower.contains("must include") || lower.contains("identify")
        {
            for cap in header_re().captures_iter(line) {
                let name = cap[1].to_owned();
                let value = cap[2]
                    .trim_matches(['"', '\'', '`'])
                    .trim_end_matches(['.', ')', ':', '!', '?'])
                    .to_owned();
                let ev = spans.ev(snapshot_id, text, line_start, line_start + line.len());
                push(&mut out, RuleBody::RequiredHeader { name, value }, 0.75, ev);
            }
        }
    }

    ignored_hosts.sort();
    ignored_hosts.dedup();
    if !ignored_hosts.is_empty() {
        let shown: Vec<&str> = ignored_hosts.iter().take(5).map(String::as_str).collect();
        out.warnings.push(format!(
            "{} host name(s) appear outside any scope section and were not classified: {}{}",
            ignored_hosts.len(),
            shown.join(", "),
            if ignored_hosts.len() > 5 { ", …" } else { "" }
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse::{parse, MediaType};

    fn run(md: &str) -> Extraction {
        extract(&parse(md.as_bytes(), MediaType::Markdown).unwrap(), "snap")
    }

    fn keys(e: &Extraction) -> Vec<String> {
        let mut k: Vec<String> = e.rules.iter().map(|r| r.body.dedup_key()).collect();
        k.sort();
        k
    }

    #[test]
    fn sections_drive_scope() {
        let e = run("# Acme\n\n## In scope\n- app.acme.com\n- *.api.acme.com\n\n## Out of scope\n- blog.acme.com\n");
        assert_eq!(
            keys(&e),
            [
                "exclude:blog.acme.com",
                "include:*.api.acme.com",
                "include:app.acme.com"
            ]
        );
        let r = e
            .rules
            .iter()
            .find(|r| r.body.dedup_key() == "exclude:blog.acme.com")
            .unwrap();
        assert_eq!(r.evidence[0].passage, "- blog.acme.com");
    }

    #[test]
    fn line_phrases_override_section() {
        let e = run("## Scope\n- shop.acme.com\n- legacy.acme.com is out of scope\n");
        assert!(keys(&e).contains(&"exclude:legacy.acme.com".to_string()));
        assert!(keys(&e).contains(&"include:shop.acme.com".to_string()));
    }

    #[test]
    fn ignores_emails_files_and_unclassified_hosts() {
        let e = run(
            "# About\nContact security@acme.com. See report.pdf and https://www.acme.com/about.\n",
        );
        assert!(e.rules.is_empty(), "{:?}", e.rules);
        assert_eq!(e.warnings.len(), 1);
        assert!(e.warnings[0].contains("www.acme.com"));
    }

    #[test]
    fn prohibitions_rates_and_headers() {
        let e = run("## Rules of engagement\n\
             - Do not perform denial of service attacks.\n\
             - Social engineering and phishing are prohibited.\n\
             - Limit automated traffic to 5 requests per second.\n\
             - Include the header X-Bug-Bounty: <your-username> in every request.\n\
             - Spam is not allowed.\n");
        let k = keys(&e);
        for want in [
            "prohibit:DenialOfService",
            "prohibit:SocialEngineering",
            "prohibit:Spam",
            "rate:5",
            "header:x-bug-bounty:<your-username>",
        ] {
            assert!(k.contains(&want.to_string()), "missing {want} in {k:?}");
        }
    }

    #[test]
    fn sentences_scope_their_own_hosts() {
        let e = run("# Policy\nWe welcome tests on www.acme.com, which is in scope. Our blog.acme.com is out of scope.\n");
        assert_eq!(keys(&e), ["exclude:blog.acme.com", "include:www.acme.com"]);
    }

    #[test]
    fn inflections_and_header_punctuation() {
        let e = run(
            "## Rules\nAutomated scanners are not permitted. Send the header X-Research: me.\n",
        );
        assert_eq!(
            keys(&e),
            ["header:x-research:me", "prohibit:AutomatedScanning"]
        );
        let e = run("## Rules\nDo not take doses of anything.\n");
        assert!(keys(&e).is_empty(), "{:?}", keys(&e));
    }

    #[test]
    fn permissive_lines_do_not_become_prohibitions() {
        // Regression: a rule that *allows* automated testing was read as a
        // prohibition, which made the gateway refuse every request.
        let e = run("## Rules\n- Automated testing is allowed.\n- Maximum 1 request per second.\n");
        assert!(
            !keys(&e).iter().any(|k| k.starts_with("prohibit:")),
            "a permissive line was turned into a prohibition: {:?}",
            keys(&e)
        );
        assert!(keys(&e).contains(&"rate:1".to_string()), "{:?}", keys(&e));
        // A negative modal still wins, even next to a permissive clause.
        let e2 = run("## Rules\n- Automated scanning is not allowed, though manual testing is fine.\n");
        assert!(
            keys(&e2).contains(&"prohibit:AutomatedScanning".to_string()),
            "a negative modal must still prohibit: {:?}",
            keys(&e2)
        );
    }

    #[test]
    fn plain_text_labels_end_at_a_blank_line() {
        let doc = parse(b"Out of scope:\n- careers.acme.com\n\n- jobs.acme.com\n\nSee press.acme.com for news.\n", MediaType::Text).unwrap();
        let e = extract(&doc, "s");
        assert_eq!(
            keys(&e),
            ["exclude:careers.acme.com", "exclude:jobs.acme.com"],
            "list items across a blank line stay in the label"
        );
        assert!(e.warnings[0].contains("press.acme.com"));
    }

    #[test]
    fn rate_units_convert() {
        let e = run("## Rules\nNo more than 120 requests per minute.\n");
        assert_eq!(keys(&e), ["rate:2"]);
    }

    #[test]
    fn dos_matches_whole_word_only() {
        let e = run("## Rules\nDo not hit the endpoint dosage.acme.com repeatedly.\n");
        assert!(
            !keys(&e).iter().any(|k| k.contains("DenialOfService")),
            "{:?}",
            keys(&e)
        );
    }

    #[test]
    fn spans_are_char_offsets() {
        let doc = parse(
            "## Außerhalb – Out of scope\n- blog.acme.com\n".as_bytes(),
            MediaType::Markdown,
        )
        .unwrap();
        let e = extract(&doc, "s");
        let ev = &e.rules[0].evidence[0];
        let chars: Vec<char> = doc.text.chars().collect();
        let slice: String = chars[ev.span_start as usize..ev.span_end as usize]
            .iter()
            .collect();
        assert_eq!(slice.trim(), "- blog.acme.com");
    }
}
