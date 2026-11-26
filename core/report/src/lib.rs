//! Reports (Phase 7): Markdown, HTML and JSON from one model; PDF is produced
//! by printing the HTML in the app (WebView print).
//!
//! Safety properties, all tested:
//! * Everything that came from a target (titles with parameter names,
//!   evidence) is escaped for the output format — a reflected `<script>` in
//!   evidence cannot run when the HTML report is opened.
//! * The finished output is scrubbed again with `hound-redact` (THREAT_MODEL
//!   T-7), on top of the scrubbing applied when evidence was captured, so
//!   secrets typed into notes or descriptions do not leak either.
//! * False positives are counted but never listed as issues.
#![forbid(unsafe_code)]

use std::fmt::Write as _;

use hound_store::{Store, StoreError};
use hound_types::findings::{FindingSeverity, FindingState, VerificationRecord};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Evidence excerpt length per finding in reports.
pub const REPORT_EXCERPT_CHARS: usize = 1200;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum ReportFormat {
    Markdown,
    Html,
    Json,
}

impl ReportFormat {
    pub fn extension(self) -> &'static str {
        match self {
            Self::Markdown => "md",
            Self::Html => "html",
            Self::Json => "json",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct ReportOptions {
    pub format: ReportFormat,
    /// Include informational findings (severity none).
    pub include_informational: bool,
    /// Include findings that are only suspected / need review.
    pub include_unconfirmed: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct RenderedReport {
    pub format: ReportFormat,
    pub file_name: String,
    pub content: String,
    /// Secrets removed by the final scrub.
    pub redactions: u32,
    pub findings: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ReportFinding {
    pub id: String,
    pub title: String,
    pub kind: String,
    pub target: String,
    pub state: FindingState,
    pub severity: FindingSeverity,
    pub confidence: f32,
    pub description: String,
    pub impact: String,
    pub remediation: String,
    pub limitations: Option<String>,
    /// AI-drafted submission narrative (Auto mode), advisory and review-before-send.
    pub ai_draft: Option<String>,
    /// (gateway decision id, summary, excerpt)
    pub evidence: Vec<(String, String, String)>,
    pub history: Vec<VerificationRecord>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ReportModel {
    pub project: String,
    pub program: Option<String>,
    pub generated_at: String,
    pub policy_version: Option<String>,
    pub authorization: Option<String>,
    pub in_scope: Vec<String>,
    pub out_of_scope: Vec<String>,
    pub counts: Vec<(String, u32)>,
    pub false_positives: u32,
    pub findings: Vec<ReportFinding>,
    pub methodology: Vec<&'static str>,
}

const METHODOLOGY: &[&str] = &[
    "All traffic was limited to the compiled program policy and an active authorization; every request was decided by HOUND's enforcement gateway and recorded in a hash-chained audit log.",
    "Discovery honoured robots.txt and never requested out-of-scope links. Forms were mapped but never submitted; probes used GET with inert markers only (an unresolvable .invalid URL and a non-executable text marker).",
    "Verified means confirmed by a deterministic, versioned rule on stored evidence, or by a person (their note is shown). AI is never used to verify findings.",
    "Strong evidence means consistent evidence without confirmation; it should be checked manually before relying on it.",
    "Evidence excerpts have secrets and personal data removed, and this report was scrubbed again on export.",
];

fn sev_rank(s: FindingSeverity) -> u8 {
    match s {
        FindingSeverity::Critical => 0,
        FindingSeverity::High => 1,
        FindingSeverity::Medium => 2,
        FindingSeverity::Low => 3,
        FindingSeverity::None => 4,
    }
}

fn cap(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_owned()
    } else {
        format!("{}\n[… truncated]", s.chars().take(n).collect::<String>())
    }
}

/// Collect everything a report needs from the store.
pub fn build(
    store: &Store,
    project_id: &str,
    opts: &ReportOptions,
) -> Result<ReportModel, StoreError> {
    let project = store.get_project(project_id)?;
    let policy = store.active_policy(project_id)?;
    let grant = store.governing_grant(project_id)?;
    let all = store.list_findings(project_id)?;
    let false_positives = all
        .iter()
        .filter(|f| f.state == FindingState::FalsePositive)
        .count() as u32;
    let mut findings = Vec::new();
    for f in all {
        let include = match f.state {
            FindingState::FalsePositive => false,
            FindingState::Informational => opts.include_informational,
            FindingState::Suspected | FindingState::NeedsReview => opts.include_unconfirmed,
            _ => opts.include_informational || f.severity != FindingSeverity::None,
        };
        if !include {
            continue;
        }
        let mut evidence = Vec::new();
        for e in store.finding_evidence(&f.id)?.into_iter().take(3) {
            let text = store.evidence_text(&e)?;
            evidence.push((
                e.decision_id.clone(),
                e.summary.clone(),
                cap(&text, REPORT_EXCERPT_CHARS),
            ));
        }
        findings.push(ReportFinding {
            history: store.finding_history(&f.id)?,
            id: f.id,
            title: f.title,
            kind: f.kind,
            target: f.target,
            state: f.state,
            severity: f.severity,
            confidence: f.confidence,
            description: f.description,
            impact: f.impact,
            remediation: f.remediation,
            limitations: f.limitations,
            ai_draft: f.ai_draft,
            evidence,
        });
    }
    findings.sort_by(|a, b| {
        sev_rank(a.severity)
            .cmp(&sev_rank(b.severity))
            .then(a.kind.cmp(&b.kind))
            .then(a.target.cmp(&b.target))
    });
    let mut counts = Vec::new();
    for s in [
        FindingState::Verified,
        FindingState::StrongEvidence,
        FindingState::Suspected,
        FindingState::NeedsReview,
        FindingState::Informational,
        FindingState::Closed,
    ] {
        let n = findings.iter().filter(|f| f.state == s).count() as u32;
        if n > 0 {
            counts.push((s.as_str().to_owned(), n));
        }
    }
    Ok(ReportModel {
        project: project.name,
        program: project.program_name,
        generated_at: hound_types::time::now_rfc3339(),
        policy_version: policy.as_ref().map(|(v, _)| v.clone()),
        authorization: grant.map(|g| {
            format!(
                "{} (valid until {})",
                g.basis.as_str().replace('_', " "),
                g.valid_until
            )
        }),
        in_scope: policy
            .as_ref()
            .map(|(_, p)| p.include.iter().map(|t| t.to_string()).collect())
            .unwrap_or_default(),
        out_of_scope: policy
            .as_ref()
            .map(|(_, p)| p.exclude.iter().map(|t| t.to_string()).collect())
            .unwrap_or_default(),
        counts,
        false_positives,
        findings,
        methodology: METHODOLOGY.to_vec(),
    })
}

fn state_label(s: FindingState) -> &'static str {
    match s {
        FindingState::Verified => "Verified",
        FindingState::StrongEvidence => "Strong evidence",
        FindingState::Suspected => "Suspected",
        FindingState::NeedsReview => "Needs review",
        FindingState::Informational => "Informational",
        FindingState::FalsePositive => "False positive",
        FindingState::Closed => "Closed",
    }
}

fn sev_label(s: FindingSeverity) -> &'static str {
    match s {
        FindingSeverity::Critical => "Critical",
        FindingSeverity::High => "High",
        FindingSeverity::Medium => "Medium",
        FindingSeverity::Low => "Low",
        FindingSeverity::None => "Info",
    }
}

fn method_line(r: &VerificationRecord) -> String {
    let who = match r.method_kind.as_str() {
        "deterministic" => format!("rule {}", r.method),
        "manual" => "manual review".to_owned(),
        _ => format!("{} (advisory)", r.method),
    };
    format!(
        "{} → {} by {} ({})",
        state_label(r.from_state),
        state_label(r.to_state),
        who,
        r.created_at
    )
}

/// Escape text for Markdown: neutralise inline HTML and Markdown syntax.
pub fn md_escape(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '\\' | '`' | '*' | '_' | '[' | ']' | '#' | '|' | '!' => {
                o.push('\\');
                o.push(c);
            }
            '\n' | '\r' => o.push(' '),
            _ => o.push(c),
        }
    }
    o
}

/// A fenced block whose fence is longer than any backtick run in the content.
fn md_code(s: &str) -> String {
    let longest = s.split(|c| c != '`').map(str::len).max().unwrap_or(0);
    let fence = "`".repeat(longest.max(2) + 1);
    format!("{fence}text\n{s}\n{fence}\n")
}

pub fn html_escape(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            _ => o.push(c),
        }
    }
    o
}

fn markdown(m: &ReportModel) -> String {
    let e = md_escape;
    let mut o = String::new();
    let _ = writeln!(o, "# Security assessment: {}\n", e(&m.project));
    if let Some(p) = &m.program {
        let _ = writeln!(o, "Program: {}  ", e(p));
    }
    let _ = writeln!(o, "Generated: {}  ", m.generated_at);
    if let Some(a) = &m.authorization {
        let _ = writeln!(o, "Authorization: {}  ", e(a));
    }
    if let Some(v) = &m.policy_version {
        let _ = writeln!(o, "Policy version: `{}`", &v[..v.len().min(16)]);
    }
    let _ = writeln!(o, "\n## Scope\n");
    for s in &m.in_scope {
        let _ = writeln!(o, "- In scope: {}", e(s));
    }
    for s in &m.out_of_scope {
        let _ = writeln!(o, "- Excluded: {}", e(s));
    }
    let _ = writeln!(o, "\n## Summary\n");
    if m.findings.is_empty() {
        let _ = writeln!(o, "No findings to report.");
    } else {
        let _ = writeln!(
            o,
            "| Severity | State | Finding | Target |\n|---|---|---|---|"
        );
        for f in &m.findings {
            let _ = writeln!(
                o,
                "| {} | {} | {} | {} |",
                sev_label(f.severity),
                state_label(f.state),
                e(&f.title),
                e(&f.target)
            );
        }
    }
    if m.false_positives > 0 {
        let _ = writeln!(
            o,
            "\n{} finding(s) were dismissed as false positives and are not listed.",
            m.false_positives
        );
    }
    let _ = writeln!(o, "\n## Findings");
    for (i, f) in m.findings.iter().enumerate() {
        let _ = writeln!(o, "\n### {}. {}\n", i + 1, e(&f.title));
        let _ = writeln!(o, "- **Severity:** {}\n- **State:** {} (confidence {:.0}%)\n- **Target:** {}\n- **Type:** `{}`\n", sev_label(f.severity), state_label(f.state), f.confidence * 100.0, e(&f.target), f.kind);
        let _ = writeln!(
            o,
            "**Description.** {}\n\n**Impact.** {}\n\n**Remediation.** {}\n",
            e(&f.description),
            e(&f.impact),
            e(&f.remediation)
        );
        if let Some(l) = &f.limitations {
            let _ = writeln!(o, "**Limitations.** {}\n", e(l));
        }
        if let Some(d) = &f.ai_draft {
            let _ = writeln!(o, "<details>\n<summary>AI-drafted submission (review and edit before sending)</summary>\n\n{}\n</details>\n", e(d));
        }
        for (d, s, x) in &f.evidence {
            let _ = writeln!(
                o,
                "**Evidence** — {} (gateway decision `{}`)\n\n{}",
                e(s),
                d,
                md_code(x)
            );
        }
        if !f.history.is_empty() {
            let _ = writeln!(o, "**Verification history**\n");
            for r in &f.history {
                let note = r
                    .note
                    .as_deref()
                    .map(|n| format!(" — {}", e(n)))
                    .unwrap_or_default();
                let _ = writeln!(o, "- {}{}", e(&method_line(r)), note);
            }
            o.push('\n');
        }
    }
    let _ = writeln!(o, "\n## Methodology and limitations\n");
    for l in &m.methodology {
        let _ = writeln!(o, "- {l}");
    }
    o
}

fn html(m: &ReportModel) -> String {
    let e = html_escape;
    let mut o = String::from(
        "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\n\
         <meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">\n",
    );
    let _ = writeln!(o, "<title>Security assessment: {}</title>", e(&m.project));
    o.push_str(
        "<style>body{font:14px/1.55 system-ui,-apple-system,'Segoe UI',sans-serif;color:#16161d;max-width:900px;margin:32px auto;padding:0 24px}\
         h1{font-size:24px}h2{font-size:18px;border-bottom:1px solid #ddd;padding-bottom:4px;margin-top:32px}h3{font-size:16px;margin-top:28px}\
         table{border-collapse:collapse;width:100%}td,th{border-bottom:1px solid #e5e5e5;padding:6px 8px;text-align:left;vertical-align:top}\
         pre{background:#f5f5f7;padding:10px;border-radius:6px;white-space:pre-wrap;word-break:break-all;font-size:12px}\
         .sev{font-weight:600}.High,.Critical{color:#b3261e}.Medium{color:#9a5b00}.Low{color:#4b3fb0}.meta{color:#555}\
         @media print{body{margin:0}pre{page-break-inside:avoid}}</style></head><body>\n",
    );
    let _ = writeln!(o, "<h1>Security assessment: {}</h1>", e(&m.project));
    o.push_str("<p class=\"meta\">");
    if let Some(p) = &m.program {
        let _ = write!(o, "Program: {}<br>", e(p));
    }
    let _ = write!(o, "Generated: {}<br>", e(&m.generated_at));
    if let Some(a) = &m.authorization {
        let _ = write!(o, "Authorization: {}<br>", e(a));
    }
    if let Some(v) = &m.policy_version {
        let _ = write!(
            o,
            "Policy version: <code>{}</code>",
            e(&v[..v.len().min(16)])
        );
    }
    o.push_str("</p>\n<h2>Scope</h2><ul>");
    for s in &m.in_scope {
        let _ = write!(o, "<li>In scope: {}</li>", e(s));
    }
    for s in &m.out_of_scope {
        let _ = write!(o, "<li>Excluded: {}</li>", e(s));
    }
    o.push_str("</ul>\n<h2>Summary</h2>");
    if m.findings.is_empty() {
        o.push_str("<p>No findings to report.</p>");
    } else {
        o.push_str(
            "<table><tr><th>Severity</th><th>State</th><th>Finding</th><th>Target</th></tr>",
        );
        for f in &m.findings {
            let s = sev_label(f.severity);
            let _ = write!(o, "<tr><td class=\"sev {s}\">{s}</td><td>{}</td><td>{}</td><td><code>{}</code></td></tr>", state_label(f.state), e(&f.title), e(&f.target));
        }
        o.push_str("</table>");
    }
    if m.false_positives > 0 {
        let _ = write!(o, "<p class=\"meta\">{} finding(s) were dismissed as false positives and are not listed.</p>", m.false_positives);
    }
    o.push_str("\n<h2>Findings</h2>\n");
    for (i, f) in m.findings.iter().enumerate() {
        let s = sev_label(f.severity);
        let _ = write!(
            o,
            "<h3>{}. {}</h3><p class=\"meta\"><span class=\"sev {s}\">{s}</span> · {} (confidence {:.0}%) · <code>{}</code> · <code>{}</code></p>",
            i + 1,
            e(&f.title),
            state_label(f.state),
            f.confidence * 100.0,
            e(&f.target),
            e(&f.kind)
        );
        let _ = write!(o, "<p><strong>Description.</strong> {}</p><p><strong>Impact.</strong> {}</p><p><strong>Remediation.</strong> {}</p>", e(&f.description), e(&f.impact), e(&f.remediation));
        if let Some(l) = &f.limitations {
            let _ = write!(o, "<p><strong>Limitations.</strong> {}</p>", e(l));
        }
        if let Some(d) = &f.ai_draft {
            let _ = write!(o, "<details><summary>AI-drafted submission (review and edit before sending)</summary><pre style=\"white-space:pre-wrap\">{}</pre></details>", e(d));
        }
        for (d, sm, x) in &f.evidence {
            let _ = write!(o, "<p><strong>Evidence</strong> — {} (gateway decision <code>{}</code>)</p><pre>{}</pre>", e(sm), e(d), e(x));
        }
        if !f.history.is_empty() {
            o.push_str("<p><strong>Verification history</strong></p><ul>");
            for r in &f.history {
                let note = r
                    .note
                    .as_deref()
                    .map(|n| format!(" — {}", e(n)))
                    .unwrap_or_default();
                let _ = write!(o, "<li>{}{}</li>", e(&method_line(r)), note);
            }
            o.push_str("</ul>");
        }
        o.push('\n');
    }
    o.push_str("<h2>Methodology and limitations</h2><ul>");
    for l in &m.methodology {
        let _ = write!(o, "<li>{}</li>", e(l));
    }
    o.push_str("</ul></body></html>\n");
    o
}

fn slug(s: &str) -> String {
    let s: String = s
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let s = s
        .split('-')
        .filter(|p| !p.is_empty())
        .collect::<Vec<_>>()
        .join("-");
    if s.is_empty() {
        "report".into()
    } else {
        s.chars().take(60).collect()
    }
}

/// Render a model, then scrub the whole output.
pub fn render(m: &ReportModel, format: ReportFormat) -> RenderedReport {
    let raw = match format {
        ReportFormat::Markdown => markdown(m),
        ReportFormat::Html => html(m),
        ReportFormat::Json => serde_json::to_string_pretty(m).unwrap_or_else(|_| "{}".into()),
    };
    let s = hound_redact::scrub(&raw);
    let stamp: String = m
        .generated_at
        .chars()
        .filter(|c| c.is_ascii_digit())
        .take(12)
        .collect();
    RenderedReport {
        format,
        file_name: format!("hound-{}-{stamp}.{}", slug(&m.project), format.extension()),
        content: s.text,
        redactions: s.count,
        findings: m.findings.len() as u32,
    }
}

pub fn generate(
    store: &Store,
    project_id: &str,
    opts: &ReportOptions,
) -> Result<RenderedReport, StoreError> {
    Ok(render(&build(store, project_id, opts)?, opts.format))
}

/// Where an exported report was written.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct ExportedReport {
    pub path: String,
    pub redactions: u32,
    pub findings: u32,
}
