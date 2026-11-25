//! Document parsing: HTML, Markdown, plain text, PDF → plain text + sections.
//!
//! The extracted text is what rule evidence spans point into, so it is stored
//! verbatim as part of each snapshot.

use ego_tree::NodeRef;
use scraper::{Html, Node};

pub const MAX_DOCUMENT_BYTES: usize = 10 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaType {
    Html,
    Markdown,
    Text,
    Pdf,
}

impl MediaType {
    pub fn as_mime(self) -> &'static str {
        match self {
            Self::Html => "text/html",
            Self::Markdown => "text/markdown",
            Self::Text => "text/plain",
            Self::Pdf => "application/pdf",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Section {
    pub heading: String,
    pub level: u8,
    /// Byte offsets into `Document::text` (heading line included).
    pub start: usize,
    pub end: usize,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Document {
    pub media_type: MediaType,
    pub title: Option<String>,
    pub text: String,
    pub sections: Vec<Section>,
}

#[derive(Debug, thiserror::Error, PartialEq)]
pub enum ParseError {
    #[error("document is larger than {} MB", MAX_DOCUMENT_BYTES / 1024 / 1024)]
    TooLarge,
    #[error("document is not valid UTF-8 text")]
    NotText,
    #[error("PDF could not be read: {0}")]
    Pdf(String),
    #[error("document contains no readable text")]
    Empty,
}

/// Decide the media type from an optional content-type / file name and the bytes.
pub fn sniff(content_type: Option<&str>, name: Option<&str>, bytes: &[u8]) -> MediaType {
    let ct = content_type.unwrap_or("").to_ascii_lowercase();
    let name = name.unwrap_or("").to_ascii_lowercase();
    if bytes.starts_with(b"%PDF-") || ct.contains("application/pdf") || name.ends_with(".pdf") {
        return MediaType::Pdf;
    }
    if ct.contains("html") || name.ends_with(".html") || name.ends_with(".htm") {
        return MediaType::Html;
    }
    if ct.contains("markdown") || name.ends_with(".md") || name.ends_with(".markdown") {
        return MediaType::Markdown;
    }
    let head = String::from_utf8_lossy(&bytes[..bytes.len().min(1024)]).to_ascii_lowercase();
    if head.contains("<!doctype html") || head.contains("<html") || head.contains("<body") {
        return MediaType::Html;
    }
    if head
        .lines()
        .any(|l| l.starts_with("# ") || l.starts_with("## "))
    {
        return MediaType::Markdown;
    }
    MediaType::Text
}

pub fn parse(bytes: &[u8], media: MediaType) -> Result<Document, ParseError> {
    if bytes.len() > MAX_DOCUMENT_BYTES {
        return Err(ParseError::TooLarge);
    }
    let doc = match media {
        MediaType::Pdf => parse_pdf(bytes)?,
        other => {
            let s = std::str::from_utf8(bytes).map_err(|_| ParseError::NotText)?;
            let s = s.strip_prefix('\u{feff}').unwrap_or(s);
            match other {
                MediaType::Html => parse_html(s),
                MediaType::Markdown => parse_lines(s, MediaType::Markdown),
                _ => parse_lines(s, MediaType::Text),
            }
        }
    };
    if doc.text.trim().is_empty() {
        return Err(ParseError::Empty);
    }
    Ok(doc)
}

// ── Plain text / Markdown ──────────────────────────────────────────────────

/// Markdown and text keep the original characters verbatim (normalized line
/// endings) so evidence passages match exactly what the user supplied.
fn parse_lines(s: &str, media: MediaType) -> Document {
    let text = s.replace("\r\n", "\n").replace('\r', "\n");
    let lines: Vec<(usize, &str)> = text
        .split_inclusive('\n')
        .scan(0usize, |off, l| {
            let start = *off;
            *off += l.len();
            Some((start, l))
        })
        .collect();
    // Real headings (Markdown `#`) end at the next real heading. Plain-text
    // labels ("Out of scope:") nest inside them and end at the next heading,
    // the next label, or a blank line that is not followed by more list items.
    let mut sections: Vec<Section> = Vec::new();
    let mut labels: Vec<Section> = Vec::new();
    let mut open_label: Option<usize> = None;
    let is_list_item = |l: &str| {
        let t = l.trim_start();
        t.starts_with(['-', '*', '•', '+'])
            || t.split_once(['.', ')'])
                .is_some_and(|(n, _)| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()))
    };
    for (i, &(offset, line)) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            if let Some(li) = open_label {
                let next = lines[i + 1..]
                    .iter()
                    .map(|(_, l)| l.trim())
                    .find(|l| !l.is_empty());
                if !next.is_some_and(is_list_item) {
                    labels[li].end = offset;
                    open_label = None;
                }
            }
            continue;
        }
        let heading = if media == MediaType::Markdown {
            let hashes = trimmed.chars().take_while(|c| *c == '#').count();
            if (1..=6).contains(&hashes) && trimmed[hashes..].starts_with(' ') {
                Some((
                    trimmed[hashes..]
                        .trim()
                        .trim_end_matches('#')
                        .trim()
                        .to_owned(),
                    hashes as u8,
                ))
            } else {
                None
            }
        } else {
            None
        };
        if let Some((h, level)) = heading {
            if let Some(li) = open_label.take() {
                labels[li].end = offset;
            }
            if let Some(prev) = sections.last_mut() {
                prev.end = offset;
            }
            sections.push(Section {
                heading: h,
                level,
                start: offset,
                end: text.len(),
            });
        } else if let Some(h) = label_heading(trimmed) {
            if let Some(li) = open_label.take() {
                labels[li].end = offset;
            }
            labels.push(Section {
                heading: h,
                level: 7,
                start: offset,
                end: text.len(),
            });
            open_label = Some(labels.len() - 1);
        }
    }
    sections.extend(labels);
    sections.sort_by_key(|s| s.start);
    let title = sections
        .iter()
        .find(|s| s.level == 1)
        .map(|s| s.heading.clone());
    Document {
        media_type: media,
        title,
        text,
        sections,
    }
}

/// Short lines that read like headings in plain text: `Out of scope:` or `IN SCOPE`.
fn label_heading(line: &str) -> Option<String> {
    let l = line
        .trim_start_matches(['*', '_', '-', ' '])
        .trim_end_matches(['*', '_', ' ']);
    if l.is_empty() || l.chars().count() > 120 {
        return None;
    }
    if let Some(stripped) = l.strip_suffix(':') {
        let words = stripped.split_whitespace().count();
        let lower = stripped.to_lowercase();
        // Longer lead-in lines count when they announce scope or rules
        // ("The following are eligible for rewards:").
        let announces = [
            "scope",
            "eligible",
            "target",
            "asset",
            "exclu",
            "rule",
            "prohibit",
            "not allowed",
        ]
        .iter()
        .any(|k| lower.contains(k));
        if !stripped.contains(':') && (words <= 6 || (announces && words <= 15)) {
            return Some(stripped.trim().to_owned());
        }
    }
    let letters: Vec<char> = l.chars().filter(|c| c.is_alphabetic()).collect();
    if letters.len() >= 4
        && letters.iter().all(|c| c.is_uppercase())
        && l.split_whitespace().count() <= 6
    {
        return Some(l.to_owned());
    }
    None
}

// ── HTML ───────────────────────────────────────────────────────────────────

const SKIP: &[&str] = &[
    "script", "style", "noscript", "template", "svg", "head", "iframe", "object", "canvas",
];
const BLOCK: &[&str] = &[
    "p",
    "div",
    "section",
    "article",
    "main",
    "header",
    "footer",
    "nav",
    "aside",
    "ul",
    "ol",
    "li",
    "table",
    "tr",
    "td",
    "th",
    "thead",
    "tbody",
    "blockquote",
    "pre",
    "dl",
    "dt",
    "dd",
    "form",
    "fieldset",
    "figure",
    "figcaption",
    "details",
    "summary",
    "hr",
];

struct Builder {
    text: String,
    sections: Vec<Section>,
    in_pre: bool,
}

impl Builder {
    fn push_text(&mut self, t: &str) {
        if self.in_pre {
            self.text.push_str(t);
            return;
        }
        let space = |s: &mut String| {
            if !s.is_empty() && !s.ends_with([' ', '\n']) {
                s.push(' ');
            }
        };
        if t.starts_with(char::is_whitespace) {
            space(&mut self.text);
        }
        for (i, word) in t.split_whitespace().enumerate() {
            if i > 0 {
                self.text.push(' ');
            }
            self.text.push_str(word);
        }
        if t.ends_with(char::is_whitespace) {
            space(&mut self.text);
        }
    }

    fn newline(&mut self) {
        while self.text.ends_with(' ') {
            self.text.pop();
        }
        if !self.text.is_empty() && !self.text.ends_with('\n') {
            self.text.push('\n');
        }
    }
}

fn walk(node: NodeRef<'_, Node>, b: &mut Builder) {
    match node.value() {
        Node::Text(t) => b.push_text(t),
        Node::Element(e) => {
            let name = e.name();
            if SKIP.contains(&name) {
                return;
            }
            if let Some(level) = name
                .strip_prefix('h')
                .and_then(|d| d.parse::<u8>().ok())
                .filter(|l| (1..=6).contains(l))
            {
                b.newline();
                if let Some(prev) = b.sections.last_mut() {
                    prev.end = b.text.len();
                }
                let start = b.text.len();
                for c in node.children() {
                    walk(c, b);
                }
                let heading = b.text[start..].trim().to_owned();
                b.newline();
                if !heading.is_empty() {
                    b.sections.push(Section {
                        heading,
                        level,
                        start,
                        end: usize::MAX,
                    });
                }
                return;
            }
            let block = BLOCK.contains(&name);
            if block {
                b.newline();
            }
            if name == "li" {
                b.text.push_str("- ");
            }
            if name == "br" {
                b.newline();
            }
            let was_pre = b.in_pre;
            if name == "pre" {
                b.in_pre = true;
            }
            for c in node.children() {
                walk(c, b);
            }
            b.in_pre = was_pre;
            if block || matches!(name, "td" | "th") {
                b.newline();
            }
        }
        _ => {
            for c in node.children() {
                walk(c, b);
            }
        }
    }
}

fn parse_html(s: &str) -> Document {
    let html = Html::parse_document(s);
    let mut b = Builder {
        text: String::new(),
        sections: Vec::new(),
        in_pre: false,
    };
    walk(html.tree.root(), &mut b);
    b.newline();
    let text_len = b.text.len();
    for s in &mut b.sections {
        if s.end == usize::MAX {
            s.end = text_len;
        }
    }
    // Plain-text label headings ("Out of scope:") inside paragraphs also count.
    let mut labels = parse_lines(&b.text, MediaType::Text).sections;
    labels.retain(|l| !b.sections.iter().any(|s| s.start == l.start));
    let title = scraper::Selector::parse("title")
        .ok()
        .and_then(|sel| html.select(&sel).next())
        .map(|t| t.text().collect::<String>().trim().to_owned())
        .filter(|t| !t.is_empty())
        .or_else(|| {
            b.sections
                .iter()
                .find(|s| s.level == 1)
                .map(|s| s.heading.clone())
        });
    let mut sections = b.sections;
    sections.extend(labels);
    sections.sort_by_key(|s| s.start);
    Document {
        media_type: MediaType::Html,
        title,
        text: b.text,
        sections,
    }
}

// ── PDF ────────────────────────────────────────────────────────────────────

fn parse_pdf(bytes: &[u8]) -> Result<Document, ParseError> {
    // pdf-extract can panic on malformed files; contain it (THREAT_MODEL T-10).
    let owned = bytes.to_vec();
    let result = std::panic::catch_unwind(move || pdf_extract::extract_text_from_mem(&owned));
    let text = match result {
        Ok(Ok(t)) => t,
        Ok(Err(e)) => return Err(ParseError::Pdf(e.to_string())),
        Err(_) => {
            return Err(ParseError::Pdf(
                "the PDF parser crashed on this file".into(),
            ))
        }
    };
    let mut d = parse_lines(&text, MediaType::Text);
    d.media_type = MediaType::Pdf;
    Ok(d)
}

impl Document {
    /// The innermost section containing byte offset `pos`.
    pub fn section_at(&self, pos: usize) -> Option<&Section> {
        self.sections
            .iter()
            .filter(|s| s.start <= pos && pos < s.end.max(s.start + 1))
            .max_by_key(|s| s.start)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sniffs_types() {
        assert_eq!(sniff(None, None, b"%PDF-1.7 ..."), MediaType::Pdf);
        assert_eq!(
            sniff(Some("text/html; charset=utf-8"), None, b"x"),
            MediaType::Html
        );
        assert_eq!(sniff(None, Some("scope.md"), b"x"), MediaType::Markdown);
        assert_eq!(sniff(None, None, b"<!DOCTYPE html><html>"), MediaType::Html);
        assert_eq!(sniff(None, None, b"plain words"), MediaType::Text);
    }

    #[test]
    fn html_to_text_with_sections() {
        let d = parse(
            br#"<html><head><title>Acme VDP</title><script>var x="evil.com";</script></head><body>
            <h1>Acme</h1><p>Welcome  to   the program.</p>
            <h2>In scope</h2><ul><li>app.acme.com</li><li>*.api.acme.com</li></ul>
            <h2>Out of scope</h2><p>blog.acme.com<br>status.acme.com</p></body></html>"#,
            MediaType::Html,
        )
        .unwrap();
        assert_eq!(d.title.as_deref(), Some("Acme VDP"));
        assert!(!d.text.contains("evil.com"), "scripts are skipped");
        assert!(
            d.text.contains("Welcome to the program."),
            "whitespace collapsed: {}",
            d.text
        );
        assert!(
            d.text.contains("- app.acme.com\n- *.api.acme.com"),
            "{}",
            d.text
        );
        let pos = d.text.find("status.acme.com").unwrap();
        assert_eq!(d.section_at(pos).unwrap().heading, "Out of scope");
        let pos = d.text.find("app.acme.com").unwrap();
        assert_eq!(d.section_at(pos).unwrap().heading, "In scope");
    }

    #[test]
    fn markdown_and_label_headings() {
        let d = parse(
            b"# Program\n\n## Scope\n- a.example.com\n\nOut of scope:\n- b.example.com\n",
            MediaType::Markdown,
        )
        .unwrap();
        assert_eq!(d.title.as_deref(), Some("Program"));
        let pos = d.text.find("b.example.com").unwrap();
        assert_eq!(d.section_at(pos).unwrap().heading, "Out of scope");
        let pos = d.text.find("a.example.com").unwrap();
        assert_eq!(d.section_at(pos).unwrap().heading, "Scope");
    }

    #[test]
    fn rejects_bad_input() {
        assert_eq!(
            parse(&[0xff, 0xfe, 0x00], MediaType::Text),
            Err(ParseError::NotText)
        );
        assert_eq!(parse(b"   \n ", MediaType::Text), Err(ParseError::Empty));
        assert!(matches!(
            parse(b"%PDF-garbage", MediaType::Pdf),
            Err(ParseError::Pdf(_))
        ));
    }
}
