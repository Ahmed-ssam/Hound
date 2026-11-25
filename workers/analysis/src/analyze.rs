//! Pure analysis of captured responses. No I/O: every function here takes
//! what the worker already received and returns what it noticed, so the rules
//! can be tested exhaustively and are reproducible.

use hound_types::hunt::Severity;
use scraper::{Html, Selector};

/// One thing a worker noticed (before it is tied to a target and evidence).
#[derive(Debug, Clone, PartialEq)]
pub struct Signal {
    pub kind: &'static str,
    pub severity: Severity,
    pub title: String,
    pub detail: String,
    /// Short redacted excerpt that shows the signal (a header line, a snippet).
    pub excerpt: Option<String>,
    /// Extra dedup discriminator (e.g. cookie name, parameter name).
    pub key: Option<String>,
}

fn sig(
    kind: &'static str,
    severity: Severity,
    title: impl Into<String>,
    detail: impl Into<String>,
) -> Signal {
    Signal {
        kind,
        severity,
        title: title.into(),
        detail: detail.into(),
        excerpt: None,
        key: None,
    }
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn headers_all<'a>(headers: &'a [(String, String)], name: &str) -> Vec<&'a str> {
    headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
        .collect()
}

fn is_html(headers: &[(String, String)]) -> bool {
    header(headers, "content-type").is_some_and(|c| c.to_ascii_lowercase().contains("text/html"))
}

/// Security headers and cookie flags of one response (T1 header review).
pub fn security_headers(https: bool, status: u16, headers: &[(String, String)]) -> Vec<Signal> {
    let mut out = Vec::new();
    let html = is_html(headers);
    if !https {
        out.push(sig(
            "transport.plain_http",
            Severity::Low,
            "Served over plain HTTP",
            "The page was served without TLS, so anything sent to or from it can be read or changed in transit.",
        ));
    } else if header(headers, "strict-transport-security").is_none() {
        out.push(sig(
            "header.hsts_missing",
            Severity::Low,
            "No Strict-Transport-Security header",
            "Browsers may still try plain HTTP first, which allows downgrade attacks on the first visit.",
        ));
    }
    let csp = header(headers, "content-security-policy");
    if html && csp.is_none() {
        out.push(sig(
            "header.csp_missing",
            Severity::Low,
            "No Content-Security-Policy",
            "Without a CSP, any injected script runs with the page's full privileges.",
        ));
    }
    let frame_ancestors = csp.is_some_and(|c| c.to_ascii_lowercase().contains("frame-ancestors"));
    if html && header(headers, "x-frame-options").is_none() && !frame_ancestors {
        out.push(sig(
            "header.framing_allowed",
            Severity::Low,
            "Page can be framed by other sites",
            "Neither X-Frame-Options nor CSP frame-ancestors is set, so the page may be open to clickjacking.",
        ));
    }
    if !header(headers, "x-content-type-options")
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("nosniff"))
    {
        out.push(sig(
            "header.nosniff_missing",
            Severity::Info,
            "No X-Content-Type-Options: nosniff",
            "Browsers may guess content types, which can turn uploaded or reflected content into script.",
        ));
    }
    if html && header(headers, "referrer-policy").is_none() {
        out.push(sig(
            "header.referrer_policy_missing",
            Severity::Info,
            "No Referrer-Policy",
            "Full URLs (including any tokens in them) may leak to other sites through the Referer header.",
        ));
    }
    for name in ["server", "x-powered-by", "x-aspnet-version"] {
        if let Some(v) = header(headers, name) {
            if v.chars().any(|c| c.is_ascii_digit()) {
                let mut s = sig(
                    "header.version_disclosure",
                    Severity::Info,
                    format!("{name} header discloses a version"),
                    "Exact versions help an attacker pick known vulnerabilities.",
                );
                s.excerpt = Some(format!(
                    "{name}: {}",
                    v.chars().take(80).collect::<String>()
                ));
                s.key = Some(name.to_owned());
                out.push(s);
            }
        }
    }
    // Cookies (values are already redacted by egress; only names and flags remain).
    for c in headers_all(headers, "set-cookie") {
        let name = c.split('=').next().unwrap_or("").trim().to_owned();
        let attrs = c.to_ascii_lowercase();
        let has = |a: &str| attrs.split(';').any(|p| p.trim().starts_with(a));
        let mut missing = Vec::new();
        if https && !has("secure") {
            missing.push("Secure");
        }
        if !has("httponly") {
            missing.push("HttpOnly");
        }
        if !has("samesite") {
            missing.push("SameSite");
        }
        if !missing.is_empty() {
            let mut s = sig(
                "cookie.flags_missing",
                Severity::Low,
                format!("Cookie {name} lacks {}", missing.join(", ")),
                "Missing cookie flags make session theft through script injection, network interception or cross-site requests easier.",
            );
            s.excerpt = Some(format!(
                "Set-Cookie: {}",
                c.chars().take(160).collect::<String>()
            ));
            s.key = Some(name);
            out.push(s);
        }
    }
    let _ = status;
    out
}

/// security.txt presence (RFC 9116). Informational either way.
pub fn security_txt(status: u16, body: &[u8]) -> Signal {
    let text = String::from_utf8_lossy(body);
    if status == 200 && text.to_ascii_lowercase().contains("contact:") {
        let mut s = sig(
            "meta.security_txt",
            Severity::Info,
            "security.txt is published",
            "The site states how to report security issues.",
        );
        s.excerpt = text
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with("contact:"))
            .map(|l| l.chars().take(120).collect());
        s
    } else {
        sig(
            "meta.security_txt_missing",
            Severity::Info,
            "No security.txt",
            "/.well-known/security.txt is missing; check the program page for how to report.",
        )
    }
}

/// Inspect a page's login form(s) without submitting anything (T1 auth review).
/// `action_key` is the canonical key of the form's action endpoint.
pub fn login_form(
    page_url: &url::Url,
    html: &str,
    headers: &[(String, String)],
    action_key: &str,
) -> Vec<Signal> {
    let doc = Html::parse_document(html);
    let forms = Selector::parse("form").expect("static selector");
    let inputs = Selector::parse("input").expect("static selector");
    let mut out = Vec::new();
    let mut matched = false;
    for f in doc.select(&forms) {
        let el = f.value();
        let action = el.attr("action").unwrap_or("");
        let Ok(abs) = page_url.join(action) else {
            continue;
        };
        let key = crate::canonical_key(&abs);
        if key != action_key {
            continue;
        }
        let fields: Vec<_> = f.select(&inputs).collect();
        if !fields.iter().any(|i| {
            i.value()
                .attr("type")
                .is_some_and(|t| t.eq_ignore_ascii_case("password"))
        }) {
            continue;
        }
        matched = true;
        let method = el.attr("method").unwrap_or("get").to_ascii_uppercase();
        if abs.scheme() != "https" || page_url.scheme() != "https" {
            out.push(sig(
                "auth.credentials_plain_http",
                Severity::High,
                "Login form sends passwords without TLS",
                format!(
                    "The form on {} posts to {} over plain HTTP; passwords can be read in transit.",
                    crate::canonical_key(page_url),
                    key
                ),
            ));
        }
        if method == "GET" {
            out.push(sig(
                "auth.password_in_url",
                Severity::Medium,
                "Login form uses GET",
                "Passwords would be placed in the URL, where they end up in logs, history and Referer headers.",
            ));
        }
        let token_like = |n: &str| {
            let n = n.to_ascii_lowercase();
            ["csrf", "xsrf", "token", "nonce", "authenticity"]
                .iter()
                .any(|t| n.contains(t))
        };
        let has_token = fields.iter().any(|i| {
            i.value()
                .attr("type")
                .is_some_and(|t| t.eq_ignore_ascii_case("hidden"))
                && i.value().attr("name").is_some_and(token_like)
        });
        if method == "POST" && !has_token {
            out.push(sig(
                "auth.no_csrf_token",
                Severity::Low,
                "No anti-CSRF token in the login form",
                "No hidden token field was found. Login CSRF may be possible unless the site uses SameSite cookies or other checks.",
            ));
        }
    }
    if matched {
        let cc = header(headers, "cache-control")
            .unwrap_or("")
            .to_ascii_lowercase();
        if !cc.contains("no-store") {
            out.push(sig(
                "auth.login_page_cacheable",
                Severity::Info,
                "Login page may be cached",
                "Cache-Control does not include no-store; shared or browser caches may keep the page.",
            ));
        }
    }
    out
}

const ERROR_MARKERS: &[&str] = &[
    "Traceback (most recent call last)",
    "Exception in thread",
    "at java.",
    "at System.",
    "stack trace:",
    "SQLSTATE[",
    "syntax error at or near",
    "ORA-0",
    "Microsoft OLE DB",
    "Warning: mysql_",
    "Fatal error: Uncaught",
];

/// An API response fetched without credentials (T1 API review).
/// `origin_probe` is the inert Origin header value that was sent.
pub fn api_response(
    status: u16,
    headers: &[(String, String)],
    body: &[u8],
    origin_probe: &str,
) -> Vec<Signal> {
    let mut out = Vec::new();
    let acao = header(headers, "access-control-allow-origin");
    let creds = header(headers, "access-control-allow-credentials")
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"));
    match acao {
        Some(o) if o.trim() == origin_probe => {
            let mut s = sig(
                "cors.origin_reflected",
                if creds {
                    Severity::High
                } else {
                    Severity::Medium
                },
                "CORS reflects any Origin",
                if creds {
                    "The API echoed an arbitrary Origin and allows credentials: any website could read responses with the visitor's session."
                } else {
                    "The API echoed an arbitrary Origin. Without credentials this exposes only public data, but the policy is unsafe."
                },
            );
            s.excerpt = Some(format!(
                "Access-Control-Allow-Origin: {o}{}",
                if creds {
                    " / Allow-Credentials: true"
                } else {
                    ""
                }
            ));
            out.push(s);
        }
        Some(o) if o.trim() == "*" => {
            let mut s = sig("cors.wildcard", Severity::Info, "CORS allows any origin", "Any website can read this API's responses (credentials are not sent with a wildcard).");
            s.excerpt = Some("Access-Control-Allow-Origin: *".into());
            out.push(s);
        }
        _ => {}
    }
    let text = String::from_utf8_lossy(body);
    if let Some(m) = ERROR_MARKERS.iter().find(|m| text.contains(**m)) {
        let mut s = sig(
            "api.verbose_error",
            Severity::Medium,
            "Response contains an internal error trace",
            "Stack traces and database errors reveal internals and often point at injectable code paths.",
        );
        s.excerpt = Some(snippet(&text, m, 60));
        out.push(s);
    }
    let json =
        header(headers, "content-type").is_some_and(|c| c.to_ascii_lowercase().contains("json"));
    if (200..300).contains(&status) && json && body.len() > 2 {
        out.push(sig(
            "api.unauthenticated_access",
            Severity::Info,
            "API returns data without authentication",
            "The endpoint answered with JSON to a request without any credentials. Review whether this data is meant to be public.",
        ));
    }
    out
}

/// Up to `ctx` characters around the first occurrence of `needle`.
pub fn snippet(text: &str, needle: &str, ctx: usize) -> String {
    match text.find(needle) {
        Some(i) => {
            let start = text[..i]
                .char_indices()
                .rev()
                .nth(ctx)
                .map_or(0, |(j, _)| j);
            let end = text[i + needle.len()..]
                .char_indices()
                .nth(ctx)
                .map_or(text.len(), |(j, _)| i + needle.len() + j);
            text[start..end].replace(['\n', '\r'], " ")
        }
        None => String::new(),
    }
}

/// The inert canary host used by redirect probes. `.invalid` never resolves
/// (RFC 6761), so neither the browser nor the target can ever reach it.
pub const CANARY_HOST: &str = "hound-canary.invalid";

/// Redirect probe result for one parameter (T3).
pub fn redirect_probe(
    param: &str,
    canary_url: &str,
    status: u16,
    location: Option<&str>,
    body: &[u8],
) -> Option<Signal> {
    if (300..400).contains(&status) && location.is_some_and(|l| l.contains(CANARY_HOST)) {
        let mut s = sig(
            "redirect.open",
            Severity::High,
            format!("Open redirect through {param}"),
            format!("Setting {param} to an external URL made the server redirect there (HTTP {status}). The redirect was not followed."),
        );
        s.excerpt = Some(format!(
            "Location: {}",
            location.unwrap_or("").chars().take(120).collect::<String>()
        ));
        s.key = Some(param.to_owned());
        return Some(s);
    }
    let text = String::from_utf8_lossy(body);
    if text.contains(canary_url) {
        let lower = text.to_ascii_lowercase();
        let in_nav = [
            "http-equiv=\"refresh\"",
            "location.href",
            "location.replace",
            "window.location",
        ]
        .iter()
        .any(|m| lower.contains(m));
        let mut s = sig(
            if in_nav {
                "redirect.client_side"
            } else {
                "redirect.reflected_url"
            },
            if in_nav {
                Severity::Medium
            } else {
                Severity::Low
            },
            if in_nav {
                format!("Possible client-side redirect through {param}")
            } else {
                format!("{param} URL is reflected in the page")
            },
            if in_nav {
                "The external URL appears in the page next to script or meta-refresh navigation; the browser may follow it."
            } else {
                "The external URL is written into the page (e.g. a link). Check whether it is used for navigation."
            },
        );
        s.excerpt = Some(snippet(&text, canary_url, 50));
        s.key = Some(param.to_owned());
        return Some(s);
    }
    None
}

/// Reflection probe result for one parameter (T3). `token` is the inert
/// marker; `probe` is the full value sent (token + `'"<>`).
pub fn reflection_probe(
    param: &str,
    token: &str,
    probe: &str,
    body: &[u8],
    headers: &[(String, String)],
) -> Option<Signal> {
    let text = String::from_utf8_lossy(body);
    if !text.contains(token) {
        return None;
    }
    let raw = text.contains(probe);
    let in_script = {
        let lower = text.to_ascii_lowercase();
        let pos = lower.find(&token.to_ascii_lowercase()).unwrap_or(0);
        let open = lower[..pos].rfind("<script");
        let close = lower[..pos].rfind("</script");
        open.is_some() && open > close
    };
    let html = is_html(headers);
    let mut s = if raw && html {
        sig(
            "input.reflected_unencoded",
            if in_script { Severity::High } else { Severity::Medium },
            format!("{param} is reflected without HTML encoding"),
            format!(
                "The characters ' \" < > came back unchanged{}. This is a strong signal for cross-site scripting; it still needs verification.",
                if in_script { " inside a <script> block" } else { "" }
            ),
        )
    } else {
        sig(
            "input.reflected_encoded",
            Severity::Info,
            format!("{param} is reflected (encoded)"),
            if html {
                "The value is echoed back with special characters encoded."
            } else {
                "The value is echoed back in a non-HTML response."
            },
        )
    };
    s.excerpt = Some(snippet(&text, token, 40));
    s.key = Some(param.to_owned());
    Some(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect()
    }
    fn kinds(v: &[Signal]) -> Vec<&'static str> {
        v.iter().map(|s| s.kind).collect()
    }

    #[test]
    fn headers_flag_missing_protections_and_cookie_flags() {
        let s = security_headers(
            true,
            200,
            &h(&[
                ("Content-Type", "text/html"),
                ("Server", "nginx/1.18.0"),
                ("Set-Cookie", "sid=«redacted»; Path=/"),
                (
                    "Set-Cookie",
                    "pref=«redacted»; Secure; HttpOnly; SameSite=Lax",
                ),
            ]),
        );
        let k = kinds(&s);
        for want in [
            "header.hsts_missing",
            "header.csp_missing",
            "header.framing_allowed",
            "header.nosniff_missing",
            "header.referrer_policy_missing",
            "header.version_disclosure",
            "cookie.flags_missing",
        ] {
            assert!(k.contains(&want), "{want} missing from {k:?}");
        }
        let cookie: Vec<_> = s
            .iter()
            .filter(|x| x.kind == "cookie.flags_missing")
            .collect();
        assert_eq!(cookie.len(), 1, "only the cookie without flags");
        assert!(cookie[0].title.contains("sid") && cookie[0].title.contains("Secure"));
        assert!(
            !cookie[0].excerpt.as_ref().unwrap().contains("=a"),
            "cookie values never appear"
        );

        let good = security_headers(
            true,
            200,
            &h(&[
                ("Content-Type", "text/html"),
                ("Strict-Transport-Security", "max-age=63072000"),
                (
                    "Content-Security-Policy",
                    "default-src 'self'; frame-ancestors 'none'",
                ),
                ("X-Content-Type-Options", "nosniff"),
                ("Referrer-Policy", "no-referrer"),
                ("Server", "nginx"),
            ]),
        );
        assert!(good.is_empty(), "{:?}", kinds(&good));
    }

    #[test]
    fn plain_http_is_reported_instead_of_hsts() {
        let k = kinds(&security_headers(
            false,
            200,
            &h(&[("Content-Type", "application/json")]),
        ));
        assert!(k.contains(&"transport.plain_http") && !k.contains(&"header.hsts_missing"));
        assert!(
            !k.contains(&"header.csp_missing"),
            "CSP only matters for HTML"
        );
    }

    #[test]
    fn login_form_checks() {
        let page = url::Url::parse("http://lab.test/account").unwrap();
        let html = r#"<form action="/account/login" method="post"><input name="email"><input name="password" type="password"></form>
                      <form action="/search"><input name="q"></form>"#;
        let k = kinds(&login_form(
            &page,
            html,
            &[],
            "http://lab.test/account/login",
        ));
        assert_eq!(
            k,
            vec![
                "auth.credentials_plain_http",
                "auth.no_csrf_token",
                "auth.login_page_cacheable"
            ]
        );

        let page = url::Url::parse("https://lab.test/account").unwrap();
        let html = r#"<form action="/account/login" method="post"><input type="hidden" name="csrf_token"><input name="pw" type="password"></form>"#;
        let k = kinds(&login_form(
            &page,
            html,
            &h(&[("Cache-Control", "no-store")]),
            "https://lab.test/account/login",
        ));
        assert!(k.is_empty(), "{k:?}");

        let html = r#"<form action="/account/login"><input name="pw" type="password"></form>"#;
        assert!(kinds(&login_form(
            &page,
            html,
            &h(&[("Cache-Control", "no-store")]),
            "https://lab.test/account/login"
        ))
        .contains(&"auth.password_in_url"));
        assert!(
            login_form(&page, html, &[], "https://lab.test/other").is_empty(),
            "only the targeted form"
        );
    }

    #[test]
    fn api_checks() {
        let o = "https://hound-origin.invalid";
        let k = kinds(&api_response(
            200,
            &h(&[
                ("Content-Type", "application/json"),
                ("Access-Control-Allow-Origin", o),
                ("Access-Control-Allow-Credentials", "true"),
            ]),
            br#"{"users":[1]}"#,
            o,
        ));
        assert_eq!(
            k,
            vec!["cors.origin_reflected", "api.unauthenticated_access"]
        );
        let s = api_response(
            500,
            &h(&[("Content-Type", "text/html")]),
            b"<pre>Traceback (most recent call last):\n  File x</pre>",
            o,
        );
        assert_eq!(s[0].kind, "api.verbose_error");
        assert!(
            api_response(401, &h(&[("Content-Type", "application/json")]), b"{}", o).is_empty()
        );
    }

    #[test]
    fn redirect_probe_detects_server_and_client_redirects() {
        let c = "https://hound-canary.invalid/r/abc";
        assert_eq!(
            redirect_probe("next", c, 302, Some(c), b"").unwrap().kind,
            "redirect.open"
        );
        assert!(redirect_probe("next", c, 302, Some("/home"), b"").is_none());
        let body = format!(r#"<script>window.location = "{c}";</script>"#);
        assert_eq!(
            redirect_probe("next", c, 200, None, body.as_bytes())
                .unwrap()
                .kind,
            "redirect.client_side"
        );
        let body = format!(r#"<a href="{c}">back</a>"#);
        assert_eq!(
            redirect_probe("next", c, 200, None, body.as_bytes())
                .unwrap()
                .kind,
            "redirect.reflected_url"
        );
    }

    #[test]
    fn reflection_probe_distinguishes_encoding_and_context() {
        let t = "hnd0123456789";
        let p = format!("{t}'\"<>");
        let html = h(&[("Content-Type", "text/html")]);
        let raw = format!("<p>You searched {p}</p>");
        let s = reflection_probe("q", t, &p, raw.as_bytes(), &html).unwrap();
        assert_eq!(
            (s.kind, s.severity),
            ("input.reflected_unencoded", Severity::Medium)
        );
        let script = format!("<script>var q = '{p}';</script>");
        assert_eq!(
            reflection_probe("q", t, &p, script.as_bytes(), &html)
                .unwrap()
                .severity,
            Severity::High
        );
        let enc = format!("<p>{t}&#39;&quot;&lt;&gt;</p>");
        assert_eq!(
            reflection_probe("q", t, &p, enc.as_bytes(), &html)
                .unwrap()
                .kind,
            "input.reflected_encoded"
        );
        assert!(reflection_probe("q", t, &p, b"<p>nothing</p>", &html).is_none());
    }
}
