//! Extracting navigable URLs, forms and inputs from HTML, and the canonical
//! keys used to deduplicate endpoints.

use scraper::{Html, Selector};
use url::Url;

#[derive(Debug, Clone, PartialEq)]
pub enum Found {
    Link(Url),
    Form {
        action: Url,
        method: String,
        fields: Vec<String>,
    },
}

#[derive(Debug, Default)]
pub struct Page {
    pub title: Option<String>,
    pub found: Vec<Found>,
}

fn sel(s: &str) -> Selector {
    Selector::parse(s).expect("valid selector")
}

/// Resolve a reference against the page URL; only http(s), fragment removed.
fn resolve(base: &Url, href: &str) -> Option<Url> {
    let href = href.trim();
    if href.is_empty() || href.starts_with('#') {
        return None;
    }
    let mut u = base.join(href).ok()?;
    if u.scheme() != "http" && u.scheme() != "https" {
        return None;
    }
    u.set_fragment(None);
    Some(u)
}

pub fn extract(html: &str, base: &Url, max_links: usize) -> Page {
    let doc = Html::parse_document(html);
    let mut page = Page {
        title: doc
            .select(&sel("title"))
            .next()
            .map(|t| {
                t.text()
                    .collect::<String>()
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .filter(|t| !t.is_empty()),
        ..Default::default()
    };
    // A <base href> changes how relative links resolve.
    let base = doc
        .select(&sel("base[href]"))
        .next()
        .and_then(|b| b.value().attr("href"))
        .and_then(|h| resolve(base, h))
        .unwrap_or_else(|| base.clone());
    for (selector, attr) in [
        ("a[href]", "href"),
        ("area[href]", "href"),
        ("iframe[src]", "src"),
        ("frame[src]", "src"),
        ("link[rel=alternate][href]", "href"),
    ] {
        for el in doc.select(&sel(selector)) {
            if page.found.len() >= max_links {
                return page;
            }
            if let Some(u) = el.value().attr(attr).and_then(|h| resolve(&base, h)) {
                page.found.push(Found::Link(u));
            }
        }
    }
    for form in doc.select(&sel("form")) {
        if page.found.len() >= max_links {
            break;
        }
        let action = form
            .value()
            .attr("action")
            .and_then(|a| resolve(&base, a))
            .unwrap_or_else(|| {
                let mut b = base.clone();
                b.set_fragment(None);
                b
            });
        let method = form
            .value()
            .attr("method")
            .unwrap_or("get")
            .to_ascii_uppercase();
        let mut fields: Vec<String> = form
            .select(&sel(
                "input[name], select[name], textarea[name], button[name]",
            ))
            .filter_map(|i| i.value().attr("name"))
            .map(|n| n.chars().take(100).collect())
            .collect();
        fields.sort();
        fields.dedup();
        page.found.push(Found::Form {
            action,
            method,
            fields,
        });
    }
    page
}

/// Endpoint identity: scheme, host, port, path and the *names* of query
/// parameters (values dropped), so `/item?id=1` and `/item?id=2` are one endpoint.
pub fn endpoint_key(u: &Url) -> String {
    let mut names: Vec<String> = u.query_pairs().map(|(k, _)| k.into_owned()).collect();
    names.sort();
    names.dedup();
    let host = u
        .host_str()
        .unwrap_or("")
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let port = u.port().map(|p| format!(":{p}")).unwrap_or_default();
    let q = if names.is_empty() {
        String::new()
    } else {
        format!("?{}", names.join("&"))
    };
    format!("{}://{host}{port}{}{q}", u.scheme(), u.path())
}

/// Host node identity: host plus explicit port.
pub fn host_key(u: &Url) -> String {
    let host = u
        .host_str()
        .unwrap_or("")
        .trim_end_matches('.')
        .to_ascii_lowercase();
    match u.port() {
        Some(p) => format!("{host}:{p}"),
        None => host,
    }
}

/// Parameter names in the query string.
pub fn query_params(u: &Url) -> Vec<String> {
    let mut names: Vec<String> = u
        .query_pairs()
        .map(|(k, _)| k.chars().take(100).collect())
        .collect();
    names.sort();
    names.dedup();
    names
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_links_forms_and_title() {
        let base = Url::parse("https://a.example/dir/page").unwrap();
        let p = extract(
            r##"<html><head><title> Hello
              World </title></head><body>
            <a href="other">rel</a><a href="/abs#frag">abs</a><a href="https://b.example/">ext</a>
            <a href="mailto:x@a.example">mail</a><a href="javascript:alert(1)">js</a><a href="#top">top</a>
            <form action="/login" method="post"><input name="user"><input name="pass" type="password"><input type="submit"></form>
            <iframe src="/frame"></iframe></body></html>"##,
            &base,
            100,
        );
        assert_eq!(p.title.as_deref(), Some("Hello World"));
        let links: Vec<String> = p
            .found
            .iter()
            .filter_map(|f| {
                if let Found::Link(u) = f {
                    Some(u.to_string())
                } else {
                    None
                }
            })
            .collect();
        assert_eq!(
            links,
            [
                "https://a.example/dir/other",
                "https://a.example/abs",
                "https://b.example/",
                "https://a.example/frame"
            ]
        );
        assert!(p.found.contains(&Found::Form {
            action: Url::parse("https://a.example/login").unwrap(),
            method: "POST".into(),
            fields: vec!["pass".into(), "user".into()]
        }));
    }

    #[test]
    fn base_href_and_limits() {
        let base = Url::parse("https://a.example/x/").unwrap();
        let p = extract(
            r#"<base href="https://a.example/root/"><a href="y">1</a><a href="z">2</a>"#,
            &base,
            1,
        );
        assert_eq!(
            p.found,
            [Found::Link(Url::parse("https://a.example/root/y").unwrap())]
        );
    }

    #[test]
    fn endpoint_keys_ignore_query_values() {
        let a = Url::parse("https://A.example/item?id=1&sort=x").unwrap();
        let b = Url::parse("https://a.example/item?sort=y&id=2").unwrap();
        assert_eq!(endpoint_key(&a), endpoint_key(&b));
        assert_eq!(endpoint_key(&a), "https://a.example/item?id&sort");
        assert_ne!(
            endpoint_key(&a),
            endpoint_key(&Url::parse("https://a.example/item").unwrap())
        );
        assert_eq!(
            host_key(&Url::parse("http://127.0.0.1:8080/x").unwrap()),
            "127.0.0.1:8080"
        );
    }
}
