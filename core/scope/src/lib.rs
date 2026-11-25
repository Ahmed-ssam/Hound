//! Scope target canonicalization and matching.
//!
//! One canonicalizer (the WHATWG `url` parser) is used for every host HOUND
//! reasons about, so policy rules and checked URLs can't disagree on what a
//! host string means (THREAT_MODEL T-5).

use hound_types::policy::{CompiledPolicy, ScopeCheck, ScopeTarget};
use url::{Host, Url};

/// Parse a scope pattern: `example.com`, `*.example.com`, `https://example.com:8443/api/`,
/// `api.example.com/v2`. IP literals are allowed only as exact targets.
pub fn parse_target(input: &str) -> Result<ScopeTarget, String> {
    let s = input.trim();
    if s.is_empty() {
        return Err("empty target".into());
    }
    if s.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("target contains whitespace".into());
    }
    let lower = s.to_ascii_lowercase();
    let (scheme_given, rest) = match lower.find("://") {
        Some(i) => {
            let scheme = &lower[..i];
            if scheme != "http" && scheme != "https" {
                return Err(format!("unsupported scheme {scheme:?}"));
            }
            (true, &s[i + 3..])
        }
        None => (false, s),
    };
    let (wildcard, rest) = match rest.strip_prefix("*.") {
        Some(r) => (true, r),
        None => (false, rest),
    };
    if rest.contains('*') {
        return Err("only a leading `*.` wildcard is supported".into());
    }
    let scheme = if scheme_given {
        &lower[..lower.find("://").unwrap_or(0)]
    } else {
        "https"
    };
    let url = Url::parse(&format!("{scheme}://{rest}"))
        .map_err(|e| format!("not a valid host or URL: {e}"))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err("targets must not contain credentials (user@host)".into());
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err("targets must not contain a query or fragment".into());
    }
    let host = match url.host() {
        Some(Host::Domain(d)) => {
            let d = d.trim_end_matches('.').to_owned();
            if d.is_empty() || (!d.contains('.') && d != "localhost") {
                return Err(format!("{d:?} is not a fully qualified host name"));
            }
            d
        }
        Some(Host::Ipv4(ip)) if !wildcard => ip.to_string(),
        Some(Host::Ipv6(ip)) if !wildcard => format!("[{ip}]"),
        Some(_) => return Err("wildcards cannot be applied to IP addresses".into()),
        None => return Err("missing host".into()),
    };
    let path = url.path();
    let path_prefix = if path.is_empty() || path == "/" {
        None
    } else {
        Some(path.to_owned())
    };
    Ok(ScopeTarget {
        host,
        wildcard,
        port: url.port(),
        path_prefix,
    })
}

/// True if a wildcard target would span unrelated owners (`*.co.uk`, `*.github.io`):
/// the wildcard's base is itself a public suffix (ICANN or private section of the
/// Public Suffix List compiled into the `psl` crate).
pub fn is_overly_broad(t: &ScopeTarget) -> bool {
    t.wildcard && (!t.host.contains('.') || psl::suffix_str(&t.host) == Some(t.host.as_str()))
}

/// Registrable domain (eTLD+1) used to key per-site rate limits; falls back to the host.
pub fn registrable_domain(host: &str) -> String {
    psl::domain_str(host).unwrap_or(host).to_owned()
}

/// A concrete request location parsed from a full URL (query and fragment allowed
/// and ignored for scope; the canonical `Url` is kept for the request itself).
#[derive(Debug, Clone, PartialEq)]
pub struct Location {
    pub url: Url,
    pub target: ScopeTarget,
    pub is_ip_literal: bool,
}

/// Canonicalize a request URL with the same rules as policy targets.
/// Requires an explicit http(s) scheme; rejects credentials and wildcards.
pub fn parse_location(input: &str) -> Result<Location, String> {
    // No trimming: a request URL with stray whitespace or control characters is
    // malformed and fails closed instead of being silently repaired.
    let s = input;
    if s.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("URL contains whitespace or control characters".into());
    }
    let url = Url::parse(s).map_err(|e| format!("not a valid URL: {e}"))?;
    if url.scheme() != "http" && url.scheme() != "https" {
        return Err(format!("unsupported scheme {:?}", url.scheme()));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("URLs must not contain credentials (user@host)".into());
    }
    let (host, is_ip_literal) = match url.host() {
        Some(Host::Domain(d)) => {
            let d = d.trim_end_matches('.').to_owned();
            if d.is_empty() || (!d.contains('.') && d != "localhost") {
                return Err(format!("{d:?} is not a fully qualified host name"));
            }
            (d, false)
        }
        Some(Host::Ipv4(ip)) => (ip.to_string(), true),
        Some(Host::Ipv6(ip)) => (format!("[{ip}]"), true),
        None => return Err("missing host".into()),
    };
    let path = url.path();
    let path_prefix = if path.is_empty() || path == "/" {
        None
    } else {
        Some(path.to_owned())
    };
    Ok(Location {
        target: ScopeTarget {
            host,
            wildcard: false,
            port: url.port(),
            path_prefix,
        },
        url,
        is_ip_literal,
    })
}

/// Inclusion matching is stricter than exclusion matching: an in-scope target
/// without an explicit port covers only the scheme's default port, so
/// `example.com` does not silently authorize `example.com:8080`.
pub fn includes(target: &ScopeTarget, loc: &ScopeTarget) -> bool {
    if target.port.is_none() && loc.port.is_some() {
        return false;
    }
    host_and_port(target, loc) && path_under(target, loc, false)
}

/// Does `target` cover the concrete (non-wildcard) location `loc`?
/// Used for exclusions: a port-less exclusion covers every port.
pub fn covers(target: &ScopeTarget, loc: &ScopeTarget) -> bool {
    host_and_port(target, loc) && path_under(target, loc, true)
}

fn host_and_port(target: &ScopeTarget, loc: &ScopeTarget) -> bool {
    let host_ok = if target.wildcard {
        loc.host.len() > target.host.len() + 1
            && loc.host.ends_with(&target.host)
            && loc.host.as_bytes()[loc.host.len() - target.host.len() - 1] == b'.'
    } else {
        loc.host == target.host
    };
    if !host_ok {
        return false;
    }
    if let Some(p) = target.port {
        if loc.port != Some(p) {
            return false;
        }
    }
    true
}

/// Path containment on segment boundaries. `lenient` (used for exclusions)
/// also treats `/dir` as inside an excluded `/dir/`: exclusions are read broadly,
/// inclusions narrowly.
fn path_under(target: &ScopeTarget, loc: &ScopeTarget, lenient: bool) -> bool {
    match &target.path_prefix {
        None => true,
        Some(prefix) => {
            let path = loc.path_prefix.as_deref().unwrap_or("/");
            path == prefix
                || (lenient && prefix.ends_with('/') && path == prefix.trim_end_matches('/'))
                || (path.starts_with(prefix.as_str())
                    && (prefix.ends_with('/') || path.as_bytes().get(prefix.len()) == Some(&b'/')))
        }
    }
}

/// Dry-run scope check of a URL or host against a compiled policy.
/// Exclusions always win over inclusions; anything unlisted is out of scope.
pub fn check(policy: &CompiledPolicy, input: &str) -> ScopeCheck {
    let loc = match parse_target(input) {
        Ok(t) if t.wildcard => {
            return ScopeCheck::Invalid {
                reason: "check a concrete host, not a wildcard".into(),
            }
        }
        Ok(t) => t,
        Err(reason) => return ScopeCheck::Invalid { reason },
    };
    if let Some(t) = policy.exclude.iter().find(|t| covers(t, &loc)) {
        return ScopeCheck::Excluded { matched: t.clone() };
    }
    if let Some(t) = policy.include.iter().find(|t| includes(t, &loc)) {
        return ScopeCheck::InScope { matched: t.clone() };
    }
    ScopeCheck::NotListed
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(s: &str) -> ScopeTarget {
        parse_target(s).unwrap_or_else(|e| panic!("{s}: {e}"))
    }

    #[test]
    fn canonicalizes() {
        assert_eq!(t("Example.COM.").to_string(), "example.com");
        assert_eq!(t("*.Example.com").to_string(), "*.example.com");
        assert_eq!(
            t("https://api.example.com:443/").to_string(),
            "api.example.com",
            "default port dropped"
        );
        assert_eq!(
            t("https://api.example.com:8443/v2/").to_string(),
            "api.example.com:8443/v2/"
        );
        assert_eq!(t("api.example.com/v2").path_prefix.as_deref(), Some("/v2"));
        assert_eq!(
            t("bücher.example").host,
            "xn--bcher-kva.example",
            "IDNA to punycode"
        );
        assert_eq!(t("192.168.0.1").host, "192.168.0.1");
    }

    #[test]
    fn rejects_dangerous_or_ambiguous_input() {
        for bad in [
            "",
            "https://allowed.com@evil.com",
            "ftp://example.com",
            "javascript:alert(1)",
            "exa mple.com",
            "*.192.168.0.1",
            "a.*.example.com",
            "localhostish",
            "https://example.com/?q=1",
        ] {
            assert!(parse_target(bad).is_err(), "{bad} should be rejected");
        }
    }

    #[test]
    fn wildcard_covers_subdomains_not_apex_or_lookalikes() {
        let w = t("*.example.com");
        assert!(covers(&w, &t("a.example.com")));
        assert!(covers(&w, &t("a.b.example.com")));
        assert!(!covers(&w, &t("example.com")), "apex is not covered by *.");
        assert!(!covers(&w, &t("badexample.com")));
        assert!(!covers(&w, &t("example.com.evil.net")));
    }

    #[test]
    fn path_prefix_respects_segment_boundaries() {
        let p = t("example.com/api");
        assert!(covers(&p, &t("example.com/api")));
        assert!(covers(&p, &t("example.com/api/v1")));
        assert!(!covers(&p, &t("example.com/apiary")));
        assert!(!covers(&p, &t("example.com")));
    }

    #[test]
    fn exclusion_wins_and_unlisted_is_out() {
        let policy = CompiledPolicy {
            schema: 1,
            include: vec![t("*.example.com")],
            exclude: vec![t("admin.example.com")],
            prohibited: vec![],
            max_rps: None,
            required_headers: vec![],
            rule_ids: vec![],
        };
        assert!(matches!(
            check(&policy, "https://shop.example.com/x"),
            ScopeCheck::InScope { .. }
        ));
        assert!(matches!(
            check(&policy, "admin.example.com"),
            ScopeCheck::Excluded { .. }
        ));
        assert!(matches!(
            check(&policy, "example.com"),
            ScopeCheck::NotListed
        ));
        assert!(matches!(check(&policy, "other.org"), ScopeCheck::NotListed));
        assert!(matches!(
            check(&policy, "https://shop.example.com@evil.org"),
            ScopeCheck::Invalid { .. }
        ));
    }

    #[test]
    fn includes_require_explicit_ports_excludes_do_not() {
        let inc = t("example.com");
        let exc = t("admin.example.com");
        assert!(includes(&inc, &t("example.com")));
        assert!(
            !includes(&inc, &t("example.com:8080")),
            "non-default port needs an explicit rule"
        );
        assert!(includes(&t("example.com:8080"), &t("example.com:8080")));
        assert!(
            covers(&exc, &t("admin.example.com:8443")),
            "exclusion covers every port"
        );
    }

    #[test]
    fn locations_canonicalize_like_targets() {
        let l = parse_location("HTTPS://App.Example.COM.:443/a/../admin?x=1#f").unwrap();
        assert_eq!(l.target.to_string(), "app.example.com/admin");
        assert_eq!(l.url.query(), Some("x=1"));
        assert!(
            parse_location("http://2130706433/").unwrap().is_ip_literal,
            "decimal IPv4 is an IP literal"
        );
        assert_eq!(
            parse_location("http://0x7f.1/").unwrap().target.host,
            "127.0.0.1"
        );
        for bad in [
            "https://a.com@b.com/",
            "ftp://a.com/",
            "//a.com",
            "https://a.com\t/",
            "app.example.com",
            "https://a.com/\n",
            " https://a.com/",
        ] {
            assert!(parse_location(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn registrable_domains() {
        assert_eq!(registrable_domain("a.b.example.co.uk"), "example.co.uk");
        assert_eq!(registrable_domain("x.y.github.io"), "y.github.io");
    }

    #[test]
    fn overly_broad_wildcards() {
        assert!(is_overly_broad(&ScopeTarget {
            host: "com".into(),
            wildcard: true,
            port: None,
            path_prefix: None
        }));
        assert!(is_overly_broad(&t("*.co.uk")));
        assert!(is_overly_broad(&t("*.github.io")));
        assert!(!is_overly_broad(&t("*.example.co.uk")));
        assert!(!is_overly_broad(&t("example.com")));
    }
}
