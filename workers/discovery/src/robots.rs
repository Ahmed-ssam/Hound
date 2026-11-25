//! Minimal robots.txt support. HOUND honours robots.txt during discovery:
//! a site's crawl preferences are respected even when a path is in scope.

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Robots {
    /// (allow, pattern) pairs from the group that applies to HOUND.
    rules: Vec<(bool, String)>,
    pub sitemaps: Vec<String>,
}

const AGENT: &str = "hound";

/// A User-agent group: the agents it names and its (allow, pattern) rules.
type Group = (Vec<String>, Vec<(bool, String)>);

impl Robots {
    pub fn parse(text: &str) -> Self {
        // Groups: consecutive User-agent lines followed by rules.
        let mut groups: Vec<Group> = Vec::new();
        let mut sitemaps = Vec::new();
        let mut in_rules = false;
        for raw in text.lines().take(5000) {
            let line = raw.split('#').next().unwrap_or("").trim();
            let Some((k, v)) = line.split_once(':') else {
                continue;
            };
            let (k, v) = (k.trim().to_ascii_lowercase(), v.trim());
            match k.as_str() {
                "user-agent" => {
                    if in_rules || groups.is_empty() {
                        groups.push((vec![], vec![]));
                        in_rules = false;
                    }
                    if let Some(g) = groups.last_mut() {
                        g.0.push(v.to_ascii_lowercase());
                    }
                }
                "allow" | "disallow" => {
                    in_rules = true;
                    if let Some(g) = groups.last_mut() {
                        // An empty Disallow means "allow everything" and adds no rule.
                        if !v.is_empty() {
                            g.1.push((k == "allow", v.to_owned()));
                        }
                    }
                }
                "sitemap" => sitemaps.push(v.to_owned()),
                _ => {}
            }
        }
        let specific: Vec<(bool, String)> = groups
            .iter()
            .filter(|g| g.0.iter().any(|a| a.contains(AGENT)))
            .flat_map(|g| g.1.clone())
            .collect();
        let rules = if !specific.is_empty()
            || groups.iter().any(|g| g.0.iter().any(|a| a.contains(AGENT)))
        {
            specific
        } else {
            groups
                .iter()
                .filter(|g| g.0.iter().any(|a| a == "*"))
                .flat_map(|g| g.1.clone())
                .collect()
        };
        Self { rules, sitemaps }
    }

    /// Longest matching rule wins; on a tie, Allow wins (RFC 9309).
    pub fn allowed(&self, path_and_query: &str) -> bool {
        let mut best: Option<(usize, bool)> = None;
        for (allow, pat) in &self.rules {
            if matches(pat, path_and_query) {
                let len = pat.len();
                best = match best {
                    Some((l, a)) if l > len || (l == len && a) => Some((l, a)),
                    _ => Some((len, *allow)),
                };
            }
        }
        best.is_none_or(|(_, a)| a)
    }
}

/// robots.txt pattern match: prefix match with `*` wildcards and a `$` end anchor.
fn matches(pattern: &str, path: &str) -> bool {
    let (pat, anchored) = match pattern.strip_suffix('$') {
        Some(p) => (p, true),
        None => (pattern, false),
    };
    let parts: Vec<&str> = pat.split('*').collect();
    let mut pos = 0;
    for (i, part) in parts.iter().enumerate() {
        if i == 0 {
            if !path.starts_with(part) {
                return false;
            }
            pos = part.len();
        } else {
            match path[pos..].find(part) {
                Some(j) => pos += j + part.len(),
                None => return false,
            }
        }
    }
    !anchored || pos == path.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn star_group_rules() {
        let r = Robots::parse("User-agent: *\nDisallow: /admin\nAllow: /admin/public\nSitemap: https://a.example/sitemap.xml\n");
        assert!(!r.allowed("/admin/users"));
        assert!(r.allowed("/admin/public/x"), "longer allow wins");
        assert!(r.allowed("/"));
        assert_eq!(r.sitemaps, ["https://a.example/sitemap.xml"]);
    }

    #[test]
    fn specific_group_replaces_star() {
        let r =
            Robots::parse("User-agent: *\nDisallow: /\n\nUser-agent: HOUND\nDisallow: /private\n");
        assert!(r.allowed("/public"), "the HOUND group applies, not *");
        assert!(!r.allowed("/private/a"));
    }

    #[test]
    fn wildcards_and_anchors() {
        let r =
            Robots::parse("User-agent: *\nDisallow: /*.pdf$\nDisallow: /tmp*/cache\nDisallow:\n");
        assert!(!r.allowed("/docs/a.pdf"));
        assert!(r.allowed("/docs/a.pdf?x=1"), "$ anchors the end");
        assert!(!r.allowed("/tmp1/cache/x"));
        assert!(r.allowed("/tmp1/other"));
    }

    #[test]
    fn empty_or_missing_robots_allows_everything() {
        assert!(Robots::parse("").allowed("/anything"));
        assert!(Robots::parse("User-agent: *\nDisallow:\n").allowed("/x"));
    }
}
