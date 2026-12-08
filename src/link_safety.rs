//! What the reader does before a link of a message opens: shows where it
//! really goes, and asks first when the link text claims another place or the
//! address could pass for one the reader knows.

use url::Url;

/// How many characters of an address the hover bar and the dialog show.
const LABEL_LIMIT: usize = 72;
const ADDRESS_LIMIT: usize = 300;

/// What to do with a link the reader clicked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// Open it.
    Open,
    /// Ask first; the address to show, in its ASCII form.
    Confirm(String),
}

/// Whether a web link needs a confirmation. `texts` is what the message shows
/// for the link. Other kinds of link, which hand the address to the mail
/// composer or the phone, open as they are.
pub(crate) fn assess(url: &str, texts: &[String]) -> Verdict {
    let Ok(parsed) = Url::parse(url.trim()) else {
        return Verdict::Open;
    };
    if !matches!(parsed.scheme(), "http" | "https") {
        return Verdict::Open;
    }
    let Some(host) = parsed.host_str() else {
        return Verdict::Open;
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    // The parser turns a name with other characters into its `xn--` form, so
    // this also catches names that mix scripts.
    let unusual = host.split('.').any(|label| label.starts_with("xn--"));
    let misleading = texts
        .iter()
        .filter_map(|text| shown_host(text))
        .any(|shown| registrable(&shown) != registrable(&host));
    if unusual || misleading {
        Verdict::Confirm(truncate(parsed.as_str(), ADDRESS_LIMIT))
    } else {
        Verdict::Open
    }
}

/// The short form of a link's destination for the bar under the message:
/// scheme, host and path, with the host in its ASCII form.
pub(crate) fn hover_label(url: &str) -> String {
    let url = url.trim();
    let Ok(parsed) = Url::parse(url) else {
        return truncate(url, LABEL_LIMIT);
    };
    let label = match parsed.host_str() {
        Some(host) => {
            let port = parsed
                .port()
                .map(|port| format!(":{port}"))
                .unwrap_or_default();
            format!("{}://{host}{port}{}", parsed.scheme(), parsed.path())
        }
        None => parsed.as_str().to_owned(),
    };
    truncate(&label, LABEL_LIMIT)
}

fn truncate(text: &str, limit: usize) -> String {
    if text.chars().count() <= limit {
        return text.to_owned();
    }
    let mut short: String = text.chars().take(limit.saturating_sub(1)).collect();
    short.push('\u{2026}');
    short
}

/// The host of the address or domain a link's text shows, if it shows one.
fn shown_host(text: &str) -> Option<String> {
    text.split_whitespace().find_map(|word| {
        let word = word.trim_matches(|c: char| {
            matches!(
                c,
                '<' | '>' | '(' | ')' | '[' | ']' | '"' | '\'' | ',' | ';' | '\u{201c}' | '\u{201d}'
            )
        });
        let word = word.trim_end_matches(['.', ':', '!', '?']);
        let lower = word.to_ascii_lowercase();
        let explicit = lower.starts_with("http://") || lower.starts_with("https://");
        if !explicit && !lower.starts_with("www.") && !domain_like(word, text) {
            return None;
        }
        let parsed = if explicit {
            Url::parse(word)
        } else {
            Url::parse(&format!("https://{word}"))
        }
        .ok()?;
        let host = parsed
            .host_str()?
            .trim_end_matches('.')
            .to_ascii_lowercase();
        host.contains('.').then_some(host)
    })
}

/// A lone word such as `example.com/login`: a name with a public suffix.
fn domain_like(word: &str, text: &str) -> bool {
    if text.split_whitespace().count() != 1 || word.contains('@') {
        return false;
    }
    let name = word.split(['/', '?', '#', ':']).next().unwrap_or("");
    name.contains('.')
        && name
            .chars()
            .all(|c| c.is_alphanumeric() || c == '.' || c == '-')
        && psl::suffix(name.to_ascii_lowercase().as_bytes())
            .is_some_and(|suffix| suffix.typ().is_some())
}

/// The domain a name belongs to, as its registrar sells it.
fn registrable(host: &str) -> String {
    psl::domain_str(host).unwrap_or(host).to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn texts(text: &str) -> Vec<String> {
        vec![text.to_owned()]
    }

    fn asks(url: &str, text: &str) -> bool {
        matches!(assess(url, &texts(text)), Verdict::Confirm(_))
    }

    #[test]
    fn a_plain_link_opens() {
        assert_eq!(
            assess("https://example.com/a", &texts("Read more")),
            Verdict::Open
        );
        assert_eq!(assess("https://example.com/a", &[]), Verdict::Open);
    }

    #[test]
    fn text_naming_another_domain_asks() {
        let evil = "https://evil.example.net/x";
        assert!(asks(evil, "https://paypal.com/login"));
        assert!(asks(evil, "www.paypal.com"));
        assert!(asks(evil, "paypal.com"));
        assert!(asks(evil, "Go to paypal.com now: https://paypal.com"));
    }

    #[test]
    fn the_same_domain_or_a_subdomain_opens() {
        assert!(!asks("https://www.example.com/a?b=1", "example.com"));
        assert!(!asks(
            "https://example.com/a",
            "https://news.example.com/story"
        ));
        assert!(!asks("https://track.example.co.uk/a", "www.example.co.uk"));
        assert!(asks("https://other.co.uk/a", "www.example.co.uk"));
    }

    #[test]
    fn text_that_is_not_an_address_is_ignored() {
        assert!(!asks("https://example.com", "report.pdf"));
        assert!(!asks("https://example.com", "Mr. Smith said hi."));
        assert!(!asks("https://example.com", "write to a@other.org"));
    }

    #[test]
    fn international_names_ask() {
        let verdict = assess("https://xn--pple-43d.com/", &texts("Sign in"));
        assert!(
            matches!(verdict, Verdict::Confirm(address) if address.contains("xn--pple-43d.com"))
        );
        let verdict = assess("https://\u{430}pple.com/", &texts("Sign in"));
        assert!(matches!(verdict, Verdict::Confirm(address) if address.contains("xn--")));
        assert!(asks("https://www.xn--bcher-kva.de/", ""));
    }

    #[test]
    fn other_schemes_are_not_touched() {
        for url in ["mailto:a@example.com", "tel:+15551234", "#top", "not a url"] {
            assert!(!asks(url, "https://paypal.com"), "{url}");
        }
    }

    #[test]
    fn the_hover_label_shows_the_real_host_shortened() {
        assert_eq!(
            hover_label("https://user@Example.COM:8443/a/b?x=1#f"),
            "https://example.com:8443/a/b"
        );
        assert_eq!(
            hover_label("https://\u{430}pple.com/"),
            "https://xn--pple-43d.com/"
        );
        let long = format!("https://example.com/{}", "a".repeat(200));
        let label = hover_label(&long);
        assert_eq!(label.chars().count(), LABEL_LIMIT);
        assert!(label.ends_with('\u{2026}'));
        assert_eq!(hover_label("mailto:a@example.com"), "mailto:a@example.com");
    }
}
