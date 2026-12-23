//! Turning whatever the person types ("https://www.Example.com/login") into a domain.

use crate::{Error, Result};

/// `https://www.Example.com/login` > `example.com`.
pub fn normalize_site(input: &str) -> Result<String> {
    let mut s = input.trim().to_ascii_lowercase();
    if s.is_empty() {
        return Err(Error::Domain("empty site".into()));
    }
    if let Some(pos) = s.find("://") {
        s = s[pos + 3..].to_string();
    }
    // Authority ends at the first path, query or fragment character.
    let end = s.find(['/', '?', '#']).unwrap_or(s.len());
    let mut host = s[..end].to_string();
    if let Some(at) = host.rfind('@') {
        host = host[at + 1..].to_string();
    }
    if host.starts_with('[') {
        return Err(Error::Domain("IP addresses are not sites; use the site's domain".into()));
    }
    if let Some(colon) = host.find(':') {
        host.truncate(colon);
    }
    let host = host.trim_end_matches('.');
    let host = host.strip_prefix("www.").unwrap_or(host);
    if host.is_empty() {
        return Err(Error::Domain(format!("no domain in {input:?}")));
    }
    if !host.contains('.') {
        return Err(Error::Domain(format!("{host:?} is not a full domain (expected something like example.com)")));
    }
    if host.parse::<std::net::Ipv4Addr>().is_ok() {
        return Err(Error::Domain("IP addresses are not sites; use the site's domain".into()));
    }
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(Error::Domain(format!("{host:?} has an empty or too long part")));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(Error::Domain(format!("{host:?}: a part can't start or end with '-'")));
        }
        if !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return Err(Error::Domain(format!(
                "{host:?} has characters a domain can't have (internationalised names: use the xn-- form)"
            )));
        }
    }
    Ok(host.to_string())
}

/// The URL Silence opens for a domain.
pub fn site_url(domain: &str) -> String {
    format!("https://{domain}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_common_forms() {
        assert_eq!(normalize_site("https://www.Example.com/login").unwrap(), "example.com");
        assert_eq!(normalize_site("example.com").unwrap(), "example.com");
        assert_eq!(normalize_site("  EXAMPLE.com.  ").unwrap(), "example.com");
        assert_eq!(normalize_site("http://user:pw@shop.example.co.uk:8443/a?b#c").unwrap(), "shop.example.co.uk");
        assert_eq!(normalize_site("www.example.com?ref=x").unwrap(), "example.com");
        assert_eq!(normalize_site("accounts.example.com#frag").unwrap(), "accounts.example.com");
    }

    #[test]
    fn rejects_bad_input() {
        assert!(normalize_site("").is_err());
        assert!(normalize_site("localhost").is_err());
        assert!(normalize_site("https://").is_err());
        assert!(normalize_site("1.2.3.4").is_err());
        assert!(normalize_site("exa mple.com").is_err());
        assert!(normalize_site("-bad.com").is_err());
        assert!(normalize_site("a..com").is_err());
    }
}
