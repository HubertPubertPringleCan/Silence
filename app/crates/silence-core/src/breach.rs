//! Data-breach checks for the sites you have logins for.
//!
//! Sources (Have I Been Pwned, run by Troy Hunt):
//! - the public list of all known breaches (`/api/v3/breaches`): downloaded whole and matched on
//!   this computer, so which sites you use never leaves it;
//! - Pwned Passwords (`api.pwnedpasswords.com/range/`): k-anonymity, only the first 5 characters
//!   of the password's SHA-1 are sent (with padding on), the match happens here;
//! - optionally, with your own HIBP API key, whether each *alias* address is in a breach.
//!
//! Verification: fabricated, spam-list and retired entries are ignored; unverified breaches are
//! kept apart; a breach that happened before you made the account is told apart from one after;
//! a password found in leaks, or the alias itself found in a breach, is the strongest evidence.

use crate::config::check_base_url;
use crate::fsutil::{days_from_date, format_date, now_unix, write_private_atomic};
use crate::http::Http;
use crate::index::Identity;
use crate::{Error, Result};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use sha1::{Digest, Sha1};
use std::path::Path;

/// One entry of the public breach list (the fields Silence uses).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "PascalCase")]
pub struct Breach {
    pub name: String,
    pub title: String,
    #[serde(default)]
    pub domain: String,
    #[serde(default)]
    pub breach_date: String,
    #[serde(default)]
    pub added_date: String,
    #[serde(default)]
    pub pwn_count: u64,
    #[serde(default)]
    pub data_classes: Vec<String>,
    #[serde(default)]
    pub is_verified: bool,
    #[serde(default)]
    pub is_fabricated: bool,
    #[serde(default)]
    pub is_spam_list: bool,
    #[serde(default)]
    pub is_retired: bool,
    #[serde(default)]
    pub is_malware: bool,
}

impl Breach {
    /// Fabricated, spam-list, retired and malware-log entries aren't breaches of the site.
    pub fn counts(&self) -> bool {
        !self.is_fabricated && !self.is_spam_list && !self.is_retired && !self.is_malware && !self.domain.is_empty()
    }
    pub fn exposed_passwords(&self) -> bool {
        self.data_classes.iter().any(|d| d.to_lowercase().contains("password"))
    }
}

/// How sure Silence is that a breach touched your account.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Evidence {
    /// The breach happened before you made this account: your alias can't be in it.
    BeforeAccount,
    /// Not (yet) verified by HIBP.
    Unverified,
    /// A verified breach of this site after your account existed.
    AfterAccount,
    /// Your alias address itself is listed in this breach (needs an HIBP API key).
    AliasListed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Risk {
    None,
    Low,
    Medium,
    High,
}

impl Risk {
    pub fn label(self) -> &'static str {
        match self {
            Risk::None => "no known breach",
            Risk::Low => "old or unconfirmed breach",
            Risk::Medium => "breached",
            Risk::High => "act now",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Finding {
    pub breach: String,
    pub title: String,
    pub domain: String,
    pub breach_date: String,
    pub pwn_count: u64,
    pub data_classes: Vec<String>,
    pub evidence: Evidence,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct SiteReport {
    pub domain: String,
    pub alias: String,
    pub findings: Vec<Finding>,
    /// Times the saved password appears in known leaks: `Some(0)` = checked and clean.
    #[serde(default)]
    pub password_leaks: Option<u64>,
    /// Whether the alias itself was looked up (only with an HIBP API key).
    #[serde(default)]
    pub alias_checked: bool,
    pub risk: Risk,
}

impl SiteReport {
    /// What to do, in one sentence.
    pub fn advice(&self) -> String {
        let pw = self.password_leaks.unwrap_or(0) > 0;
        let exposed_pw = self.findings.iter().any(|f| f.evidence >= Evidence::AfterAccount && f.data_classes.iter().any(|d| d.to_lowercase().contains("password")));
        match self.risk {
            Risk::High if pw => "Your saved password is in leaked-password lists: change it on the site now (Silence can make a new one).".into(),
            Risk::High => "Your alias is in this breach: change the password, and disable the alias if spam starts.".into(),
            Risk::Medium if exposed_pw => "Passwords were taken in this breach: change yours on the site.".into(),
            Risk::Medium => "Your details may be in this breach: consider changing the password; disable the alias if spam starts.".into(),
            Risk::Low => "Probably not you: the breach is older than your account or not confirmed yet.".into(),
            Risk::None => "No known breach.".into(),
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Report {
    pub checked_at: u64,
    pub breaches_known: usize,
    pub sites: Vec<SiteReport>,
    /// Passwords weren't checked because the vault was locked.
    #[serde(default)]
    pub passwords_skipped: bool,
    #[serde(default)]
    pub notes: Vec<String>,
}

impl Report {
    pub fn site(&self, domain: &str) -> Option<&SiteReport> {
        self.sites.iter().find(|s| s.domain == domain)
    }
    pub fn at_risk(&self) -> Vec<&SiteReport> {
        let mut v: Vec<&SiteReport> = self.sites.iter().filter(|s| s.risk >= Risk::Medium).collect();
        v.sort_by(|a, b| b.risk.cmp(&a.risk).then(a.domain.cmp(&b.domain)));
        v
    }

    pub fn load(path: &Path) -> Option<Report> {
        serde_json::from_str(&std::fs::read_to_string(path).ok()?).ok()
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let text = serde_json::to_string_pretty(self).map_err(|e| Error::Other(e.to_string()))?;
        write_private_atomic(path, text.as_bytes())
    }
}

/// Whether a breached domain is this identity's site (or a parent/child domain of it).
pub fn domain_matches(identity_domain: &str, breach_domain: &str) -> bool {
    let b = breach_domain.trim().to_ascii_lowercase();
    let b = b.strip_prefix("www.").unwrap_or(&b);
    if b.is_empty() {
        return false;
    }
    identity_domain == b || identity_domain.ends_with(&format!(".{b}")) || b.ends_with(&format!(".{identity_domain}"))
}

fn finding(b: &Breach, evidence: Evidence) -> Finding {
    Finding {
        breach: b.name.clone(),
        title: b.title.clone(),
        domain: b.domain.clone(),
        breach_date: b.breach_date.clone(),
        pwn_count: b.pwn_count,
        data_classes: b.data_classes.clone(),
        evidence,
    }
}

/// Matches the public list against your identities, on this computer. `alias_hits` are breach
/// names your alias appears in, per domain (from the optional account check).
pub fn match_breaches(identities: &[Identity], breaches: &[Breach], alias_hits: &dyn Fn(&str) -> Option<Vec<String>>) -> Vec<SiteReport> {
    identities
        .iter()
        .map(|i| {
            let created_day = (i.created_at / 86_400) as i64;
            let hits = alias_hits(&i.domain);
            let mut findings: Vec<Finding> = breaches
                .iter()
                .filter(|b| b.counts() && domain_matches(&i.domain, &b.domain))
                .map(|b| {
                    let listed = hits.as_ref().is_some_and(|h| h.iter().any(|n| n.eq_ignore_ascii_case(&b.name)));
                    let before = days_from_date(&b.breach_date).is_some_and(|d| d < created_day - 1);
                    let evidence = if listed {
                        Evidence::AliasListed
                    } else if before {
                        Evidence::BeforeAccount
                    } else if !b.is_verified {
                        Evidence::Unverified
                    } else {
                        Evidence::AfterAccount
                    };
                    finding(b, evidence)
                })
                .collect();
            // Breaches the alias is in that aren't this site's (e.g. a data broker leaked it).
            if let Some(h) = &hits {
                for name in h {
                    if !findings.iter().any(|f| f.breach.eq_ignore_ascii_case(name)) {
                        if let Some(b) = breaches.iter().find(|b| b.name.eq_ignore_ascii_case(name)) {
                            findings.push(finding(b, Evidence::AliasListed));
                        }
                    }
                }
            }
            findings.sort_by(|a, b| b.evidence.cmp(&a.evidence).then(b.breach_date.cmp(&a.breach_date)));
            let risk = risk_of(&findings, None);
            SiteReport { domain: i.domain.clone(), alias: i.alias_email.clone(), findings, password_leaks: None, alias_checked: hits.is_some(), risk }
        })
        .collect()
}

pub fn risk_of(findings: &[Finding], password_leaks: Option<u64>) -> Risk {
    if password_leaks.unwrap_or(0) > 0 || findings.iter().any(|f| f.evidence == Evidence::AliasListed) {
        Risk::High
    } else if findings.iter().any(|f| f.evidence == Evidence::AfterAccount) {
        Risk::Medium
    } else if !findings.is_empty() {
        Risk::Low
    } else {
        Risk::None
    }
}

pub struct Hibp {
    http: Http,
    pub breaches_url: String,
    pub range_url: String,
    pub account_url: String,
}

impl Hibp {
    pub fn new(breaches_url: &str, range_url: &str, account_url: &str) -> Result<Self> {
        for u in [breaches_url, range_url, account_url] {
            check_base_url(u)?;
        }
        Ok(Self {
            http: Http::new(),
            breaches_url: breaches_url.into(),
            range_url: range_url.trim_end_matches('/').into(),
            account_url: account_url.trim_end_matches('/').into(),
        })
    }

    pub fn from_config(cfg: &crate::config::Config) -> Result<Self> {
        let c = &cfg.breaches;
        Self::new(&c.breaches_url, &c.range_url, &c.account_url)
    }

    /// The whole public breach list (no personal data is sent).
    pub fn breaches(&self) -> Result<Vec<Breach>> {
        let r = self.http.request("GET", &self.breaches_url, &[("Accept", "application/json")], None)?;
        if !r.ok() {
            return Err(Error::Http(format!("breach list: {}", r.reason())));
        }
        serde_json::from_str(&r.body).map_err(|e| Error::Http(format!("breach list isn't in the expected format: {e}")))
    }

    /// How often this password appears in known leaks. Only the first 5 hex characters of its
    /// SHA-1 leave the computer; padding hides the answer's size.
    pub fn password_count(&self, password: &SecretString) -> Result<u64> {
        let hash = format!("{:X}", Sha1::digest(password.expose_secret().as_bytes()));
        let (prefix, suffix) = hash.split_at(5);
        let r = self.http.request("GET", &format!("{}/{prefix}", self.range_url), &[("Add-Padding", "true")], None)?;
        if !r.ok() {
            return Err(Error::Http(format!("password check: {}", r.reason())));
        }
        Ok(parse_range(&r.body, suffix))
    }

    /// Breach names an address appears in (needs your own HIBP API key; rate-limited by HIBP).
    pub fn account_breaches(&self, key: &SecretString, email: &str) -> Result<Vec<String>> {
        let enc: String = email.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-._".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect();
        let url = format!("{}/{enc}?truncateResponse=true", self.account_url);
        let r = self.http.request("GET", &url, &[("hibp-api-key", key.expose_secret())], None)?;
        match r.status {
            404 => Ok(vec![]),
            s if (200..300).contains(&s) => {
                let v: Vec<serde_json::Value> = serde_json::from_str(&r.body).map_err(|e| Error::Http(e.to_string()))?;
                Ok(v.iter().filter_map(|b| b.get("Name").and_then(|n| n.as_str()).map(String::from)).collect())
            }
            401 => Err(Error::Http("the HIBP API key was refused".into())),
            429 => Err(Error::Http("HIBP asked to slow down; try again in a minute".into())),
            _ => Err(Error::Http(format!("alias check: {}", r.reason()))),
        }
    }
}

/// Finds `suffix` in a range answer ("SUFFIX:COUNT" lines); padding lines have count 0.
pub fn parse_range(body: &str, suffix: &str) -> u64 {
    body.lines()
        .filter_map(|l| l.trim().split_once(':'))
        .find(|(s, _)| s.eq_ignore_ascii_case(suffix))
        .and_then(|(_, c)| c.trim().parse().ok())
        .unwrap_or(0)
}

/// The breach list is cached for a day (it's about 1 MB).
pub fn cached_breaches(hibp: &Hibp, cache: &Path, max_age_secs: u64) -> Result<Vec<Breach>> {
    #[derive(Serialize, Deserialize)]
    struct Cache {
        fetched_at: u64,
        breaches: Vec<Breach>,
    }
    if let Ok(text) = std::fs::read_to_string(cache) {
        if let Ok(c) = serde_json::from_str::<Cache>(&text) {
            if now_unix().saturating_sub(c.fetched_at) < max_age_secs && !c.breaches.is_empty() {
                return Ok(c.breaches);
            }
        }
    }
    let fresh = hibp.breaches()?;
    let c = Cache { fetched_at: now_unix(), breaches: fresh };
    if let Ok(text) = serde_json::to_string(&c) {
        let _ = write_private_atomic(cache, text.as_bytes());
    }
    Ok(c.breaches)
}

/// Everything a check needs besides the network.
pub struct CheckInputs<'a> {
    pub identities: &'a [Identity],
    /// Reads a site's saved password; `None` when the vault is locked (passwords are skipped).
    pub password_for: Option<&'a dyn Fn(&Identity) -> Option<SecretString>>,
    pub hibp_key: Option<SecretString>,
}

/// The full check. `progress` gets short messages as it goes.
pub fn run_check(hibp: &Hibp, cache: &Path, inputs: CheckInputs, progress: &mut dyn FnMut(String)) -> Result<Report> {
    progress("Downloading the public breach list…".into());
    let breaches = cached_breaches(hibp, cache, 12 * 3600)?;
    let mut notes = Vec::new();

    // Optional: look up each alias itself (HIBP allows ~10 lookups a minute on its basic key).
    let mut alias_hits: std::collections::HashMap<String, Vec<String>> = Default::default();
    if let Some(key) = &inputs.hibp_key {
        for (n, i) in inputs.identities.iter().enumerate() {
            progress(format!("Looking up alias {} of {}…", n + 1, inputs.identities.len()));
            match hibp.account_breaches(key, &i.alias_email) {
                Ok(h) => {
                    alias_hits.insert(i.domain.clone(), h);
                }
                Err(e) => {
                    notes.push(format!("{}: {e}", i.alias_email));
                    if e.to_string().contains("refused") {
                        break;
                    }
                }
            }
            if n + 1 < inputs.identities.len() {
                std::thread::sleep(std::time::Duration::from_millis(6500));
            }
        }
    }
    progress("Matching breaches to your sites…".into());
    let lookup = |d: &str| alias_hits.get(d).cloned();
    let mut sites = match_breaches(inputs.identities, &breaches, &lookup);

    let mut passwords_skipped = false;
    match inputs.password_for {
        Some(get) => {
            for (n, s) in sites.iter_mut().enumerate() {
                progress(format!("Checking password {} of {}…", n + 1, inputs.identities.len()));
                let Some(ident) = inputs.identities.iter().find(|i| i.domain == s.domain) else { continue };
                if let Some(pw) = get(ident) {
                    match hibp.password_count(&pw) {
                        Ok(c) => s.password_leaks = Some(c),
                        Err(e) => notes.push(format!("{}: {e}", s.domain)),
                    }
                }
                s.risk = risk_of(&s.findings, s.password_leaks);
            }
        }
        None => passwords_skipped = true,
    }
    Ok(Report { checked_at: now_unix(), breaches_known: breaches.len(), sites, passwords_skipped, notes })
}

/// A plain-text summary for the command line.
pub fn describe(r: &Report) -> String {
    let mut out = format!("Checked {} on {} against {} known breaches.\n", r.sites.len(), format_date(r.checked_at), r.breaches_known);
    for s in &r.sites {
        if s.risk == Risk::None && s.password_leaks.unwrap_or(0) == 0 {
            continue;
        }
        out.push_str(&format!("\n[{}] {} ({})\n", s.risk.label().to_uppercase(), s.domain, s.alias));
        if let Some(n) = s.password_leaks.filter(|n| *n > 0) {
            out.push_str(&format!("  password seen {n} times in leaked-password lists\n"));
        }
        for f in &s.findings {
            out.push_str(&format!("  {} — {} ({} accounts; {}) [{}]\n", f.title, f.breach_date, f.pwn_count, f.data_classes.join(", "), evidence_label(f.evidence)));
        }
        out.push_str(&format!("  > {}\n", s.advice()));
    }
    if r.sites.iter().all(|s| s.risk == Risk::None) {
        out.push_str("\nNo known breaches for your sites.\n");
    }
    if r.passwords_skipped {
        out.push_str("\nPasswords weren't checked (vault locked).\n");
    }
    out
}

pub fn evidence_label(e: Evidence) -> &'static str {
    match e {
        Evidence::AliasListed => "your alias is in it",
        Evidence::AfterAccount => "verified, after you joined",
        Evidence::Unverified => "not verified yet",
        Evidence::BeforeAccount => "before you joined",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::server::MockServer;

    const SAMPLE: &str = r#"[
      {"Name":"ShopCo","Title":"ShopCo","Domain":"shop.example.com","BreachDate":"2026-06-01","AddedDate":"2026-07-01T00:00:00Z","PwnCount":120000,
       "DataClasses":["Email addresses","Passwords"],"IsVerified":true,"IsFabricated":false,"IsSpamList":false,"IsRetired":false,"IsMalware":false},
      {"Name":"ShopCoOld","Title":"ShopCo (2019)","Domain":"example.com","BreachDate":"2019-01-01","PwnCount":5,"DataClasses":["Email addresses"],"IsVerified":true},
      {"Name":"Rumour","Title":"Rumoured","Domain":"forum.example.org","BreachDate":"2026-08-01","PwnCount":1,"DataClasses":["Usernames"],"IsVerified":false},
      {"Name":"Fake","Title":"Fake","Domain":"forum.example.org","BreachDate":"2026-08-01","PwnCount":1,"DataClasses":[],"IsVerified":true,"IsFabricated":true},
      {"Name":"SpamList","Title":"Spam","Domain":"news.example.net","BreachDate":"2026-08-01","PwnCount":1,"DataClasses":[],"IsVerified":true,"IsSpamList":true},
      {"Name":"Broker","Title":"Data broker","Domain":"broker.example","BreachDate":"2026-09-01","PwnCount":9,"DataClasses":["Email addresses"],"IsVerified":true}
    ]"#;

    fn ident(domain: &str, created: &str) -> Identity {
        Identity {
            id: "x".into(),
            domain: domain.into(),
            alias_email: format!("a@{domain}.alias"),
            alias_id: "1".into(),
            alias_provider: "addy".into(),
            alias_active: true,
            vault: "local".into(),
            vault_item_id: "v".into(),
            browser: None,
            browser_family: None,
            browser_profile: None,
            use_vpn: false,
            needs_phone: false,
            phone_label: None,
            route: Default::default(),
            created_at: days_from_date(created).unwrap() as u64 * 86_400,
            last_opened: None,
            stats: None,
            stats_at: None,
        }
    }

    #[test]
    fn verifies_and_classifies() {
        let breaches: Vec<Breach> = serde_json::from_str(SAMPLE).unwrap();
        let ids = vec![ident("shop.example.com", "2025-01-01"), ident("forum.example.org", "2025-01-01"), ident("news.example.net", "2025-01-01"), ident("calm.example", "2025-01-01")];
        let r = match_breaches(&ids, &breaches, &|_| None);
        // ShopCo after joining > breached; the 2019 parent-domain breach predates the account.
        assert_eq!(r[0].risk, Risk::Medium);
        assert_eq!(r[0].findings[0].evidence, Evidence::AfterAccount);
        assert_eq!(r[0].findings[1].evidence, Evidence::BeforeAccount);
        assert!(r[0].advice().contains("Passwords were taken"));
        // Unverified only > low; the fabricated one is ignored.
        assert_eq!(r[1].risk, Risk::Low);
        assert_eq!(r[1].findings.len(), 1);
        // Spam lists aren't breaches.
        assert_eq!(r[2].risk, Risk::None);
        assert_eq!(r[3].risk, Risk::None);
        // The alias found in a broker leak raises it to high.
        let r = match_breaches(&ids[3..], &breaches, &|_| Some(vec!["Broker".into()]));
        assert_eq!(r[0].risk, Risk::High);
        assert!(r[0].alias_checked);
    }

    #[test]
    fn domain_rules() {
        assert!(domain_matches("accounts.adobe.com", "adobe.com"));
        assert!(domain_matches("adobe.com", "www.adobe.com"));
        assert!(!domain_matches("notadobe.com", "adobe.com"));
        assert!(!domain_matches("adobe.com", ""));
    }

    #[test]
    fn password_check_sends_only_a_prefix() {
        // SHA-1("password") = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
        let srv = MockServer::start(vec![
            (200, "1E4C9B93F3F0682250B6CF8331B7EE68FD8:9545824\r\nAAAA:0\r\n".into()),
            (200, "0000:0\r\n".into()),
            (200, SAMPLE.into()),
        ]);
        let h = Hibp::new(&format!("{}/breaches", srv.url()), &format!("{}/range", srv.url()), &format!("{}/acct", srv.url())).unwrap();
        assert_eq!(h.password_count(&SecretString::from("password".to_string())).unwrap(), 9_545_824);
        assert_eq!(h.password_count(&SecretString::from("x".to_string())).unwrap(), 0);
        assert_eq!(h.breaches().unwrap().len(), 6);
        let reqs = srv.requests();
        assert!(reqs[0].starts_with("GET /range/5BAA6 "));
        assert!(!reqs[0].contains("password") && !reqs[0].contains("1E4C9B93"));
        assert!(reqs[0].to_lowercase().contains("add-padding: true"));
    }

    #[test]
    fn full_check_with_passwords() {
        let srv = MockServer::start(vec![(200, SAMPLE.into()), (200, "1E4C9B93F3F0682250B6CF8331B7EE68FD8:3\r\n".into())]);
        let h = Hibp::new(&format!("{}/b", srv.url()), &format!("{}/r", srv.url()), &format!("{}/a", srv.url())).unwrap();
        let dir = std::env::temp_dir().join(format!("silence-breach-{}", Identity::new_id()));
        let ids = vec![ident("calm.example", "2025-01-01")];
        let get = |_: &Identity| Some(SecretString::from("password".to_string()));
        let r = run_check(&h, &dir.join("cache.json"), CheckInputs { identities: &ids, password_for: Some(&get), hibp_key: None }, &mut |_| {}).unwrap();
        assert_eq!(r.sites[0].password_leaks, Some(3));
        assert_eq!(r.sites[0].risk, Risk::High);
        assert!(describe(&r).contains("calm.example"));
        // The list is cached: a second check doesn't download it again (the mock has no more answers).
        let r2 = run_check(&h, &dir.join("cache.json"), CheckInputs { identities: &ids, password_for: None, hibp_key: None }, &mut |_| {}).unwrap();
        assert!(r2.passwords_skipped);
        assert_eq!(r2.breaches_known, 6);
        r.save(&dir.join("report.json")).unwrap();
        assert_eq!(Report::load(&dir.join("report.json")).unwrap().sites.len(), 1);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
