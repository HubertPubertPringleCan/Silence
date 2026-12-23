//! "How did it go?": a private log of sign-ups. Sites never say why they ask for a phone number
//! or block someone, so Silence notes what was used each time (server, email domain, browser,
//! time zone) and what happened, and shows what differed between the ones that worked and the
//! ones that didn't. Kept in a file on this computer; it holds no passwords, IP addresses or
//! full aliases.

use crate::index::Identity;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    /// Signed up without trouble.
    Worked,
    /// Signed up after a CAPTCHA.
    Captcha,
    /// The site wanted a phone number.
    Number,
    /// The site refused.
    Blocked,
}

impl Outcome {
    pub const ALL: [Outcome; 4] = [Outcome::Worked, Outcome::Captcha, Outcome::Number, Outcome::Blocked];

    pub fn label(self) -> &'static str {
        match self {
            Outcome::Worked => "Worked",
            Outcome::Captcha => "Worked after a CAPTCHA",
            Outcome::Number => "Wanted a number",
            Outcome::Blocked => "Blocked",
        }
    }

    /// An account came out of it.
    pub fn ok(self) -> bool {
        matches!(self, Outcome::Worked | Outcome::Captcha)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Attempt {
    pub id: String,
    pub site: String,
    pub at: u64,
    /// `None` until the person says how it went.
    pub outcome: Option<Outcome>,
    pub outcome_at: Option<u64>,
    pub note: String,
    /// Not the sign-up itself: the site did something later (e.g. asked for a number days after).
    pub later: bool,
    // What was used.
    pub vpn: Option<String>,
    pub server: Option<String>,
    /// The time zone the browser was given; `None` = the computer's own.
    pub timezone: Option<String>,
    pub alias_domain: String,
    pub browser: Option<String>,
}

impl Attempt {
    pub fn from_identity(i: &Identity, now: u64, later: bool) -> Self {
        Self {
            id: Identity::new_id(),
            site: i.domain.clone(),
            at: now,
            later,
            vpn: i.route.used_vpn.clone(),
            server: i.route.used_server.clone(),
            timezone: i.route.timezone.clone(),
            alias_domain: i.alias_email.rsplit('@').next().unwrap_or_default().to_string(),
            browser: i.browser.clone(),
            ..Default::default()
        }
    }

    /// What was used, as (what, value) pairs to compare.
    pub fn factors(&self) -> Vec<(&'static str, String)> {
        let vpn = self.vpn.clone().unwrap_or_else(|| "no VPN".into());
        vec![
            ("VPN server", self.server.clone().unwrap_or(vpn)),
            ("Email domain", self.alias_domain.clone()),
            ("Browser", self.browser.clone().unwrap_or_else(|| "not opened by Silence".into())),
            ("Time zone", if self.timezone.is_some() { "matched to the server" } else { "this computer's own" }.into()),
        ]
    }
}

/// How often one value (a server, an email domain...) was used, and how that went.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tally {
    pub factor: &'static str,
    pub value: String,
    pub worked: usize,
    pub captcha: usize,
    pub number: usize,
    pub blocked: usize,
}

impl Tally {
    pub fn total(&self) -> usize {
        self.worked + self.captcha + self.number + self.blocked
    }
    pub fn ok(&self) -> usize {
        self.worked + self.captcha
    }
}

/// Below this many results a tally says nothing yet.
pub const ENOUGH: usize = 4;

/// Results per server, email domain, browser and time zone; most used first within each.
pub fn tallies(log: &[Attempt]) -> Vec<Tally> {
    let order = ["VPN server", "Email domain", "Browser", "Time zone"];
    let mut map: BTreeMap<(usize, String), Tally> = BTreeMap::new();
    for a in log {
        let Some(o) = a.outcome else { continue };
        for (factor, value) in a.factors() {
            let rank = order.iter().position(|f| *f == factor).unwrap_or(order.len());
            let t = map
                .entry((rank, value.clone()))
                .or_insert_with(|| Tally { factor, value, worked: 0, captcha: 0, number: 0, blocked: 0 });
            match o {
                Outcome::Worked => t.worked += 1,
                Outcome::Captcha => t.captcha += 1,
                Outcome::Number => t.number += 1,
                Outcome::Blocked => t.blocked += 1,
            }
        }
    }
    let mut v: Vec<(usize, Tally)> = map.into_iter().map(|((rank, _), t)| (rank, t)).collect();
    v.sort_by_key(|(rank, t)| (*rank, std::cmp::Reverse(t.total())));
    v.into_iter().map(|(_, t)| t).collect()
}

/// Compares an attempt with the latest one that went the other way (the same site first, else
/// any site). Returns the site and day it was compared with, and what differed.
pub struct Comparison<'a> {
    pub with: &'a Attempt,
    /// (what, value here, value there)
    pub differences: Vec<(&'static str, String, String)>,
}

pub fn compare<'a>(a: &Attempt, log: &'a [Attempt]) -> Option<Comparison<'a>> {
    let ok = a.outcome?.ok();
    let opposite = |b: &&Attempt| b.id != a.id && b.outcome.is_some_and(|o| o.ok() != ok);
    let with = log
        .iter()
        .filter(opposite)
        .filter(|b| b.site == a.site)
        .max_by_key(|b| b.at)
        .or_else(|| log.iter().filter(opposite).max_by_key(|b| b.at))?;
    let differences = a
        .factors()
        .into_iter()
        .zip(with.factors())
        .filter(|((_, x), (_, y))| x != y)
        .map(|((f, x), (_, y))| (f, x, y))
        .collect();
    Some(Comparison { with, differences })
}

/// A result can be corrected for this long; after that a new one counts as something that
/// happened later.
const CORRECTION_SECS: u64 = 10 * 60;

/// Writes down how it went for `ident`. Fills in the sign-up waiting for an answer, corrects one
/// just given, or adds a new entry.
pub fn record(log: &mut Vec<Attempt>, ident: &Identity, outcome: Outcome, note: &str, now: u64) {
    let last = log.iter().rposition(|a| a.site == ident.domain);
    let reuse = last.filter(|&n| match log[n].outcome_at {
        None => true,
        Some(t) => now.saturating_sub(t) < CORRECTION_SECS,
    });
    let n = reuse.unwrap_or_else(|| {
        log.push(Attempt::from_identity(ident, now, true));
        log.len() - 1
    });
    let a = &mut log[n];
    a.outcome = Some(outcome);
    a.outcome_at = Some(now);
    if !note.trim().is_empty() {
        a.note = note.trim().to_string();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attempt(site: &str, at: u64, server: &str, outcome: Outcome) -> Attempt {
        Attempt {
            id: format!("{site}{at}"),
            site: site.into(),
            at,
            outcome: Some(outcome),
            outcome_at: Some(at),
            server: Some(server.into()),
            timezone: Some("America/Los_Angeles".into()),
            alias_domain: "anonaddy.me".into(),
            browser: Some("librewolf".into()),
            ..Default::default()
        }
    }

    #[test]
    fn tallies_by_what_was_used() {
        let mut log = vec![
            attempt("a.com", 1, "us-lax-wg-001", Outcome::Worked),
            attempt("b.com", 2, "us-lax-wg-001", Outcome::Captcha),
            attempt("c.com", 3, "us-nyc-wg-301", Outcome::Blocked),
        ];
        log.push(Attempt { site: "waiting.com".into(), ..Default::default() });
        let t = tallies(&log);
        assert_eq!((t[0].factor, t[0].value.as_str(), t[0].ok(), t[0].total()), ("VPN server", "us-lax-wg-001", 2, 2));
        assert_eq!((t[1].value.as_str(), t[1].blocked), ("us-nyc-wg-301", 1));
        let mail = t.iter().find(|t| t.factor == "Email domain").unwrap();
        assert_eq!((mail.ok(), mail.total()), (2, 3));
    }

    #[test]
    fn compares_with_the_same_site_first() {
        let bad = attempt("a.com", 5, "us-nyc-wg-301", Outcome::Number);
        let log = vec![
            attempt("a.com", 1, "us-lax-wg-001", Outcome::Worked),
            attempt("b.com", 4, "us-sea-wg-001", Outcome::Worked),
            bad.clone(),
        ];
        let c = compare(&bad, &log).unwrap();
        assert_eq!(c.with.site, "a.com");
        assert_eq!(c.differences, [("VPN server", "us-nyc-wg-301".to_string(), "us-lax-wg-001".to_string())]);
        // Two successes have nothing to be compared with.
        assert!(compare(&log[0], &log[..2]).is_none());
    }
}
