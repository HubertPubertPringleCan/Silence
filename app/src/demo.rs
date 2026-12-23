//! Demo mode: pretend services and sample identities, so the window can be explored (and
//! screenshotted) without accounts. Nothing real is created, contacted or opened.

use silence_core::alias::AliasStats;
use silence_core::browser::Family;
use silence_core::fsutil::now_unix;
use silence_core::index::Identity;
use silence_core::ipcheck::IpChecker;
use silence_core::mock::MockVpn;
use std::sync::Arc;

/// Answers a "real" IP while the demo VPN is off and a VPN exit IP while it's on.
pub struct DemoIp(pub Arc<MockVpn>);

impl IpChecker for DemoIp {
    fn public_ip(&self) -> silence_core::Result<String> {
        std::thread::sleep(std::time::Duration::from_millis(250));
        Ok(if self.0.is_connected() { "185.65.134.77".into() } else { "203.0.113.10".into() })
    }
}

pub const DEMO_REAL_IP: &str = "203.0.113.10";

pub fn identities() -> Vec<Identity> {
    let now = now_unix();
    let day = 86_400;
    let mk = |domain: &str, alias: &str, provider: &str, browser: &str, family: Family, vpn: bool, age: u64, opened: Option<u64>, fwd: u64, blk: u64, active: bool| Identity {
        id: Identity::new_id(),
        domain: domain.into(),
        alias_email: alias.into(),
        alias_id: "1".into(),
        alias_provider: provider.into(),
        alias_active: active,
        vault: "local".into(),
        vault_item_id: String::new(),
        browser: Some(browser.into()),
        browser_family: Some(family),
        browser_profile: Some(format!("~/.local/share/silence/profiles/{domain}-{}", if family == Family::Chromium { "chromium" } else { "firefox" })),
        use_vpn: vpn,
        needs_phone: domain == "forum.example.org",
        phone_label: None,
        route: if vpn {
            silence_core::index::Route {
                vpn: Some("mullvad".into()),
                location: Some("us-lax-wg-101".into()),
                timezone: Some("America/Los_Angeles".into()),
                proxy: Some("10.124.0.1:1080".into()),
                used_vpn: Some("mullvad".into()),
                used_server: Some("us-lax-wg-101".into()),
            }
        } else {
            Default::default()
        },
        created_at: now - age * day,
        last_opened: opened.map(|d| now - d * day),
        stats: Some(AliasStats { forwarded: fwd, blocked: blk, replied: 0, active: Some(active) }),
        stats_at: Some(now - 3600),
    };
    vec![
        mk("bookshop-example.com", "quiet.lantern42@anonaddy.me", "addy", "librewolf", Family::Firefox, true, 210, Some(240), 61, 14, true),
        mk("forum.example.org", "x7k2mq9a@anonaddy.me", "addy", "firefox", Family::Firefox, true, 95, Some(2), 23, 0, true),
        mk("newsletter.example.net", "paper.otter.01@simplelogin.com", "simplelogin", "brave", Family::Chromium, false, 400, Some(390), 148, 37, false),
        mk("shop.example.com", "b4n9zr7t@anonaddy.me", "addy", "firefox", Family::Firefox, true, 30, Some(1), 9, 1, true),
        mk("travel.example.io", "maple.harbor.77@simplelogin.com", "simplelogin", "brave", Family::Chromium, true, 12, Some(12), 2, 0, true),
        mk("video.example.tv", "k3d8w1pq@anonaddy.me", "addy", "librewolf", Family::Firefox, false, 160, Some(20), 4, 0, true),
    ]
}

/// Pretend sign-up results.
pub fn signup_log() -> Vec<silence_core::signup::Attempt> {
    use silence_core::signup::{Attempt, Outcome::*};
    let now = now_unix();
    [
        ("newsletter.example.net", 400, None, "simplelogin.com", "brave", Worked, ""),
        ("bookshop-example.com", 210, Some("us-lax-wg-101"), "anonaddy.me", "librewolf", Worked, ""),
        ("video.example.tv", 160, None, "anonaddy.me", "librewolf", Captcha, ""),
        ("forum.example.org", 95, Some("us-nyc-wg-301"), "anonaddy.me", "firefox", Number, "Right after the email code"),
        ("shop.example.com", 30, Some("us-lax-wg-101"), "anonaddy.me", "firefox", Captcha, ""),
        ("travel.example.io", 12, Some("us-lax-wg-101"), "simplelogin.com", "brave", Worked, ""),
    ]
    .into_iter()
    .map(|(site, days, server, alias, browser, outcome, note)| Attempt {
        id: Identity::new_id(),
        site: site.into(),
        at: now - days * 86_400,
        outcome: Some(outcome),
        outcome_at: Some(now - days * 86_400 + 300),
        note: note.into(),
        later: false,
        vpn: server.map(|_| "mullvad".into()),
        server: server.map(str::to_string),
        timezone: server.and_then(silence_core::tz::for_server).map(str::to_string),
        alias_domain: alias.into(),
        browser: Some(browser.into()),
    })
    .collect()
}

/// A pretend breach check for the sample identities (demo mode never goes online).
pub fn breach_report(ids: &[Identity]) -> silence_core::breach::Report {
    use silence_core::breach::{risk_of, Evidence, Finding, Report, SiteReport};
    let f = |title: &str, date: &str, count: u64, data: &[&str], evidence: Evidence| Finding {
        breach: title.replace(' ', ""),
        title: title.into(),
        domain: String::new(),
        breach_date: date.into(),
        pwn_count: count,
        data_classes: data.iter().map(|d| d.to_string()).collect(),
        evidence,
    };
    let sites = ids
        .iter()
        .map(|i| {
            let (findings, leaks) = match i.domain.as_str() {
                "bookshop-example.com" => (vec![f("Bookshop Example", "2026-03-14", 2_400_000, &["Email addresses", "Names", "Passwords"], Evidence::AfterAccount)], Some(3)),
                "newsletter.example.net" => (vec![f("Example Newsletter", "2025-11-02", 310_000, &["Email addresses", "IP addresses"], Evidence::AfterAccount)], Some(0)),
                "video.example.tv" => (vec![f("Example Video (2021)", "2021-06-20", 90_000, &["Email addresses", "Usernames"], Evidence::BeforeAccount)], Some(0)),
                _ => (vec![], Some(0)),
            };
            SiteReport { domain: i.domain.clone(), alias: i.alias_email.clone(), risk: risk_of(&findings, leaks), findings, password_leaks: leaks, alias_checked: false }
        })
        .collect();
    Report { checked_at: now_unix() - 2 * 3600, breaches_known: 1056, sites, passwords_skipped: false, notes: vec![] }
}

/// A pretend mailbox check for the sample identities.
pub fn mail_report(ids: &[Identity]) -> silence_core::mail::MailReport {
    use silence_core::mail::{AliasMail, MailNote, MailReport, NoticeKind};
    let note = |date: &str, from: &str, subject: &str, kind: Option<NoticeKind>| MailNote { date: date.into(), from: from.into(), subject: subject.into(), kind };
    let aliases = ids
        .iter()
        .map(|i| {
            let mut a = AliasMail { domain: i.domain.clone(), alias: i.alias_email.clone(), ..Default::default() };
            match i.domain.as_str() {
                "bookshop-example.com" => {
                    a.total = 23;
                    a.from_site = 9;
                    a.other_senders = vec![("cheap-deals-network.biz".into(), 9), ("lead-broker.example".into(), 5)];
                    a.recent = vec![
                        note("Mon, 30 Nov 2026 08:12", "offers@cheap-deals-network.biz", "You've been selected for an exclusive offer", None),
                        note("Sat, 28 Nov 2026 17:40", "news@bookshop-example.com", "New arrivals this week", None),
                    ];
                }
                "newsletter.example.net" => {
                    a.total = 14;
                    a.from_site = 14;
                    a.notices = vec![note("Tue, 03 Nov 2026 09:00", "security@newsletter.example.net", "Notice of data security incident", Some(NoticeKind::Breach))];
                    a.recent = vec![note("Tue, 03 Nov 2026 09:00", "security@newsletter.example.net", "Notice of data security incident", Some(NoticeKind::Breach))];
                }
                "forum.example.org" => {
                    a.total = 6;
                    a.from_site = 6;
                    a.notices = vec![note("Sun, 29 Nov 2026 22:03", "no-reply@forum.example.org", "New sign-in to your account", Some(NoticeKind::SignIn))];
                    a.recent = vec![note("Sun, 29 Nov 2026 22:03", "no-reply@forum.example.org", "New sign-in to your account", Some(NoticeKind::SignIn))];
                }
                "travel.example.io" => {
                    a.total = 2;
                    a.from_site = 2;
                    a.notices = vec![note("Thu, 19 Nov 2026 12:30", "hello@travel.example.io", "Verify your email address", Some(NoticeKind::Verification))];
                    a.recent = a.notices.clone();
                }
                _ => {}
            }
            a
        })
        .collect();
    MailReport { checked_at: now_unix() - 1800, mailbox: "you@proton.me@127.0.0.1".into(), days: 60, scanned: 412, other_mail: 367, aliases }
}

/// What the Data brokers window shows in demo mode (made-up answers; the tool isn't run).
pub fn brokers_results() -> Vec<(String, serde_json::Value)> {
    use serde_json::json;
    vec![
        ("status".into(), json!({"you": "Alex Example", "brokers_known": 962, "brokers_with_email": 878, "requests": 40,
            "by_state": {"letter written, not sent": 12, "sent": 19, "they say deleted": 6, "they want a form": 3}, "overdue": 4,
            "note": "A sent letter is not a deletion. \"Done\" means the broker said so."})),
        ("find".into(), json!({"matching": 4, "brokers": [
            {"name": "CHECKPEOPLE, LLC", "email": "privacy@checkpeople.example", "status": "already asked"},
            {"name": "FREEPEOPLESEARCH.COM, LLC", "email": "privacy@freepeoplesearch.example", "status": "letter written, not sent"},
            {"name": "PEOPLEFINDERS EXAMPLE", "email": "", "status": "not asked yet"},
            {"name": "PEOPLE DATA LABS EXAMPLE", "email": "privacy@pdl.example", "status": "skipped by you"}]})),
        ("requests".into(), json!({"requests": 3, "page": 1, "pages": 1, "rows": [
            {"ref": "req-f6a251f5", "company": "CHECKPEOPLE, LLC", "sent": "2026-11-20", "state": "they say deleted", "theirs": "CP-88231"},
            {"ref": "req-3d3c26cb", "company": "FREEPEOPLESEARCH.COM, LLC", "sent": "", "state": "letter written, not sent", "theirs": ""},
            {"ref": "req-91be02aa", "company": "PEOPLEFINDERS EXAMPLE", "sent": "2026-11-02", "state": "overdue", "theirs": ""}]})),
        ("personas".into(), json!("1. Backyard Astronomer (backyard-astronomer)\n2. Devoted Birdwatcher (devoted-birdwatcher)\n3. Sourdough Zealot (sourdough-zealot)\n4. Vintage Tractor Collector (vintage-tractor-collector)\n5. Weekend Angler (weekend-angler)")),
    ]
}
