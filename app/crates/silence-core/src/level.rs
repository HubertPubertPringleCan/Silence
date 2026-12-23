//! How anonymous someone wants to be, what that costs in effort, and the settings that go with it.
//! The start page shows these; nothing changes until the person says so.

use crate::config::{toml_str, Config};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    Everyday,
    Separate,
    Maximum,
}

pub const LEVELS: [Level; 3] = [Level::Everyday, Level::Separate, Level::Maximum];

/// Saved instead of a level when someone keeps the settings they had.
pub const CUSTOM: &str = "custom";

/// Something only the person can do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Todo {
    Vault,
    Aliases,
    Vpn,
    Browsers,
    Brokers,
    /// A habit, with nothing in Silence to set up.
    Habit,
}

/// One setting, as it is and as this level wants it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change {
    pub label: String,
    pub why: &'static str,
    pub now: String,
    pub then: String,
    /// Where it goes in the config file, as TOML.
    pub section: String,
    pub key: &'static str,
    pub value: String,
}

impl Change {
    pub fn needed(&self) -> bool {
        self.now != self.then
    }
}

impl Level {
    pub fn key(self) -> &'static str {
        match self {
            Level::Everyday => "everyday",
            Level::Separate => "separate",
            Level::Maximum => "maximum",
        }
    }

    pub fn from_key(key: &str) -> Option<Self> {
        LEVELS.into_iter().find(|l| l.key() == key)
    }

    pub fn name(self) -> &'static str {
        match self {
            Level::Everyday => "Everyday",
            Level::Separate => "Separate",
            Level::Maximum => "Maximum",
        }
    }

    pub fn goal(self) -> &'static str {
        match self {
            Level::Everyday => "Stop spam and leaked passwords from spreading between my accounts.",
            Level::Separate => "Keep sites and data brokers from matching my accounts to each other.",
            Level::Maximum => "Leave as little as possible that leads back to me.",
        }
    }

    pub fn effort(self) -> &'static str {
        match self {
            Level::Everyday => "Low effort",
            Level::Separate => "Medium effort",
            Level::Maximum => "High effort",
        }
    }

    pub fn cost(self) -> &'static str {
        match self {
            Level::Everyday => "Free. Sites work as usual.",
            Level::Separate => "Needs a paid VPN. More CAPTCHAs, and some sites ask for a phone number.",
            Level::Maximum => "Needs a paid VPN and careful habits. The most CAPTCHAs, and some sites break or refuse you.",
        }
    }

    pub fn hides(self) -> &'static [&'static str] {
        match self {
            Level::Everyday => &["Your real email address", "Which accounts share a password: none do", "Cookies from one site to another"],
            Level::Separate => &["Everything in Everyday", "Your home IP address", "That your accounts belong together: each has its own email, server and browser"],
            Level::Maximum => &["Everything in Separate", "More of what makes your browser recognizable", "Your name, if you also follow the steps below"],
        }
    }

    pub fn shows(self) -> &'static [&'static str] {
        match self {
            Level::Everyday => &["Your home IP address, which can tie your accounts together", "Anything you type in yourself"],
            Level::Separate => &["Your name, phone or card, if you give them to a site", "Your real inbox, to the alias service"],
            Level::Maximum => &["What you write and how you behave on a site", "An investigator or government looking for you in particular: use Tor Browser or Tails"],
        }
    }

    pub fn wants_vpn(self) -> bool {
        self != Level::Everyday
    }

    /// What the person has to do, in order.
    pub fn todos(self) -> Vec<(Todo, &'static str)> {
        let mut v = vec![
            (Todo::Vault, "Create a password vault, so every site gets its own password."),
            (Todo::Aliases, "Connect an email alias service, so every site gets its own address."),
        ];
        if self.wants_vpn() {
            v.push((Todo::Vpn, "Plug in a VPN. With Mullvad, every site's browser can have its own server."));
        }
        v.push((Todo::Browsers, "Add the Silence extension to your browser."));
        match self {
            Level::Everyday => {}
            Level::Separate => {
                v.push((Todo::Habit, "Let each site keep the same server. Changing it often makes sites suspicious."));
                v.push((Todo::Habit, "If a site insists on a phone number, your real one links that account to you."));
            }
            Level::Maximum => {
                v.push((Todo::Brokers, "Ask data brokers to delete what they already have about you."));
                v.push((Todo::Habit, "Send aliases to an inbox that isn't in your name."));
                v.push((Todo::Habit, "Use the alias service's shared domain. A domain of your own points to you."));
                v.push((Todo::Habit, "Pay for the VPN without your name. Mullvad takes cash and Monero."));
                v.push((Todo::Habit, "Never reuse a username, photo, birthday or card between accounts."));
                v.push((Todo::Habit, "If a site blocks the VPN, sign up once on public Wi-Fi with the VPN off, then turn it on for daily use."));
            }
        }
        v
    }

    /// The settings that go with this level. `installed` is (key, name) of the browsers here and
    /// `default` the key of the one used now.
    pub fn changes(self, cfg: &Config, installed: &[(String, String)], default: Option<&str>) -> Vec<Change> {
        let on = |b: bool| if b { "On" } else { "Off" }.to_string();
        let switch = |label: &str, why, section: &str, key, now: bool, then: bool| Change {
            label: label.into(),
            why,
            now: on(now),
            then: on(then),
            section: section.into(),
            key,
            value: then.to_string(),
        };
        let d = &cfg.defaults;
        let vpn = self.wants_vpn();
        let mut v = vec![
            switch(
                "Always use the VPN",
                if vpn { "Every sign-up, login and opened site hides your home IP." } else { "Only identities you set to use the VPN go through it." },
                "defaults",
                "always_vpn",
                d.always_vpn,
                vpn,
            ),
            switch("VPN for new identities", "What the New identity form starts with.", "defaults", "use_vpn_for_new", d.use_vpn_for_new, vpn),
        ];
        if vpn {
            v.push(switch("A server for each site", "Sites can't match your accounts by IP. Works with Mullvad.", "defaults", "per_browser_server", d.per_browser_server, true));
            v.push(switch("Stop if the IP didn't change", "Nothing opens when the VPN isn't hiding you.", "ip_check", "require_change", cfg.ip_check.require_change, true));
        }
        let name = |key: &str| installed.iter().find(|b| b.0 == key).map(|b| b.1.clone());
        let mut browser = default.map(str::to_string);
        if vpn {
            // These can each have a server of their own; LibreWolf shares the least by itself.
            let best = ["librewolf", "firefox", "brave"].into_iter().find(|k| name(k).is_some());
            if let Some(best) = best {
                v.push(Change {
                    label: "Browser".into(),
                    why: "Blocks trackers and can have its own server. Counts for new identities.",
                    now: default.and_then(name).unwrap_or_else(|| "None".into()),
                    then: name(best).unwrap_or_default(),
                    section: "defaults".into(),
                    key: "browser",
                    value: toml_str(best),
                });
                browser = Some(best.into());
            }
        }
        if let Some(b) = browser.filter(|b| ["librewolf", "firefox"].contains(&b.as_str())) {
            let now = cfg.browser.get(&b).and_then(|c| c.resist_fingerprinting).unwrap_or(false);
            let then = self == Level::Maximum;
            if now || then {
                v.push(switch(
                    "Resist fingerprinting",
                    if then { "Harder to recognize, but more CAPTCHAs and some broken sites. Counts for new identities." } else { "Off means fewer CAPTCHAs and broken sites. Counts for new identities." },
                    &format!("browser.{b}"),
                    "resist_fingerprinting",
                    now,
                    then,
                ));
            }
        }
        v.push(switch("Check for data breaches", "Tells you when a site or password has leaked.", "breaches", "auto_check", cfg.breaches.auto_check, true));
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::set_values;

    fn browsers() -> Vec<(String, String)> {
        [("firefox", "Firefox"), ("librewolf", "LibreWolf"), ("brave", "Brave")].map(|(k, n)| (k.into(), n.into())).to_vec()
    }

    fn apply(text: &str, level: Level) -> Config {
        let dir = std::env::temp_dir().join(format!("silence-level-{}", crate::index::Identity::new_id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("config.toml");
        std::fs::write(&p, text).unwrap();
        let cfg = Config::load(&p).unwrap();
        let c: Vec<_> = level.changes(&cfg, &browsers(), Some("firefox")).into_iter().filter(Change::needed).map(|c| (c.section, c.key, c.value)).collect();
        set_values(&p, &c).unwrap();
        assert!(std::fs::read_to_string(&p).unwrap().contains("# mine"));
        let after = Config::load(&p).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        after
    }

    #[test]
    fn levels_set_what_they_say() {
        let start = "# mine\n[defaults]\nvault = \"bitwarden\"\nbrowser = \"firefox\"\nper_browser_server = false\n";
        let low = apply(start, Level::Everyday);
        assert!(!low.defaults.always_vpn && !low.defaults.use_vpn_for_new);
        assert_eq!((low.defaults.vault.as_str(), low.defaults.browser.as_str()), ("bitwarden", "firefox"));
        let mid = apply(start, Level::Separate);
        assert!(mid.defaults.always_vpn && mid.defaults.per_browser_server && mid.ip_check.require_change);
        assert_eq!(mid.defaults.browser, "librewolf");
        assert!(!mid.browser.contains_key("librewolf"));
        let high = apply(start, Level::Maximum);
        assert_eq!(high.browser["librewolf"].resist_fingerprinting, Some(true));
    }

    #[test]
    fn nothing_left_to_change_afterwards() {
        for level in LEVELS {
            let cfg = apply("# mine\n[browser.firefox]\nresist_fingerprinting = true\n", level);
            let default = if level.wants_vpn() { "librewolf" } else { "firefox" };
            let left: Vec<_> = level.changes(&cfg, &browsers(), Some(default)).into_iter().filter(Change::needed).collect();
            assert!(left.is_empty(), "{level:?}: {left:?}");
            assert_eq!(Level::from_key(level.key()), Some(level));
        }
        assert_eq!(Level::from_key(CUSTOM), None);
    }

    #[test]
    fn no_browser_is_named_that_isnt_installed() {
        let c = Level::Maximum.changes(&Config::default(), &[], None);
        assert!(c.iter().all(|c| c.key != "browser" && c.key != "resist_fingerprinting"));
    }
}
