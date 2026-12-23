//! Email alias services (open source): addy.io and SimpleLogin, both self-hostable.
//!
//! Endpoints follow the build spec; check them against each provider's current API docs:
//! addy.io <https://app.addy.io/docs>, SimpleLogin <https://github.com/simple-login/app/blob/master/docs/api.md>.

use crate::config::check_base_url;
use crate::http::{Http, Response};
use crate::{Error, Result};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Alias {
    pub id: String,
    pub email: String,
}

/// Mail counts, where the service reports them.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AliasStats {
    pub forwarded: u64,
    pub blocked: u64,
    pub replied: u64,
    #[serde(default)]
    pub active: Option<bool>,
}

pub trait AliasProvider: Send + Sync {
    fn name(&self) -> &str;
    fn create_alias(&self, site: &str, note: &str) -> Result<Alias>;
    fn set_active(&self, alias_id: &str, active: bool) -> Result<()>;
    fn stats(&self, alias_id: &str) -> Result<AliasStats>;
    /// Asks the service whether the key works (without creating anything); says whose account.
    fn check_account(&self) -> Result<String> {
        Ok(format!("{} is ready", self.name()))
    }
}

fn id_string(v: &serde_json::Value) -> Option<String> {
    match v {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn num(v: &serde_json::Value, key: &str) -> u64 {
    v.get(key).and_then(|x| x.as_u64().or_else(|| x.as_str().and_then(|s| s.parse().ok()))).unwrap_or(0)
}

fn trim_base(url: &str) -> String {
    url.trim_end_matches('/').to_string()
}

// ---------------------------------------------------------------- addy.io

pub struct Addy {
    base_url: String,
    domain: String,
    format: String,
    token: SecretString,
    http: Http,
}

impl Addy {
    pub fn new(base_url: &str, domain: &str, format: &str, token: SecretString) -> Result<Self> {
        check_base_url(base_url)?;
        Ok(Self { base_url: trim_base(base_url), domain: domain.into(), format: format.into(), token, http: Http::new() })
    }

    fn call(&self, method: &str, path: &str, body: Option<&str>) -> Result<Response> {
        let auth = format!("Bearer {}", self.token.expose_secret());
        let headers = [
            ("Authorization", auth.as_str()),
            ("Accept", "application/json"),
            ("X-Requested-With", "XMLHttpRequest"),
        ];
        let resp = self.http.request(method, &format!("{}{}", self.base_url, path), &headers, body)?;
        if !resp.ok() {
            return Err(Error::alias("addy", resp.reason()));
        }
        Ok(resp)
    }
}

impl AliasProvider for Addy {
    fn name(&self) -> &str {
        "addy"
    }

    fn check_account(&self) -> Result<String> {
        let v = self.call("GET", "/api/v1/account-details", None)?.json()?;
        let user = v.pointer("/data/username").and_then(|u| u.as_str()).unwrap_or("your account");
        Ok(format!("addy.io accepted the key (account: {user})"))
    }

    fn create_alias(&self, site: &str, note: &str) -> Result<Alias> {
        let description = if note.is_empty() { site.to_string() } else { format!("{site} — {note}") };
        let mut body = serde_json::json!({ "description": description, "format": self.format });
        if !self.domain.is_empty() {
            body["domain"] = serde_json::Value::String(self.domain.clone());
        }
        let v = self.call("POST", "/api/v1/aliases", Some(&body.to_string()))?.json()?;
        let data = v.get("data").ok_or_else(|| Error::alias("addy", "answer has no data"))?;
        let id = data.get("id").and_then(id_string).ok_or_else(|| Error::alias("addy", "answer has no alias id"))?;
        let email = data
            .get("email")
            .and_then(|e| e.as_str())
            .ok_or_else(|| Error::alias("addy", "answer has no alias email"))?
            .to_string();
        Ok(Alias { id, email })
    }

    fn set_active(&self, alias_id: &str, active: bool) -> Result<()> {
        if active {
            let body = serde_json::json!({ "id": alias_id }).to_string();
            self.call("POST", "/api/v1/active-aliases", Some(&body))?;
        } else {
            self.call("DELETE", &format!("/api/v1/active-aliases/{}", path_segment(alias_id)), None)?;
        }
        Ok(())
    }

    fn stats(&self, alias_id: &str) -> Result<AliasStats> {
        let v = self.call("GET", &format!("/api/v1/aliases/{}", path_segment(alias_id)), None)?.json()?;
        let d = v.get("data").ok_or_else(|| Error::alias("addy", "answer has no data"))?;
        Ok(AliasStats {
            forwarded: num(d, "emails_forwarded"),
            blocked: num(d, "emails_blocked"),
            replied: num(d, "emails_replied"),
            active: d.get("active").and_then(|a| a.as_bool()),
        })
    }
}

// ---------------------------------------------------------------- SimpleLogin

pub struct SimpleLogin {
    base_url: String,
    key: SecretString,
    http: Http,
}

impl SimpleLogin {
    pub fn new(base_url: &str, key: SecretString) -> Result<Self> {
        check_base_url(base_url)?;
        Ok(Self { base_url: trim_base(base_url), key, http: Http::new() })
    }

    fn call(&self, method: &str, path: &str, body: Option<&str>) -> Result<Response> {
        let headers = [("Authentication", self.key.expose_secret()), ("Accept", "application/json")];
        let resp = self.http.request(method, &format!("{}{}", self.base_url, path), &headers, body)?;
        if !resp.ok() {
            return Err(Error::alias("simplelogin", resp.reason()));
        }
        Ok(resp)
    }

    fn enabled(&self, alias_id: &str) -> Result<serde_json::Value> {
        self.call("GET", &format!("/api/aliases/{}", path_segment(alias_id)), None)?.json()
    }
}

impl AliasProvider for SimpleLogin {
    fn name(&self) -> &str {
        "simplelogin"
    }

    fn check_account(&self) -> Result<String> {
        let v = self.call("GET", "/api/user_info", None)?.json()?;
        let who = v.get("email").or_else(|| v.get("name")).and_then(|u| u.as_str()).unwrap_or("your account");
        Ok(format!("SimpleLogin accepted the key (account: {who})"))
    }

    fn create_alias(&self, site: &str, note: &str) -> Result<Alias> {
        let note = if note.is_empty() { site.to_string() } else { format!("{site} — {note}") };
        let body = serde_json::json!({ "note": note }).to_string();
        // `site` is a normalised domain (letters, digits, '-', '.'), safe in a query string.
        let v = self.call("POST", &format!("/api/alias/random/new?hostname={site}"), Some(&body))?.json()?;
        let id = v.get("id").and_then(id_string).ok_or_else(|| Error::alias("simplelogin", "answer has no alias id"))?;
        let email = v
            .get("alias")
            .or_else(|| v.get("email"))
            .and_then(|e| e.as_str())
            .ok_or_else(|| Error::alias("simplelogin", "answer has no alias email"))?
            .to_string();
        Ok(Alias { id, email })
    }

    fn set_active(&self, alias_id: &str, active: bool) -> Result<()> {
        // The API only toggles, so read the current state first to make this idempotent.
        let current = self.enabled(alias_id)?.get("enabled").and_then(|e| e.as_bool());
        if current != Some(active) {
            self.call("POST", &format!("/api/aliases/{}/toggle", path_segment(alias_id)), None)?;
        }
        Ok(())
    }

    fn stats(&self, alias_id: &str) -> Result<AliasStats> {
        let v = self.enabled(alias_id)?;
        Ok(AliasStats {
            forwarded: num(&v, "nb_forward"),
            blocked: num(&v, "nb_block"),
            replied: num(&v, "nb_reply"),
            active: v.get("enabled").and_then(|a| a.as_bool()),
        })
    }
}

// ---------------------------------------------------------------- your own domain

/// Aliases on a domain you own whose mail server forwards every address (catch-all). They are
/// made on this computer from random words; no alias service is contacted. Turning one off
/// has to be done at your mail host (Silence only marks it).
pub struct OwnDomain {
    domains: Vec<String>,
}

impl OwnDomain {
    pub fn new(domain: &str) -> Result<Self> {
        Self::pool(domain, &[])
    }

    /// The main domain plus any others you own; each alias picks one at random.
    pub fn pool(domain: &str, more: &[String]) -> Result<Self> {
        let mut domains: Vec<String> = Vec::new();
        for d in std::iter::once(domain).chain(more.iter().map(String::as_str)) {
            let d = crate::domain::normalize_site(d).map_err(|_| Error::alias("domain", format!("{d:?} isn't a domain")))?;
            if !domains.contains(&d) {
                domains.push(d);
            }
        }
        Ok(Self { domains })
    }
}

impl AliasProvider for OwnDomain {
    fn name(&self) -> &str {
        "domain"
    }
    fn create_alias(&self, _site: &str, _note: &str) -> Result<Alias> {
        use rand::Rng;
        let words = crate::password::wordlist();
        let mut rng = rand::rngs::OsRng;
        let a = words[rng.gen_range(0..words.len())].replace('-', "");
        let b = words[rng.gen_range(0..words.len())].replace('-', "");
        let n: u16 = rng.gen_range(10..1000);
        let local = format!("{a}.{b}{n}");
        let domain = &self.domains[rng.gen_range(0..self.domains.len())];
        Ok(Alias { id: local.clone(), email: format!("{local}@{domain}") })
    }
    fn set_active(&self, _alias_id: &str, _active: bool) -> Result<()> {
        Err(Error::alias("domain", "aliases on your own domain are switched off at your mail host; Silence can't do it"))
    }
    fn stats(&self, _alias_id: &str) -> Result<AliasStats> {
        Err(Error::alias("domain", "your own domain doesn't report mail counts"))
    }
}

/// Alias ids are numbers or UUIDs; refuse anything that could change the URL path.
fn path_segment(id: &str) -> String {
    id.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-').collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::server::MockServer;

    #[test]
    fn addy_create_toggle_stats() {
        let srv = MockServer::start(vec![
            (201, r#"{"data":{"id":"50c9e585-e7f5-41c4-9016-9014c15454bc","email":"abc123@anonaddy.me","active":true}}"#.into()),
            (200, "".into()),
            (200, r#"{"data":{"id":"x","active":false}}"#.into()),
            (200, r#"{"data":{"emails_forwarded":7,"emails_blocked":2,"emails_replied":1,"active":true}}"#.into()),
            (401, r#"{"message":"Unauthenticated."}"#.into()),
        ]);
        let p = Addy::new(&srv.url(), "anonaddy.me", "random_characters", SecretString::from("tok".to_string())).unwrap();
        let a = p.create_alias("example.com", "note").unwrap();
        assert_eq!(a.email, "abc123@anonaddy.me");
        assert_eq!(a.id, "50c9e585-e7f5-41c4-9016-9014c15454bc");
        p.set_active(&a.id, false).unwrap();
        p.set_active(&a.id, true).unwrap();
        let s = p.stats(&a.id).unwrap();
        assert_eq!((s.forwarded, s.blocked, s.replied, s.active), (7, 2, 1, Some(true)));
        let err = p.create_alias("x.com", "").unwrap_err().to_string();
        assert!(err.contains("Unauthenticated"), "{err}");
        assert!(!err.contains("tok"));

        let reqs = srv.requests();
        assert!(reqs[0].starts_with("POST /api/v1/aliases "));
        assert!(reqs[0].to_lowercase().contains("authorization: bearer tok"));
        assert!(reqs[0].to_lowercase().contains("x-requested-with: xmlhttprequest"));
        assert!(reqs[0].contains("\"domain\":\"anonaddy.me\""));
        assert!(reqs[1].starts_with("DELETE /api/v1/active-aliases/50c9e585-e7f5-41c4-9016-9014c15454bc "));
        assert!(reqs[2].starts_with("POST /api/v1/active-aliases "));
        assert!(reqs[3].starts_with("GET /api/v1/aliases/"));
    }

    #[test]
    fn simplelogin_create_and_toggle() {
        let srv = MockServer::start(vec![
            (201, r#"{"id":42,"alias":"random.word@simplelogin.com","enabled":true}"#.into()),
            (200, r#"{"id":42,"enabled":true,"nb_forward":3,"nb_block":1,"nb_reply":0}"#.into()),
            (200, r#"{"enabled":false}"#.into()),
            (200, r#"{"id":42,"enabled":false,"nb_forward":3,"nb_block":1,"nb_reply":0}"#.into()),
        ]);
        let p = SimpleLogin::new(&srv.url(), SecretString::from("key".to_string())).unwrap();
        let a = p.create_alias("example.com", "").unwrap();
        assert_eq!(a, Alias { id: "42".into(), email: "random.word@simplelogin.com".into() });
        p.set_active("42", false).unwrap();
        let s = p.stats("42").unwrap();
        assert_eq!((s.forwarded, s.blocked, s.active), (3, 1, Some(false)));
        let reqs = srv.requests();
        assert!(reqs[0].starts_with("POST /api/alias/random/new?hostname=example.com "));
        assert!(reqs[0].to_lowercase().contains("authentication: key"));
        assert!(reqs[2].starts_with("POST /api/aliases/42/toggle "));
    }

    #[test]
    fn own_domain_is_local() {
        let p = OwnDomain::new("mail.example.org").unwrap();
        let a = p.create_alias("shop.com", "").unwrap();
        assert!(a.email.ends_with("@mail.example.org"));
        assert_ne!(a.email, p.create_alias("shop.com", "").unwrap().email);
        assert!(OwnDomain::new("nope").is_err());
    }

    #[test]
    fn own_domain_pool_uses_every_domain() {
        let p = OwnDomain::pool("one.example.org", &["two.example.net".into(), "one.example.org".into()]).unwrap();
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..200 {
            seen.insert(p.create_alias("shop.com", "").unwrap().email.split('@').nth(1).unwrap().to_string());
        }
        assert_eq!(seen.into_iter().collect::<Vec<_>>(), ["one.example.org", "two.example.net"]);
        assert!(OwnDomain::pool("one.example.org", &["nope".into()]).is_err());
    }

    #[test]
    fn checks_keys_without_creating_anything() {
        let srv = MockServer::start(vec![
            (200, r#"{"data":{"id":"u1","username":"quietfox"}}"#.into()),
            (401, r#"{"message":"Unauthenticated."}"#.into()),
            (200, r#"{"name":"Q","email":"q@example.org"}"#.into()),
        ]);
        let a = Addy::new(&srv.url(), "", "random_characters", SecretString::from("t".to_string())).unwrap();
        assert!(a.check_account().unwrap().contains("quietfox"));
        assert!(a.check_account().unwrap_err().to_string().contains("Unauthenticated"));
        let s = SimpleLogin::new(&srv.url(), SecretString::from("k".to_string())).unwrap();
        assert!(s.check_account().unwrap().contains("q@example.org"));
        let reqs = srv.requests();
        assert!(reqs[0].starts_with("GET /api/v1/account-details "));
        assert!(reqs[2].starts_with("GET /api/user_info "));
    }

    #[test]
    fn refuses_plain_http() {
        assert!(Addy::new("http://app.addy.io", "", "", SecretString::from("t".to_string())).is_err());
        assert!(SimpleLogin::new("http://example.org", SecretString::from("t".to_string())).is_err());
    }
}
