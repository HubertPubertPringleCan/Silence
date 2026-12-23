//! Public IP check and the kill switch: after connecting a VPN the public IP must have changed,
//! or Silence refuses to open the browser for that identity (unless the person overrides it).

use crate::config::check_base_url;
use crate::http::Http;
use crate::{Error, Result};
use std::net::IpAddr;

pub trait IpChecker: Send + Sync {
    fn public_ip(&self) -> Result<String>;
    /// The public IP a browser using this proxy ("name:port") has, and the proxy's address.
    fn public_ip_via(&self, _proxy: &str) -> Result<(String, String)> {
        Err(Error::Http("this IP check can't go through a proxy".into()))
    }
}

pub struct HttpIpChecker {
    url: String,
    http: Http,
}

impl HttpIpChecker {
    pub fn new(url: &str) -> Result<Self> {
        check_base_url(url)?;
        Ok(Self { url: url.into(), http: Http::new() })
    }
}

/// Accepts `{"ip":"1.2.3.4"}` or a plain-text address.
pub fn parse_ip_answer(body: &str) -> Result<String> {
    let text = match serde_json::from_str::<serde_json::Value>(body) {
        Ok(v) => v
            .get("ip")
            .or_else(|| v.get("IPv4"))
            .or_else(|| v.get("address"))
            .and_then(|x| x.as_str())
            .map(str::to_string)
            .unwrap_or_default(),
        Err(_) => body.trim().to_string(),
    };
    text.parse::<IpAddr>().map(|ip| ip.to_string()).map_err(|_| Error::Http("the IP check didn't answer with an IP address".into()))
}

impl IpChecker for HttpIpChecker {
    fn public_ip(&self) -> Result<String> {
        let resp = self.http.request("GET", &self.url, &[("Accept", "application/json, text/plain")], None)?;
        if !resp.ok() {
            return Err(Error::Http(format!("IP check: {}", resp.reason())));
        }
        parse_ip_answer(&resp.body)
    }
    fn public_ip_via(&self, proxy: &str) -> Result<(String, String)> {
        let addr = crate::proxy::resolve(proxy)?;
        Ok((crate::proxy::public_ip_via(addr, &self.url)?, addr.to_string()))
    }
}

/// The kill-switch decision: `Ok` when it's safe to go on.
pub fn verify_changed(before: &str, after: &str, require_change: bool, override_same_ip: bool) -> Result<()> {
    if before != after || !require_change || override_same_ip {
        return Ok(());
    }
    Err(Error::KillSwitch(format!(
        "your public IP is still {after} after connecting the VPN, so the site would see your real address. \
         Nothing was opened. Check the VPN, or override explicitly if you know it's fine."
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_answers() {
        assert_eq!(parse_ip_answer(r#"{"ip":"203.0.113.7"}"#).unwrap(), "203.0.113.7");
        assert_eq!(parse_ip_answer("2001:db8::1\n").unwrap(), "2001:db8::1");
        assert!(parse_ip_answer("<html>").is_err());
    }

    #[test]
    fn kill_switch() {
        assert!(verify_changed("1.1.1.1", "2.2.2.2", true, false).is_ok());
        assert!(verify_changed("1.1.1.1", "1.1.1.1", true, false).is_err());
        assert!(verify_changed("1.1.1.1", "1.1.1.1", true, true).is_ok());
        assert!(verify_changed("1.1.1.1", "1.1.1.1", false, false).is_ok());
    }

    #[test]
    fn http_checker_against_mock() {
        let srv = crate::mock::server::MockServer::start(vec![(200, r#"{"ip":"198.51.100.4"}"#.into())]);
        let c = HttpIpChecker::new(&format!("{}/?format=json", srv.url())).unwrap();
        assert_eq!(c.public_ip().unwrap(), "198.51.100.4");
        assert!(HttpIpChecker::new("http://api.ipify.org").is_err());
    }
}
