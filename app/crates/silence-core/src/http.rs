//! A tiny blocking HTTP layer over `ureq` (rustls). Callers check URLs with
//! `config::check_base_url` first, so only HTTPS (or localhost) is ever contacted.

use crate::{Error, Result};
use std::time::Duration;

pub struct Http {
    agent: ureq::Agent,
}

pub struct Response {
    pub status: u16,
    pub body: String,
}

impl Response {
    pub fn ok(&self) -> bool {
        (200..300).contains(&self.status)
    }
    pub fn json(&self) -> Result<serde_json::Value> {
        serde_json::from_str(&self.body).map_err(|e| Error::Http(format!("unexpected answer (not JSON): {e}")))
    }
    /// A short reason from an error answer: its "message"/"error" field, or the status code.
    pub fn reason(&self) -> String {
        let from_json = serde_json::from_str::<serde_json::Value>(&self.body).ok().and_then(|v| {
            ["message", "error", "detail"].iter().find_map(|k| v.get(*k).and_then(|m| m.as_str()).map(str::to_string))
        });
        match from_json {
            Some(m) => format!("HTTP {}: {m}", self.status),
            None => format!("HTTP {}", self.status),
        }
    }
}

impl Default for Http {
    fn default() -> Self {
        Self::new()
    }
}

impl Http {
    pub fn new() -> Self {
        let config = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(20)))
            .http_status_as_error(false)
            .user_agent("silence/0.1")
            .build();
        Self { agent: ureq::Agent::new_with_config(config) }
    }

    /// `method` is GET, POST or DELETE. Headers are (name, value) pairs; values may hold tokens,
    /// which never end up in an error message.
    pub fn request(&self, method: &str, url: &str, headers: &[(&str, &str)], json_body: Option<&str>) -> Result<Response> {
        let map = |e: ureq::Error| Error::Http(redact_url(&e.to_string()));
        let result = match method {
            "GET" => {
                let mut r = self.agent.get(url);
                for (k, v) in headers {
                    r = r.header(*k, *v);
                }
                r.call()
            }
            "DELETE" => {
                let mut r = self.agent.delete(url);
                for (k, v) in headers {
                    r = r.header(*k, *v);
                }
                r.call()
            }
            "POST" => {
                let mut r = self.agent.post(url);
                for (k, v) in headers {
                    r = r.header(*k, *v);
                }
                match json_body {
                    Some(b) => r.header("Content-Type", "application/json").send(b),
                    None => r.send_empty(),
                }
            }
            other => return Err(Error::Http(format!("unsupported method {other}"))),
        };
        let mut resp = result.map_err(map)?;
        let status = resp.status().as_u16();
        let body = resp.body_mut().read_to_string().map_err(map)?;
        Ok(Response { status, body })
    }
}

/// Error texts may include the URL; drop any query string in case it carries something private.
fn redact_url(s: &str) -> String {
    match s.find('?') {
        Some(i) => format!("{}?…", &s[..i]),
        None => s.to_string(),
    }
}
