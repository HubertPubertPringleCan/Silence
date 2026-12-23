//! Silence core: everything pluggable sits behind a trait here (alias services, password vaults,
//! VPNs, browser launchers). The CLI and the GUI only call into this crate.

pub mod alias;
pub mod breach;
pub mod brokers;
pub mod browser;
pub mod config;
pub mod doctor;
pub mod domain;
pub mod error;
pub mod flow;
pub mod fsutil;
pub mod host;
pub mod http;
pub mod extension;
pub mod index;
pub mod ipcheck;
pub mod localvault;
pub mod level;
pub mod mail;
pub mod native;
pub mod password;
pub mod proc;
pub mod proxy;
pub mod secrets;
pub mod services;
pub mod signup;
pub mod tools;
pub mod tz;
pub mod vault;
pub mod vpn;

#[cfg(any(test, feature = "testing"))]
pub mod mock;

pub use error::{Error, Result};
