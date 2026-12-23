//! `silence`: the command-line side of Silence. Everything is done by `silence-core`.

use anyhow::{anyhow, bail, Context, Result};
use clap::{Parser, Subcommand};
use silence_core::alias::AliasProvider;
use silence_core::browser::{choose_default, detect, Family, ProfileLauncher, SAFARI_WARNING};
use silence_core::config::{Config, Paths, VpnConfig};
use silence_core::doctor::{self, Level};
use silence_core::domain::normalize_site;
use silence_core::flow::{self, NewOptions, NewOutcome, OpenServices, Services, Step, StepState};
use silence_core::fsutil::{format_date, now_unix};
use silence_core::index::Index;
use silence_core::signup::{self, Outcome};
use silence_core::password::{self, PasswordMode, PasswordSpec};
use silence_core::vault::{VaultBackend, VaultState};
use silence_core::vpn::{VpnProvider, VpnStatus};
use silence_core::{secrets, services, Error};
use secrecy::{ExposeSecret, SecretString};
use std::collections::BTreeMap;
use std::io::{IsTerminal, Read, Write};

#[derive(Parser)]
#[command(name = "silence", version, about = "Privacy identity hub: a unique alias, password, VPN and browser profile for every site")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Prepare a new identity for a site and open it so you can sign up.
    New {
        site: String,
        /// Don't use the VPN for this identity.
        #[arg(long)]
        no_vpn: bool,
        /// Use the VPN even if new identities don't by default.
        #[arg(long, conflicts_with = "no_vpn")]
        vpn: bool,
        /// VPN location (passed to the VPN's connect command).
        #[arg(long)]
        location: Option<String>,
        /// Don't open a browser.
        #[arg(long)]
        no_browser: bool,
        /// Browser to use for this identity (see `silence browsers`).
        #[arg(long)]
        browser: Option<String>,
        /// Alias service: addy or simplelogin.
        #[arg(long)]
        provider: Option<String>,
        /// Vault: bitwarden or keepassxc.
        #[arg(long)]
        vault: Option<String>,
        /// Password length.
        #[arg(long)]
        length: Option<usize>,
        /// Use a passphrase of words instead of characters.
        #[arg(long)]
        passphrase: bool,
        /// Words in the passphrase.
        #[arg(long)]
        words: Option<usize>,
        /// No symbols (for sites that refuse them).
        #[arg(long)]
        no_symbols: bool,
        /// Leave out easily confused characters (l, 1, O, 0...).
        #[arg(long)]
        no_ambiguous: bool,
        /// Make a new identity even if one exists.
        #[arg(long)]
        force: bool,
        /// Go on even if the IP didn't change after connecting the VPN (overrides the kill switch).
        #[arg(long)]
        allow_same_ip: bool,
        /// Note stored with the alias.
        #[arg(long)]
        note: Option<String>,
        /// Don't copy the password to the clipboard.
        #[arg(long)]
        no_clipboard: bool,
    },
    /// List the browsers Silence found.
    Browsers,
    /// Move an identity to another browser (same family keeps the profile).
    SetBrowser { site: String, name: String },
    /// Mark a site as asking for a phone number (or clear the mark). Only a nickname for the
    /// number is kept, never the number. Warns when another identity used the same number.
    Phone {
        site: String,
        /// Nickname of the number you used, e.g. "MySudo 1".
        #[arg(long)]
        label: Option<String>,
        /// Remove the mark.
        #[arg(long)]
        clear: bool,
    },
    /// The VPN and server a site always uses. Without options: show it.
    Server {
        site: String,
        /// A place or one server, e.g. `us lax` or `us-lax-wg-101`.
        location: Vec<String>,
        /// Use this VPN entry for the site instead of the default.
        #[arg(long)]
        vpn: Option<String>,
        /// Back to any server of the default VPN.
        #[arg(long, conflicts_with_all = ["location", "vpn"])]
        any: bool,
    },
    /// Say how a sign-up went: worked, captcha, number or blocked.
    Result {
        site: String,
        #[arg(value_parser = parse_outcome)]
        outcome: Outcome,
        #[arg(long, default_value = "")]
        note: String,
    },
    /// What worked and what didn't, by server, email domain, browser and time zone.
    Results {
        #[arg(long)]
        json: bool,
    },
    /// All identities.
    List {
        #[arg(long)]
        json: bool,
    },
    /// VPN (if the identity uses it) + open the site in the identity's own browser profile.
    Open {
        site: String,
        #[arg(long)]
        browser: Option<String>,
        #[arg(long)]
        allow_same_ip: bool,
    },
    /// Deactivate a site's alias (stop its mail).
    Disable { site: String },
    /// Reactivate a site's alias.
    Enable { site: String },
    /// Forwarded/blocked mail counts per alias.
    Stats { site: Option<String> },
    /// Copy an identity's password from the vault to the clipboard (cleared after 30 s).
    Password { site: String },
    /// Generate a password without making an identity.
    Generate {
        #[arg(long, default_value_t = 24)]
        length: usize,
        #[arg(long)]
        passphrase: bool,
        #[arg(long, default_value_t = 6)]
        words: usize,
        #[arg(long)]
        no_symbols: bool,
    },
    /// Control the VPN.
    Vpn {
        #[command(subcommand)]
        action: VpnCmd,
    },
    /// Check that the tools, tokens and browsers Silence needs are there.
    Doctor {
        /// Skip the network check.
        #[arg(long)]
        offline: bool,
    },
    /// Settings and tokens.
    Config {
        #[command(subcommand)]
        action: ConfigCmd,
    },
    /// The open-source programs Silence uses: which are installed, and install missing ones.
    Tools {
        #[command(subcommand)]
        action: Option<ToolsCmd>,
    },
    /// The browser extension (Chromium and Firefox families).
    Extension {
        #[command(subcommand)]
        action: ExtensionCmd,
    },
    /// Check every site you have a login for against known data breaches.
    Breaches {
        /// Don't check saved passwords (by default they are, sending only a 5-character hash prefix).
        #[arg(long)]
        no_passwords: bool,
    },
    /// Data brokers: f*ck_data_brokers (github.com/gary23w/f-ck_data_brokers) run by Silence.
    Brokers {
        #[command(subcommand)]
        action: BrokersCmd,
    },
    /// Your mailbox (read-only) and your mail app.
    Mail {
        #[command(subcommand)]
        action: MailCmd,
    },
    /// The on-computer vault.
    Vault {
        #[command(subcommand)]
        action: VaultCmd,
    },
}

#[derive(Subcommand)]
enum ToolsCmd {
    /// Show every tool and whether it's installed (the default).
    List,
    /// Install a tool, e.g. `silence tools install bitwarden-cli`.
    Install {
        tool: String,
        /// Which way to install (number from `silence tools list`); the first available one by default.
        #[arg(long)]
        method: Option<usize>,
    },
}

#[derive(Subcommand)]
enum ExtensionCmd {
    /// Write the extension's files and connect it to every browser you use.
    Install,
    /// Whether the extension's helper is registered.
    Status,
}

#[derive(Subcommand)]
enum BrokersCmd {
    /// Download (or update) the tool from its GitHub repository.
    Install,
    /// Which version Silence uses and where its records are.
    Info,
    /// Call one of its tools, e.g. `call fdb_status` or `call fdb_find_brokers text=people`.
    Call {
        tool: String,
        /// key=value arguments
        args: Vec<String>,
        /// Use the mailbox password from Silence's Mail settings (for fdb_send / fdb_check_inbox).
        #[arg(long)]
        mail: bool,
    },
    /// Every request, one line each.
    Requests {
        #[arg(default_value = "")]
        text: String,
    },
    /// Decoy personas: list, show, status, template, run NAME, add FILE, remove NAME.
    Persona {
        #[arg(default_value = "list")]
        action: String,
        #[arg(default_value = "")]
        name: String,
        #[arg(long, default_value_t = 5)]
        minutes: u32,
    },
}

#[derive(Subcommand)]
enum MailCmd {
    /// Connect your mailbox: a preset (gmail, outlook, proton-bridge, fastmail, icloud, yahoo, custom)
    /// and your username; the (app) password is read from the terminal into the keyring.
    Setup {
        provider: String,
        username: String,
        #[arg(long)]
        host: Option<String>,
        #[arg(long)]
        port: Option<u16>,
        /// tls, starttls, or none (only for this computer)
        #[arg(long)]
        security: Option<String>,
    },
    /// Sign in once to test the settings.
    Test,
    /// Read recent mail headers (read-only) and show what each alias gets.
    Check,
    /// The mail apps Silence can open.
    Apps,
    /// Choose the mail app Silence opens.
    UseApp { app: String },
    /// Open your mail app (at a site's alias mail where the app allows it).
    Open { site: Option<String> },
}

#[derive(Subcommand)]
enum VaultCmd {
    /// Create the on-computer vault with a master password.
    Init,
    /// Which vault is used and its state.
    Status,
}

#[derive(Subcommand)]
enum VpnCmd {
    /// Connect and check that the public IP changed.
    Connect {
        location: Option<String>,
        /// VPN entry to use (default: defaults.vpn).
        #[arg(long)]
        name: Option<String>,
    },
    Disconnect {
        #[arg(long)]
        name: Option<String>,
    },
    Status {
        #[arg(long)]
        name: Option<String>,
    },
    /// The VPN entries in the config.
    List,
}

#[derive(Subcommand)]
enum ConfigCmd {
    /// Read an API token from stdin and store it in the OS keyring.
    SetToken { provider: String },
    /// Remove a stored token.
    DeleteToken { provider: String },
    /// Write a commented starting config (never overwrites).
    Init,
    /// Where Silence keeps its files.
    Path,
}

struct Ctx {
    paths: Paths,
    cfg: Config,
}

impl Ctx {
    fn load() -> Result<Self> {
        let paths = Paths::discover()?;
        let cfg = Config::load(&paths.config_file)?;
        Ok(Self { paths, cfg })
    }
    fn index(&self) -> Result<Index> {
        Ok(Index::load(&self.paths.index_file())?)
    }
    fn launcher(&self) -> ProfileLauncher {
        ProfileLauncher::new(&self.cfg, self.paths.profiles_dir())
    }
}

fn main() {
    let cli = Cli::parse();
    if let Err(e) = run(cli) {
        eprintln!("silence: {e:#}");
        std::process::exit(1);
    }
}

fn run(cli: Cli) -> Result<()> {
    match cli.cmd {
        Cmd::Config { action } => config_cmd(action),
        Cmd::Generate { length, passphrase, words, no_symbols } => {
            let mode = if passphrase {
                PasswordMode::Passphrase { words, separator: "-".into() }
            } else {
                PasswordMode::Chars(PasswordSpec { length, symbols: !no_symbols, ..Default::default() })
            };
            let p = password::generate(&mode)?;
            println!("{}", p.expose_secret());
            Ok(())
        }
        Cmd::New {
            site,
            no_vpn,
            vpn,
            location,
            no_browser,
            browser,
            provider,
            vault,
            length,
            passphrase,
            words,
            no_symbols,
            no_ambiguous,
            force,
            allow_same_ip,
            note,
            no_clipboard,
        } => {
            let ctx = Ctx::load()?;
            let d = &ctx.cfg.defaults;
            let mode = if passphrase {
                PasswordMode::Passphrase { words: words.unwrap_or(d.passphrase_words), separator: "-".into() }
            } else {
                PasswordMode::Chars(PasswordSpec {
                    length: length.unwrap_or(d.password_length),
                    symbols: !no_symbols,
                    avoid_ambiguous: no_ambiguous,
                    ..Default::default()
                })
            };
            let opts = NewOptions {
                site,
                use_vpn: !no_vpn && (vpn || ctx.cfg.vpn_required(d.use_vpn_for_new)),
                vpn_location: location,
                pin_server: true,
                open_browser: !no_browser,
                browser,
                password: mode,
                force,
                override_same_ip: allow_same_ip,
                note: note.unwrap_or_default(),
            };
            new_cmd(&ctx, opts, provider, vault, !no_clipboard)
        }
        Cmd::Browsers => browsers_cmd(&Ctx::load()?),
        Cmd::SetBrowser { site, name } => {
            let ctx = Ctx::load()?;
            let domain = normalize_site(&site)?;
            let mut index = ctx.index()?;
            let mut ident = index.find(&domain).cloned().ok_or_else(|| anyhow!("no identity for {domain}"))?;
            let msg = ctx.launcher().switch(&mut ident, &name)?;
            index.upsert(ident)?;
            println!("{msg}");
            Ok(())
        }
        Cmd::Phone { site, label, clear } => {
            let ctx = Ctx::load()?;
            let domain = normalize_site(&site)?;
            let mut index = ctx.index()?;
            if index.find(&domain).is_none() {
                return Err(anyhow!("no identity for {domain}"));
            }
            let label = label.map(|l| l.trim().to_string()).filter(|l| !l.is_empty());
            index.update(&domain, |i| {
                i.needs_phone = !clear;
                i.phone_label = if clear { None } else { label.clone().or_else(|| i.phone_label.clone()) };
            })?;
            if clear {
                println!("{domain}: no longer marked as needing a number");
            } else {
                println!("{domain}: marked as needing a phone number");
                let current = index.find(&domain).and_then(|i| i.phone_label.clone());
                if let Some(l) = current {
                    let others = index.sharing_phone(&domain, &l);
                    if !others.is_empty() {
                        let names: Vec<&str> = others.iter().map(|i| i.domain.as_str()).collect();
                        println!("Warning: \"{l}\" is also used by {}. Sites can link those accounts through the shared number.", names.join(", "));
                    }
                }
            }
            Ok(())
        }
        Cmd::Server { site, location, vpn, any } => server_cmd(&Ctx::load()?, &site, &location.join(" "), vpn, any),
        Cmd::Result { site, outcome, note } => {
            let ctx = Ctx::load()?;
            let domain = normalize_site(&site)?;
            let mut index = ctx.index()?;
            index.record_outcome(&domain, outcome, &note)?;
            println!("{domain}: {}", outcome.label());
            let log = index.signup_log()?;
            let last = log.iter().rev().find(|a| a.site == domain && a.outcome.is_some());
            if let Some(c) = last.and_then(|a| signup::compare(a, &log)) {
                let other = format!("{} ({})", c.with.site, c.with.outcome.map(|o| o.label().to_lowercase()).unwrap_or_default());
                if c.differences.is_empty() {
                    println!("Nothing Silence keeps track of was different from {other}.");
                } else {
                    println!("Different from {other}:");
                    for (what, here, there) in &c.differences {
                        println!("  {what}: {here}, there {there}");
                    }
                }
            }
            Ok(())
        }
        Cmd::Results { json } => results_cmd(&Ctx::load()?, json),
        Cmd::List { json } => list_cmd(&Ctx::load()?, json),
        Cmd::Open { site, browser, allow_same_ip } => open_cmd(&Ctx::load()?, &site, browser.as_deref(), allow_same_ip),
        Cmd::Disable { site } => toggle_cmd(&Ctx::load()?, &site, false),
        Cmd::Enable { site } => toggle_cmd(&Ctx::load()?, &site, true),
        Cmd::Stats { site } => stats_cmd(&Ctx::load()?, site.as_deref()),
        Cmd::Password { site } => password_cmd(&Ctx::load()?, &site),
        Cmd::Vpn { action } => vpn_cmd(&Ctx::load()?, action),
        Cmd::Doctor { offline } => doctor_cmd(&Ctx::load()?, offline),
        Cmd::Tools { action } => tools_cmd(&Ctx::load()?, action.unwrap_or(ToolsCmd::List)),
        Cmd::Extension { action } => extension_cmd(action),
        Cmd::Vault { action } => vault_cmd(&Ctx::load()?, action),
        Cmd::Breaches { no_passwords } => breaches_cmd(&Ctx::load()?, !no_passwords),
        Cmd::Mail { action } => mail_cmd(&Ctx::load()?, action),
        Cmd::Brokers { action } => brokers_cmd(&Ctx::load()?, action),
    }
}

fn config_cmd(action: ConfigCmd) -> Result<()> {
    match action {
        ConfigCmd::SetToken { provider } => {
            if !services::TOKEN_PROVIDERS.contains(&provider.as_str()) && provider != services::HIBP_KEY && provider != silence_core::mail::KEYRING_ACCOUNT {
                bail!("unknown provider {provider:?}; use one of {}, or {}", services::TOKEN_PROVIDERS.join(", "), services::HIBP_KEY);
            }
            let token = read_secret(&format!("API token for {provider}: "))?;
            let saved = match secrets::set_token(&provider, token.expose_secret()) {
                Ok(w) => w,
                Err(e) => {
                    // No keyring here: keys go into the Silence vault, which has to be open.
                    let ctx = Ctx::load()?;
                    let v = services::vault_backend(&ctx.cfg, "local")?;
                    if v.state() == VaultState::Unlocked {
                        return Err(e.into());
                    }
                    eprintln!("No system keyring here, so the key goes into your Silence vault.");
                    unlock(v.as_ref())?;
                    secrets::set_token(&provider, token.expose_secret())?
                }
            };
            println!("Saved {}.", saved.label());
            if services::TOKEN_PROVIDERS.contains(&provider.as_str()) {
                let ctx = Ctx::load()?;
                match services::alias_provider(&ctx.cfg, &provider).and_then(|p| p.check_account()) {
                    Ok(t) => println!("{t}."),
                    Err(e) => println!("But the key didn't work: {e}"),
                }
            }
            Ok(())
        }
        ConfigCmd::DeleteToken { provider } => {
            secrets::delete_token(&provider)?;
            println!("Removed the {provider} token.");
            Ok(())
        }
        ConfigCmd::Init => {
            let paths = Paths::discover()?;
            if Config::write_example(&paths.config_file)? {
                println!("Wrote {}. Edit it to match your VPN, vault and browsers.", paths.config_file.display());
            } else {
                println!("{} already exists; left as it is.", paths.config_file.display());
            }
            Ok(())
        }
        ConfigCmd::Path => {
            let paths = Paths::discover()?;
            println!("config:   {}", paths.config_file.display());
            println!("index:    {}", paths.index_file().display());
            println!("profiles: {}", paths.profiles_dir().display());
            Ok(())
        }
    }
}

/// A secret from the terminal (not echoed), or the first line of stdin when piped.
fn read_secret(prompt: &str) -> Result<SecretString> {
    let s = if std::io::stdin().is_terminal() {
        rpassword::prompt_password(prompt)?
    } else {
        let mut s = String::new();
        std::io::stdin().read_to_string(&mut s)?;
        s.lines().next().unwrap_or("").to_string()
    };
    if s.trim().is_empty() {
        bail!("nothing was entered");
    }
    Ok(SecretString::from(s.trim_end_matches(['\r', '\n']).to_string()))
}

/// Unlocks the vault if needed, asking for its password (or creates the on-computer vault).
fn unlock(vault: &dyn VaultBackend) -> Result<()> {
    if vault.state() == VaultState::NeedsSetup {
        println!("Silence keeps your logins in an encrypted file on this computer. Choose a master password (it can't be recovered).");
        let a = read_secret("New master password: ")?;
        let b = read_secret("Same password again: ")?;
        if a.expose_secret() != b.expose_secret() {
            bail!("the two passwords are different");
        }
        vault.setup(&a)?;
        println!("Vault created.");
        return Ok(());
    }
    match vault.ensure_unlocked() {
        Ok(()) => Ok(()),
        Err(Error::VaultLocked { vault: name }) => {
            let label = match name.as_str() {
                "keepassxc" => "KeePassXC database password",
                "local" => "Silence master password",
                _ => "Bitwarden master password",
            };
            let pw = read_secret(&format!("{label}: "))?;
            vault.unlock(&pw)?;
            Ok(())
        }
        Err(e) => Err(e.into()),
    }
}

/// Puts a secret on the clipboard and clears it after `secs` (if it's still there).
fn clipboard_with_autoclear(secret: &SecretString, what: &str, secs: u64) {
    let Ok(mut cb) = arboard::Clipboard::new() else {
        println!("(No clipboard available; get the {what} from your vault.)");
        return;
    };
    if cb.set_text(secret.expose_secret().to_string()).is_err() {
        println!("(Couldn't use the clipboard; get the {what} from your vault.)");
        return;
    }
    println!("The {what} is on the clipboard and will be cleared in {secs} s (Ctrl+C clears it now).");
    let _ = std::io::stdout().flush();
    std::thread::sleep(std::time::Duration::from_secs(secs));
    if cb.get_text().map(|t| t == secret.expose_secret()).unwrap_or(true) {
        let _ = cb.set_text(String::new());
        let _ = cb.clear();
    }
    println!("Clipboard cleared.");
}

fn print_step(step: Step, state: StepState) {
    let (mark, text) = match state {
        StepState::Running => return,
        StepState::Done(t) => ("✔", t),
        StepState::Skipped(t) => ("–", t),
        StepState::Failed(t) => ("✘", t),
    };
    println!("{mark} {:<36} {text}", step.label());
}

fn new_cmd(ctx: &Ctx, opts: NewOptions, provider: Option<String>, vault: Option<String>, clipboard: bool) -> Result<()> {
    let cfg = &ctx.cfg;
    let vault = services::vault_backend(cfg, vault.as_deref().unwrap_or(&cfg.defaults.vault))?;
    unlock(vault.as_ref())?;
    let alias = services::alias_provider(cfg, provider.as_deref().unwrap_or(&cfg.defaults.alias_provider))?;
    let vpn = if opts.use_vpn { services::default_vpn(cfg)? } else { None };
    let ip = services::ip_checker(cfg)?;
    let launcher = ctx.launcher();
    let mut index = ctx.index()?;
    let previous = vpn.as_ref().and_then(|v| services::previous_vpn(cfg, &index, v.name()));
    let svc = Services {
        alias: alias.as_ref(),
        vault: vault.as_ref(),
        vpn: vpn.as_deref(),
        previous_vpn: previous.as_deref(),
        per_browser: cfg.defaults.per_browser_server,
        browser: Some(&launcher),
        ip: &ip,
        require_ip_change: cfg.ip_check.require_change,
    };
    let mut progress = print_step;
    let mut result = flow::run_new(&mut index, &svc, &opts, &mut progress);

    // A failed vault save can be retried with the same alias, so nothing is orphaned.
    let outcome = loop {
        let err = match result {
            Ok(o) => break o,
            Err(e) => e,
        };
        eprintln!("\n{err}");
        let Some(pending) = err.pending else { bail!("stopped") };
        if !std::io::stdin().is_terminal() {
            bail!("alias {} exists but isn't saved anywhere; re-run in a terminal to retry", pending.alias.email);
        }
        eprint!("Retry saving the login with the same alias? [Y/n] ");
        let mut answer = String::new();
        std::io::stdin().read_line(&mut answer)?;
        if answer.trim().eq_ignore_ascii_case("n") {
            bail!(
                "left as is: alias {} exists ({}) but isn't in the vault or Silence's list",
                pending.alias.email,
                pending.alias_provider
            );
        }
        unlock(vault.as_ref())?;
        result = flow::finish(&mut index, &svc, pending, vec![], &mut progress);
    };

    match outcome {
        NewOutcome::AlreadyExists(i) => {
            println!(
                "{} already has an identity: {} (created {}). Use --force to make another.",
                i.domain,
                i.alias_email,
                format_date(i.created_at)
            );
        }
        NewOutcome::VaultHasLogin(d) => {
            println!("Your {} vault already has a login for {d}. Use --force to make a new identity anyway.", vault.name());
        }
        NewOutcome::Created(c) => {
            for w in &c.warnings {
                println!("! {w}");
            }
            println!("\nAlias:    {}", c.identity.alias_email);
            println!("Password: saved to {}", vault.name());
            if clipboard {
                clipboard_with_autoclear(&c.password, "password", 30);
            }
        }
    }
    Ok(())
}

fn browsers_cmd(ctx: &Ctx) -> Result<()> {
    let list = detect(&ctx.cfg);
    if list.is_empty() {
        println!("No supported browser found. Install one, or add it under [browser.<name>] in the config.");
        return Ok(());
    }
    let default = choose_default(&list, &ctx.cfg).map(|b| b.key.clone());
    println!("{:<20} {:<16} {:<8} LOCATION", "NAME", "FAMILY", "SOURCE");
    for b in &list {
        let star = if Some(&b.key) == default.as_ref() { "  (default)" } else { "" };
        println!("{:<20} {:<16} {:<8} {}{star}", b.key, b.family.label(), b.source.label(), b.location());
        if b.family == Family::Safari {
            println!("{:<20} ! {SAFARI_WARNING}", "");
        }
    }
    Ok(())
}

fn parse_outcome(s: &str) -> std::result::Result<Outcome, String> {
    Ok(match s {
        "worked" => Outcome::Worked,
        "captcha" => Outcome::Captcha,
        "number" | "phone" => Outcome::Number,
        "blocked" => Outcome::Blocked,
        _ => return Err("use worked, captcha, number or blocked".into()),
    })
}

fn server_cmd(ctx: &Ctx, site: &str, location: &str, vpn: Option<String>, any: bool) -> Result<()> {
    let mut index = ctx.index()?;
    let domain = normalize_site(site)?;
    if index.find(&domain).is_none() {
        bail!("no identity for {domain}");
    }
    if let Some(n) = &vpn {
        services::vpn_provider(&ctx.cfg, n)?;
    }
    let vpn_changed = vpn.is_some();
    if any || vpn_changed || !location.is_empty() {
        index.update(&domain, |i| {
            if any || vpn.is_some() {
                i.route.vpn = vpn;
            }
            i.route.location = (!location.is_empty()).then(|| location.to_string());
        })?;
    }
    let r = &index.find(&domain).ok_or_else(|| anyhow!("no identity for {domain}"))?.route;
    println!("{domain}: {} on {}", r.location.as_deref().unwrap_or("any server"), r.vpn.as_deref().unwrap_or("the default VPN"));
    if any || vpn_changed || !location.is_empty() {
        println!("Counts the next time the site's browser starts: close its window first.");
    }
    Ok(())
}

fn results_cmd(ctx: &Ctx, json: bool) -> Result<()> {
    let log = ctx.index()?.signup_log()?;
    if json {
        println!("{}", serde_json::to_string_pretty(&log)?);
        return Ok(());
    }
    let waiting: Vec<&str> = log.iter().filter(|a| a.outcome.is_none()).map(|a| a.site.as_str()).collect();
    if !waiting.is_empty() {
        println!("No answer yet for: {} (silence result <site> worked|captcha|number|blocked)", waiting.join(", "));
    }
    let tallies = signup::tallies(&log);
    if tallies.is_empty() {
        println!("No results yet.");
        return Ok(());
    }
    println!("{:<14} {:<26} {:>6} {:>7} {:>6} {:>7}", "", "USED", "WORKED", "CAPTCHA", "NUMBER", "BLOCKED");
    for t in tallies {
        let few = if t.total() < signup::ENOUGH { "  too few to tell" } else { "" };
        println!("{:<14} {:<26} {:>6} {:>7} {:>6} {:>7}{few}", t.factor, t.value, t.worked, t.captcha, t.number, t.blocked);
    }
    Ok(())
}

fn list_cmd(ctx: &Ctx, json: bool) -> Result<()> {
    let index = ctx.index()?;
    if json {
        println!("{}", serde_json::to_string_pretty(index.identities())?);
        return Ok(());
    }
    if index.identities().is_empty() {
        println!("No identities yet. Make one with: silence new <site>");
        return Ok(());
    }
    println!("{:<28} {:<36} {:<7} {:<4} {:<14} {:<16} CREATED", "SITE", "ALIAS", "ACTIVE", "VPN", "PHONE", "BROWSER");
    for i in index.identities() {
        let phone = match (i.needs_phone, i.phone_label.as_deref()) {
            (true, Some(l)) => l.to_string(),
            (true, None) => "needed".to_string(),
            _ => "-".to_string(),
        };
        println!(
            "{:<28} {:<36} {:<7} {:<4} {:<14} {:<16} {}",
            i.domain,
            i.alias_email,
            if i.alias_active { "yes" } else { "no" },
            if i.use_vpn { "yes" } else { "-" },
            phone,
            i.browser.as_deref().unwrap_or("-"),
            format_date(i.created_at)
        );
    }
    Ok(())
}

fn open_cmd(ctx: &Ctx, site: &str, browser: Option<&str>, allow_same_ip: bool) -> Result<()> {
    let mut index = ctx.index()?;
    let domain = normalize_site(site)?;
    let ident = index.find(&domain).cloned().ok_or_else(|| anyhow!("no identity for {domain}; make one with: silence new {domain}"))?;
    let vpn = if ctx.cfg.vpn_required_for(&ident) { services::vpn_for(&ctx.cfg, &ident.route)? } else { None };
    let previous = vpn.as_ref().and_then(|v| services::previous_vpn(&ctx.cfg, &index, v.name()));
    let ip = services::ip_checker(&ctx.cfg)?;
    let launcher = ctx.launcher();
    let svc = OpenServices {
        browser: &launcher,
        vpn: vpn.as_deref(),
        previous_vpn: previous.as_deref(),
        per_browser: ctx.cfg.defaults.per_browser_server,
        ip: &ip,
        require_ip_change: ctx.cfg.ip_check.require_change,
        always_vpn: ctx.cfg.defaults.always_vpn,
    };
    match flow::open_identity(&mut index, &svc, &domain, browser, allow_same_ip) {
        Ok(notes) => {
            for n in notes {
                println!("{n}");
            }
            println!("Opened {domain} in its own profile. Log in with {}.", ident.alias_email);
            Ok(())
        }
        Err(Error::BrowserMissing { key, alternatives }) if !alternatives.is_empty() => bail!(
            "{key} is no longer installed. Keep this identity's profile by switching to a browser of the same family: silence set-browser {domain} {}",
            alternatives[0]
        ),
        Err(e) => Err(e.into()),
    }
}

fn toggle_cmd(ctx: &Ctx, site: &str, active: bool) -> Result<()> {
    let mut index = ctx.index()?;
    let domain = normalize_site(site)?;
    let ident = index.find(&domain).cloned().ok_or_else(|| anyhow!("no identity for {domain}"))?;
    let provider = services::alias_provider(&ctx.cfg, &ident.alias_provider)?;
    provider.set_active(&ident.alias_id, active)?;
    index.update(&domain, |i| i.alias_active = active)?;
    if active {
        println!("{} is active again: mail from {domain} reaches your inbox.", ident.alias_email);
    } else {
        println!("{} is disabled: mail sent to it is no longer forwarded.", ident.alias_email);
    }
    Ok(())
}

fn stats_cmd(ctx: &Ctx, site: Option<&str>) -> Result<()> {
    let mut index = ctx.index()?;
    let only = site.map(normalize_site).transpose()?;
    let targets: Vec<_> =
        index.identities().iter().filter(|i| only.as_ref().is_none_or(|d| &i.domain == d)).cloned().collect();
    if targets.is_empty() {
        println!("No identities to show.");
        return Ok(());
    }
    let mut providers: BTreeMap<String, Box<dyn AliasProvider>> = BTreeMap::new();
    println!("{:<28} {:<36} {:>9} {:>8} {:>8}", "SITE", "ALIAS", "FORWARDED", "BLOCKED", "REPLIED");
    let now = now_unix();
    for i in targets {
        if !providers.contains_key(&i.alias_provider) {
            providers.insert(i.alias_provider.clone(), services::alias_provider(&ctx.cfg, &i.alias_provider)?);
        }
        match providers[&i.alias_provider].stats(&i.alias_id) {
            Ok(s) => {
                println!("{:<28} {:<36} {:>9} {:>8} {:>8}", i.domain, i.alias_email, s.forwarded, s.blocked, s.replied);
                let active = s.active;
                index.update(&i.domain, |x| {
                    x.stats = Some(s);
                    x.stats_at = Some(now);
                    if let Some(a) = active {
                        x.alias_active = a;
                    }
                })?;
            }
            Err(e) => println!("{:<28} {:<36} error: {e}", i.domain, i.alias_email),
        }
    }
    let stale = ctx.cfg.gui.stale_days;
    for i in index.identities().iter().filter(|i| i.looks_leaked(stale, now)) {
        println!(
            "! {} gets mail but you haven't opened {} in over {stale} days: it may have leaked or been sold. Disable it with: silence disable {}",
            i.alias_email, i.domain, i.domain
        );
    }
    Ok(())
}

fn password_cmd(ctx: &Ctx, site: &str) -> Result<()> {
    let index = ctx.index()?;
    let domain = normalize_site(site)?;
    let ident = index.find(&domain).ok_or_else(|| anyhow!("no identity for {domain}"))?;
    let vault = services::vault_backend(&ctx.cfg, &ident.vault)?;
    unlock(vault.as_ref())?;
    let pw = vault.get_password(&ident.vault_item_id).context("reading the password from the vault")?;
    clipboard_with_autoclear(&pw, "password", 30);
    Ok(())
}

fn vpn_cmd(ctx: &Ctx, action: VpnCmd) -> Result<()> {
    let pick = |name: Option<String>| -> Result<Box<dyn VpnProvider>> {
        let n = name
            .or_else(|| ctx.cfg.default_vpn().map(str::to_string))
            .ok_or_else(|| anyhow!("no VPN chosen: set defaults.vpn in the config or pass --name (see `silence vpn list`)"))?;
        Ok(services::vpn_provider(&ctx.cfg, &n)?)
    };
    match action {
        VpnCmd::List => {
            if ctx.cfg.vpn.is_empty() {
                println!("No VPN entries. Add one under [vpn.<name>] (see `silence config init`).");
            }
            for (name, v) in &ctx.cfg.vpn {
                let kind = match v {
                    VpnConfig::Command { .. } => "command",
                    VpnConfig::WireGuard { .. } => "wireguard",
                    VpnConfig::NetworkManager { .. } => "networkmanager",
                };
                let star = if ctx.cfg.default_vpn() == Some(name.as_str()) { "  (default)" } else { "" };
                println!("{name:<16} {kind}{star}");
            }
            Ok(())
        }
        VpnCmd::Connect { location, name } => {
            let vpn = pick(name)?;
            let mut index = ctx.index()?;
            let ip = services::ip_checker(&ctx.cfg)?;
            let previous = services::previous_vpn(&ctx.cfg, &index, vpn.name());
            let require = ctx.cfg.ip_check.require_change;
            let s = flow::secure_connection(&mut index, vpn.as_ref(), previous.as_deref(), &ip, location.as_deref(), require, false)?;
            println!("{}", s.detail);
            Ok(())
        }
        VpnCmd::Disconnect { name } => {
            let vpn = pick(name)?;
            vpn.disconnect()?;
            println!("{} disconnected.", vpn.name());
            Ok(())
        }
        VpnCmd::Status { name } => {
            let vpn = pick(name)?;
            match vpn.status()? {
                VpnStatus::Connected { server } => {
                    println!("{}: connected{}", vpn.name(), server.map(|s| format!(" ({s})")).unwrap_or_default())
                }
                VpnStatus::Disconnected => println!("{}: disconnected", vpn.name()),
            }
            Ok(())
        }
    }
}

fn doctor_cmd(ctx: &Ctx, offline: bool) -> Result<()> {
    let checks = doctor::run(&ctx.cfg, &ctx.paths, !offline);
    let mut failed = 0;
    for c in &checks {
        let mark = match c.level {
            Level::Ok => "ok  ",
            Level::Warn => "warn",
            Level::Fail => {
                failed += 1;
                "FAIL"
            }
        };
        println!("[{mark}] {:<8} {:<24} {}", c.area, c.name, c.detail);
    }
    if failed > 0 {
        bail!("{failed} check(s) failed");
    }
    Ok(())
}

fn tools_cmd(ctx: &Ctx, action: ToolsCmd) -> Result<()> {
    use silence_core::tools;
    match action {
        ToolsCmd::List => {
            for sec in tools::by_category(&ctx.cfg) {
                let mark = if sec.ready { "ready" } else { "NEEDED" };
                println!("== {} needed [{mark}]", sec.category.title());
                println!("   {}", sec.category.why());
                println!("   {}", sec.summary);
                for st in &sec.tools {
                    let state = match (&st.found, st.needed) {
                        (Some(w), _) => format!("installed ({w})"),
                        (None, true) => "MISSING — your settings use it".into(),
                        (None, false) => "not installed".into(),
                    };
                    println!("   {:<20} {state}", st.tool.key);
                    println!("   {:<20} {} · {}", "", st.tool.purpose, st.tool.project);
                    if st.found.is_none() {
                        for (n, m) in st.tool.methods.iter().enumerate() {
                            let avail = if m.available() { "" } else { " (not available here)" };
                            println!("   {:<20}   {}. {}{avail}", "", n + 1, m.label());
                        }
                    }
                }
                println!();
            }
            println!("\nInstall one with: silence tools install <name> [--method N]");
            Ok(())
        }
        ToolsCmd::Install { tool, method } => {
            let t = tools::catalog().into_iter().find(|t| t.key == tool).ok_or_else(|| anyhow!("unknown tool {tool:?}; see `silence tools`"))?;
            let m = match method {
                Some(n) => t.methods.get(n.wrapping_sub(1)).cloned().ok_or_else(|| anyhow!("no method {n}"))?,
                None => t.methods.iter().find(|m| m.available() && !matches!(m, tools::Method::Manual { .. })).or(t.methods.last()).cloned().unwrap(),
            };
            if !m.available() {
                bail!("{} isn't available on this computer", m.label());
            }
            println!("{} — {}…", t.name, m.label());
            println!("{}", tools::install(&t, &m, &ctx.paths)?);
            Ok(())
        }
    }
}

fn extension_cmd(action: ExtensionCmd) -> Result<()> {
    use silence_core::extension;
    match action {
        ExtensionCmd::Install => {
            let paths = Paths::discover()?;
            let r = extension::install(&paths)?;
            if r.registered.is_empty() {
                println!("The helper wasn't registered with any browser yet.");
            } else {
                println!("Connected: {}", r.registered.join(", "));
            }
            for n in &r.notes {
                println!("• {n}");
            }
            Ok(())
        }
        ExtensionCmd::Status => {
            println!("{}", if extension::is_connected() { "The extension's helper is registered." } else { "Not connected yet: run `silence extension install`." });
            println!("Chromium extension id: {}", extension::CHROMIUM_ID);
            println!("Firefox extension id:  {}", extension::FIREFOX_ID);
            Ok(())
        }
    }
}

fn vault_cmd(ctx: &Ctx, action: VaultCmd) -> Result<()> {
    let vault = services::vault_backend(&ctx.cfg, &ctx.cfg.defaults.vault)?;
    match action {
        VaultCmd::Init => {
            if vault.state() != VaultState::NeedsSetup {
                bail!("the {} vault is already set up", vault.name());
            }
            unlock(vault.as_ref())
        }
        VaultCmd::Status => {
            println!("vault: {} — {:?}", vault.name(), vault.state());
            Ok(())
        }
    }
}

fn breaches_cmd(ctx: &Ctx, passwords: bool) -> Result<()> {
    use silence_core::breach;
    let index = ctx.index()?;
    let ids = index.identities().to_vec();
    if ids.is_empty() {
        println!("No identities yet, so nothing to check.");
        return Ok(());
    }
    // Open each vault the identities use, so their passwords can be checked too.
    let mut vaults: BTreeMap<String, Box<dyn VaultBackend>> = BTreeMap::new();
    if passwords && ctx.cfg.breaches.check_passwords {
        for i in &ids {
            if vaults.contains_key(&i.vault) {
                continue;
            }
            let v = services::vault_backend(&ctx.cfg, &i.vault)?;
            if std::io::stdin().is_terminal() {
                if let Err(e) = unlock(v.as_ref()) {
                    eprintln!("Skipping passwords in {}: {e}", i.vault);
                    continue;
                }
            }
            if v.state() == VaultState::Unlocked {
                vaults.insert(i.vault.clone(), v);
            }
        }
    }
    let get = |i: &silence_core::index::Identity| {
        vaults.get(&i.vault).filter(|v| v.state() == VaultState::Unlocked).and_then(|v| v.get_password(&i.vault_item_id).ok())
    };
    let hibp = breach::Hibp::from_config(&ctx.cfg)?;
    let key = secrets::get_token(services::HIBP_KEY).ok().flatten();
    let inputs = breach::CheckInputs {
        identities: &ids,
        password_for: if vaults.is_empty() { None } else { Some(&get) },
        hibp_key: key,
    };
    let report = breach::run_check(&hibp, &ctx.paths.breach_cache(), inputs, &mut |m| eprintln!("{m}"))?;
    report.save(&ctx.paths.breach_report())?;
    print!("{}", breach::describe(&report));
    for n in &report.notes {
        println!("note: {n}");
    }
    Ok(())
}

fn mail_cmd(ctx: &Ctx, action: MailCmd) -> Result<()> {
    use silence_core::mail;
    let cfg_file = &ctx.paths.config_file;
    match action {
        MailCmd::Setup { provider, username, host, port, security } => {
            let p = mail::preset(&provider).ok_or_else(|| anyhow!("unknown provider {provider:?}"))?;
            let mut m = ctx.cfg.mail.clone();
            m.username = username;
            mail::apply_preset(&mut m, p.key);
            if let Some(h) = host {
                m.host = h;
            }
            if let Some(n) = port {
                m.port = n;
            }
            if let Some(s) = security {
                m.security = s;
            }
            if m.host.is_empty() {
                bail!("{} needs --host (the IMAP server)", p.name);
            }
            println!("{}", p.note);
            let pw = read_secret("Mailbox password (or app password): ")?;
            secrets::set_token(mail::KEYRING_ACCOUNT, pw.expose_secret())?;
            mail::save_settings(cfg_file, &m)?;
            println!("{}", mail::test_connection(&m, &pw)?);
            Ok(())
        }
        MailCmd::Test => {
            let pw = mail::password()?.ok_or_else(|| anyhow!("no mailbox password saved: run `silence mail setup`"))?;
            println!("{}", mail::test_connection(&ctx.cfg.mail, &pw)?);
            Ok(())
        }
        MailCmd::Check => {
            let pw = mail::password()?.ok_or_else(|| anyhow!("no mailbox password saved: run `silence mail setup`"))?;
            let ids = ctx.index()?.identities().to_vec();
            let r = mail::check(&ctx.cfg.mail, &pw, &ids, &mut |m| eprintln!("{m}"))?;
            r.save(&ctx.paths.mail_report())?;
            println!("Read {} message headers from the last {} days ({} not sent to an alias).", r.scanned, r.days, r.other_mail);
            for a in r.aliases.iter().filter(|a| a.total > 0) {
                println!("\n{} ({}): {} messages, {} from the site", a.domain, a.alias, a.total, a.from_site);
                if !a.other_senders.is_empty() {
                    let list: Vec<String> = a.other_senders.iter().map(|(d, n)| format!("{d} ({n})")).collect();
                    println!("  ! also from other senders: {} — this alias may have been sold or leaked", list.join(", "));
                }
                for n in &a.notices {
                    println!("  [{}] {} — {}", n.kind.map(|k| k.label()).unwrap_or(""), n.from, n.subject);
                }
            }
            Ok(())
        }
        MailCmd::Apps => {
            let here: Vec<&str> = mail::available_apps().iter().map(|a| a.key).collect();
            for a in mail::APPS {
                let mark = if a.key == ctx.cfg.mail.app { "  (chosen)" } else { "" };
                let avail = if here.contains(&a.key) { "" } else { "  (not installed)" };
                println!("{:<14} {}{avail}{mark}", a.key, a.name);
            }
            Ok(())
        }
        MailCmd::UseApp { app } => {
            if !mail::APPS.iter().any(|a| a.key == app) {
                bail!("unknown mail app {app:?}; see `silence mail apps`");
            }
            silence_core::config::set_section_value(cfg_file, "mail", "app", &format!("\"{app}\""))?;
            println!("Silence will open {}.", mail::app(&app).name);
            Ok(())
        }
        MailCmd::Open { site } => {
            let alias = match site {
                Some(s) => {
                    let d = normalize_site(&s)?;
                    Some(ctx.index()?.find(&d).ok_or_else(|| anyhow!("no identity for {d}"))?.alias_email.clone())
                }
                None => None,
            };
            println!("{}", mail::open_app(&ctx.cfg.mail.app, alias.as_deref())?);
            Ok(())
        }
    }
}

fn brokers_runner(ctx: &Ctx) -> Result<silence_core::brokers::Runner> {
    let inst = silence_core::brokers::installed(&ctx.paths).ok_or_else(|| anyhow!("the data-broker tool isn't downloaded yet: run `silence brokers install`"))?;
    Ok(silence_core::brokers::Runner::new(&ctx.paths, &ctx.cfg, &inst)?)
}

fn brokers_cmd(ctx: &Ctx, action: BrokersCmd) -> Result<()> {
    use silence_core::brokers;
    match action {
        BrokersCmd::Install => {
            eprintln!("Downloading from {}…", brokers::REPO_URL);
            let i = brokers::install(&ctx.paths, &ctx.cfg)?;
            println!("Installed {} (commit {}, {}) in {}.", i.version, &i.commit[..12], i.date, i.dir.display());
            println!("By using it you accept its policy: {}", brokers::POLICY_URL);
            Ok(())
        }
        BrokersCmd::Info => {
            match brokers::installed(&ctx.paths) {
                Some(i) => println!("{} — commit {} ({})\ntool: {}", i.version, &i.commit[..12], i.date, i.dir.display()),
                None => println!("Not downloaded yet: silence brokers install"),
            }
            println!("records: {}", brokers::tool_home(&ctx.paths).display());
            Ok(())
        }
        BrokersCmd::Call { tool, args, mail } => {
            let mut obj = serde_json::Map::new();
            for a in args {
                let (k, v) = a.split_once('=').ok_or_else(|| anyhow!("arguments are key=value, not {a:?}"))?;
                obj.insert(k.to_string(), serde_json::Value::String(v.to_string()));
            }
            let secret = if mail { Some(brokers::mail_secret().ok_or_else(|| anyhow!("no mailbox password saved: silence mail setup"))?) } else { None };
            let v = brokers_runner(ctx)?.tool(&tool, serde_json::Value::Object(obj), secret.as_ref())?;
            println!("{}", serde_json::to_string_pretty(&v)?);
            Ok(())
        }
        BrokersCmd::Requests { text } => {
            let v = brokers_runner(ctx)?.requests(&text, 1, false)?;
            println!("{}", serde_json::to_string_pretty(&v)?);
            Ok(())
        }
        BrokersCmd::Persona { action, name, minutes } => {
            let r = brokers_runner(ctx)?;
            let m = minutes.to_string();
            let mut args = vec!["persona", action.as_str()];
            if !name.is_empty() {
                args.push(name.as_str());
            }
            if action == "run" {
                args.extend(["--minutes", m.as_str()]);
            }
            let browser = silence_core::browser::detect(&ctx.cfg).into_iter().find(|b| b.family == silence_core::browser::Family::Chromium).map(|b| match b.launch {
                silence_core::browser::Launch::Native(p) => p.to_string_lossy().into_owned(),
                silence_core::browser::Launch::Flatpak(id) => id,
                silence_core::browser::Launch::SafariApp => String::new(),
            });
            let t = r.persona(&args, browser.as_deref().filter(|b| !b.is_empty()), std::time::Duration::from_secs(u64::from(minutes) * 60 + 120))?;
            println!("{t}");
            Ok(())
        }
    }
}
