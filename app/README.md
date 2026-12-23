# Silence — Privacy Identity Hub

One identity per site: a unique email alias, a unique strong password stored in an
open-source vault, optionally a VPN (with an IP-change kill switch) and an isolated browser
profile — plus a dashboard to spot aliases that leaked or were sold.

```
crates/silence-core   traits, providers, the new-identity flow, the index (no UI)
crates/silence-cli    `silence` command line + `silence-native-host` (the browser extension's helper)
src/                `silence-app` window (egui)
extension/          the browser extension (Manifest V3, Chromium and Firefox families)
config.example.toml commented starting config
```

## Build

```
cargo build --release      # target/release/Silence and target/release/silence-app
cargo test --workspace
```

Dependencies come from crates.io. For offline builds, run `cargo vendor` and add the
`[source]` lines it prints to a `.cargo/config.toml` outside the repository. `tools/host-cc.sh` lets the
build borrow the host's C compiler when it runs inside a Flatpak sandbox without one; on a
normal system it simply uses `cc`.

## First steps

```
silence config init                 # writes config.toml (no secrets in it)
silence config set-token addy       # API token → OS keyring (service "silence")
silence doctor                      # bw / keepassxc-cli / VPN / browsers / tokens / IP check
silence new example.com             # alias + password + vault + VPN + own browser profile
silence server <site> us lax     # the VPN server a site always uses
silence result <site> worked     # or captcha, number, blocked; `silence results` compares them
silence list | open | disable | enable | stats | browsers | set-browser | vpn ...
```

`silence-app --demo` shows the window with sample data and pretend services.

## Get started guide

On first start the window opens **Get started**. Its first page asks how anonymous you want to be
(Everyday, Separate or Maximum), shows what each level hides, what stays visible, the settings it
recommends next to the ones you have, and what's left for you to do. Nothing changes until you press
the button; "Keep my current settings" skips it. After that come vault, email aliases, VPN, browsers & the
extension, and (optionally) mail, one step at a time, each marked done or to do. Pick
"I'm new to this" for plain explanations with one recommended choice per step, or "I know my
way around" for every option (Bitwarden/KeePassXC, SimpleLogin/own domain, NetworkManager,
wg-quick, custom VPN commands). Choices are written to the config file for you; the guide can
be reopened any time from the top bar.

## The browser extension

One codebase for Chromium-family (Chrome, Chromium, Brave, Edge, Vivaldi, Opera) and
Firefox-family (Firefox, LibreWolf, Waterfox, Floorp) browsers.

1. In the app: **Setup → Connect browsers** (or `silence extension install`). This writes the
   extension's files and registers the `org.silence.native` helper with every browser you use
   (including Flatpak ones, which need `flatpak override --user --talk-name=org.freedesktop.Flatpak <app-id>`).
2. Chromium family: extensions page → Developer mode → *Load unpacked* → the folder Silence shows;
   then turn on *Allow in Incognito*. Firefox family: `about:debugging` → *Load Temporary Add-on*
   (LibreWolf / Developer Edition / Nightly can install `silence-extension.xpi` permanently);
   then allow it in private windows.

What it does: on a sign-up form it asks whether to use an anonymous identity. If yes, the app
connects the VPN and checks the IP changed, makes the alias and password, saves them in the
vault, and the extension opens the page in a private window and fills both in. On later logins
it fills them again (after the same VPN check). The extension talks only to the helper on this
computer — never to a server. Isolated Silence profiles get the extension too (`--load-extension`
for Chromium; a pre-installed add-on for Firefox builds that allow unsigned add-ons).

## Logins stay on this computer

The default vault is an encrypted file in Silence's data folder (Argon2id + XChaCha20-Poly1305,
from RustCrypto). Bitwarden/Vaultwarden and KeePassXC remain available. Aliases still need a
forwarding mail service (addy.io, SimpleLogin, self-hostable) unless you use your own domain
with catch-all forwarding (`alias_provider = "domain"`), which needs no service at all.

## Data-breach checks

**Dashboard → Check for breaches now** (also automatic, once a day; `silence breaches` on the
command line). Silence downloads Have I Been Pwned's public list of known breaches and matches it
against your sites on this computer, so which sites you use never leaves it. Each match is
verified: fabricated and spam-list entries are ignored, unverified ones are kept apart, and a
breach that happened before you made the account is told apart from one after. With the vault
unlocked, saved passwords are checked against Pwned Passwords using k-anonymity (only 5
characters of a SHA-1 hash are sent, with padding). Optionally, with your own HIBP API key
(`silence config set-token hibp`), each alias address is looked up too. Affected sites get a
**New password** button (saved in the vault and copied, to change on the site), and the
browser extension warns when it fills a login for a breached site.

## Mail

The **Mail** tab plugs Silence into the mail you already use:

- **Your mail app**: Thunderbird, Betterbird, Evolution, Geary, KMail, Mailspring, Apple Mail, or
  Gmail / Proton / Outlook.com / Fastmail / Yahoo / iCloud / Tuta on the web (or your default mail
  app). "Open in my mail app" goes straight to an alias's mail in Gmail, Proton and Fastmail, and to
  the inbox elsewhere (`silence mail apps`, `silence mail use-app <app>`, `silence mail open <site>`).
- **Your mailbox** (optional): IMAP, which every service speaks (presets for Gmail, Outlook,
  Proton Bridge, Fastmail, iCloud, Yahoo, or any server). Read-only: folders are opened with
  EXAMINE and only headers are fetched with BODY.PEEK, so nothing is marked read, moved or
  deleted. Silence works out which alias each message went to and who really sent it (through
  addy.io / SimpleLogin forwarding), flags aliases mailed by senders other than their site (sold
  or leaked), and lists security emails: breach notices, password resets, new sign-ins,
  verification codes. The app password is stored with the other tokens
  (`silence mail setup gmail you@gmail.com`, `silence mail check`).

## Data brokers

**Data brokers** (top bar) opens its own window running
[f*ck_data_brokers](https://github.com/gary23w/f-ck_data_brokers) (MIT): Silence downloads it from
GitHub into its data folder (recording the commit; "Update from GitHub" fetches a newer one) and
drives it through its MCP interface. Everything it does is there: your details and the law that
protects you, the official broker registries (search, leave out, add, work-contact sellers,
hand-downloaded Oregon/Texas files), writing letters, the send page or sending from the mailbox
connected in the Mail tab, marking letters sent, the list of every request, web forms (what a form
asks for, "it demands my ID"), reading replies from the mailbox or pasted, teaching it a phrase,
chasing, the extra official steps, big platforms, and decoy personas (run on your system with your
Chromium-family browser). `silence-app --brokers` starts as just that window; `silence brokers
install|info|call|requests|persona` does the same from the command line. It needs Python 3.

## Missing tools

**Setup → Get the tools** (or `silence tools`, `silence tools install <name>`) installs missing
open-source programs from official sources: Flatpak, winget or Homebrew, or the Bitwarden CLI
straight from its GitHub release (SHA-256 checked before it's used).

## Plugging in a VPN

Any VPN with a command line: add a `[vpn.<name>]` entry with `type = "command"`, its
`connect`, `disconnect` and `status` commands and `connected_match` (text) or
`connected_regex`. Commands are split with shell-words and run without a shell.
WireGuard (`wg-quick`) and NetworkManager (`nmcli`) are built in. WireGuard needs
administrator rights: allow exactly the `wg-quick up/down` commands with a sudoers entry
or polkit rule rather than running Silence as root (see `config.example.toml`).

After connecting, Silence compares your public IP with the one before; if it didn't change
it refuses to open the site (override with `--allow-same-ip`).

With Mullvad, each identity's browser leaves from its own server through the proxy Mullvad runs
on it, so several can be open at once and the computer's own connection doesn't move. The proxies
exist only inside the VPN: when it drops, those browsers load nothing. Works for the Firefox and
Chromium families except Mullvad Browser; other VPNs and browsers move the whole computer instead
(also with `per_browser_server = false` under `[defaults]`). `cargo test -p silence-core
real_browsers -- --ignored --nocapture` starts the installed browsers against a stand-in proxy and
reports anything that goes around it.

## Browsers

Firefox family (Firefox, LibreWolf, Waterfox, Floorp, Mullvad Browser) gets
`--profile <dir> --no-remote` and a privacy `user.js`; Chromium family (Chrome, Chromium,
ungoogled-chromium, Brave, Edge, Vivaldi, Opera) gets `--user-data-dir=<dir>` with
third-party cookies blocked. Flatpak browsers keep profiles in
`~/.var/app/<app-id>/silence-profiles/`. Safari can't isolate profiles (you're warned);
Tor Browser skips the VPN step. Custom browsers: `[browser.<name>]` with `family = "other"`
and an `args` template using `{profile_dir}` and `{url}`.

## Security notes

- No secrets in the config, index, logs or `Debug` output; passwords are `SecretString`s.
- Master passwords reach `bw` through an environment variable (`--passwordenv`) and
  `keepassxc-cli` through stdin — never on the command line.
- HTTPS only for APIs (localhost excepted); index and profiles are `0700`/`0600`.
- Clipboard is cleared after 30 seconds.

The alias-service endpoints follow the build spec; check them against addy.io's and
SimpleLogin's current API docs before relying on them.
