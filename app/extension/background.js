// silence extension: background. Talks to the Silence desktop app through native messaging
// (a local pipe to the "org.silence.native" helper). Nothing is sent to any server from here.
// Works in Chromium-family browsers (service worker) and Firefox-family browsers (event page).

const api = globalThis.browser ?? globalThis.chrome;
const HOST = "org.silence.native";

// ---------------------------------------------------------------- native connection

let port = null;
let nextId = 1;
const pending = new Map();

function connect() {
  if (port) return port;
  port = api.runtime.connectNative(HOST);
  port.onMessage.addListener((msg) => {
    const p = pending.get(msg.id);
    if (p) {
      pending.delete(msg.id);
      clearTimeout(p.timer);
      p.resolve(msg);
    }
  });
  port.onDisconnect.addListener(() => {
    const why = (api.runtime.lastError && api.runtime.lastError.message) || "the Silence helper stopped";
    for (const [, p] of pending) {
      clearTimeout(p.timer);
      p.resolve({ ok: false, code: "offline", error: why });
    }
    pending.clear();
    port = null;
  });
  return port;
}

// Sends one request to the desktop app's helper. Never throws: errors come back as
// { ok: false, code, error }.
function ask(type, data = {}, timeoutMs = 180000) {
  return new Promise((resolve) => {
    let p;
    try {
      p = connect();
    } catch (e) {
      resolve({ ok: false, code: "offline", error: String(e) });
      return;
    }
    const id = nextId++;
    const timer = setTimeout(() => {
      pending.delete(id);
      resolve({ ok: false, code: "timeout", error: "the Silence app didn't answer in time" });
    }, timeoutMs);
    pending.set(id, { resolve, timer });
    try {
      p.postMessage({ id, type, ...data });
    } catch (e) {
      pending.delete(id);
      clearTimeout(timer);
      resolve({ ok: false, code: "offline", error: String(e) });
    }
  });
}

// ---------------------------------------------------------------- settings

const DEFAULTS = { promptOnSignup: true, autofill: true, never: [] };

async function settings() {
  const s = await api.storage.local.get(DEFAULTS);
  return { ...DEFAULTS, ...s };
}

function hostOf(url) {
  try {
    const u = new URL(url);
    return /^https?:$/.test(u.protocol) ? u.hostname.toLowerCase().replace(/^www\./, "") : null;
  } catch {
    return null;
  }
}

// A page may only receive logins for its own site (or a parent domain of it).
function siteMatches(pageHost, site) {
  return !!pageHost && !!site && (pageHost === site || pageHost.endsWith("." + site));
}

// Logins prepared for a private window that is opening (by site), kept 15 minutes.
const prepared = new Map();

function remember(site, creds) {
  prepared.set(site, { creds, until: Date.now() + 15 * 60 * 1000 });
}

function preparedFor(pageHost, incognito) {
  for (const [site, p] of prepared) {
    if (p.until < Date.now()) {
      prepared.delete(site);
      continue;
    }
    if (siteMatches(pageHost, site) && incognito) return p.creds;
  }
  return null;
}

// ---------------------------------------------------------------- what each part asks

async function onPage(msg, sender) {
  const tab = sender.tab;
  const pageHost = hostOf(tab && tab.url);
  if (!pageHost || pageHost !== msg.host) return { ok: false };
  const s = await settings();
  const ready = preparedFor(pageHost, !!(tab && tab.incognito));
  if (ready) return { ok: true, creds: ready, signup: true };

  const never = s.never.includes(pageHost);
  if (s.autofill || msg.kind === "signup") {
    const r = await ask("lookup", { site: pageHost });
    if (r.ok && r.found) {
      if (!s.autofill && msg.kind !== "signup") return { ok: true, hasIdentity: true };
      return { ok: true, creds: { alias: r.alias, password: r.password, site: r.site }, vpn: r.vpn, breach: r.breach };
    }
    if (!r.ok && (r.code === "vpn" || r.code === "locked" || r.code === "needs_setup") && r.has_identity) {
      return { ok: false, code: r.code, error: r.error, hasIdentity: true };
    }
    if (!r.ok && r.code === "offline") {
      return { ok: true, prompt: msg.kind === "signup" && s.promptOnSignup && !never, offline: true, error: r.error };
    }
  }
  return { ok: true, prompt: msg.kind === "signup" && s.promptOnSignup && !never };
}

async function openPrivate(url) {
  let allowed = false;
  try {
    allowed = await api.extension.isAllowedIncognitoAccess();
  } catch {
    allowed = false;
  }
  if (!allowed) return false;
  try {
    await api.windows.create({ url, incognito: true });
    return true;
  } catch {
    return false;
  }
}

async function onCreate(msg, sender) {
  const tab = sender.tab;
  const url = msg.url || (tab && tab.url);
  const pageHost = hostOf(url);
  if (!pageHost) return { ok: false, error: "not a web page" };
  const r = await ask("create", { site: pageHost, override_same_ip: !!msg.overrideSameIp });
  if (!r.ok) return r;
  const creds = { alias: r.alias, password: r.password, site: r.site };
  // 1) A private window in this browser, filled automatically when the page loads.
  remember(r.site, creds);
  if (!msg.here && (await openPrivate(url))) {
    return { ok: true, opened: "private", alias: r.alias, vpn: r.vpn, existed: r.existed };
  }
  // 2) Silence's own isolated browser profile for this site.
  if (!msg.here) {
    const o = await ask("open_isolated", { site: r.site });
    if (o.ok) return { ok: true, opened: "isolated", alias: r.alias, vpn: r.vpn, existed: r.existed };
  }
  // 3) Fill right here.
  return { ok: true, opened: "here", creds, alias: r.alias, vpn: r.vpn, existed: r.existed };
}

async function activeTab() {
  const [tab] = await api.tabs.query({ active: true, currentWindow: true });
  return tab;
}

async function fillActiveTab() {
  const tab = await activeTab();
  const pageHost = hostOf(tab && tab.url);
  if (!pageHost) return { ok: false, error: "This tab isn't a web page." };
  const r = await ask("lookup", { site: pageHost });
  if (!r.ok) return r;
  if (!r.found) return { ok: false, error: `No Silence identity for ${pageHost} yet.` };
  try {
    await api.tabs.sendMessage(tab.id, { type: "fill", creds: { alias: r.alias, password: r.password, site: r.site }, vpn: r.vpn, breach: r.breach });
    return { ok: true, alias: r.alias };
  } catch {
    return { ok: false, error: "Reload the page, then try again." };
  }
}

async function handle(msg, sender) {
  switch (msg.type) {
    case "page":
      return onPage(msg, sender);
    case "create":
      return onCreate(msg, sender);
    case "create-active": {
      const tab = await activeTab();
      return onCreate({ url: tab && tab.url, here: false }, { tab });
    }
    case "never": {
      const s = await settings();
      if (!s.never.includes(msg.host)) s.never.push(msg.host);
      await api.storage.local.set({ never: s.never });
      return { ok: true };
    }
    case "unlock":
      return ask("unlock", { password: msg.password }, 60000);
    case "setup_vault":
      return ask("setup_vault", { password: msg.password }, 60000);
    case "status": {
      const r = await ask("hello", {}, 20000);
      const tab = await activeTab();
      return { ...r, pageHost: hostOf(tab && tab.url), incognitoAllowed: await api.extension.isAllowedIncognitoAccess().catch(() => false) };
    }
    case "list":
      return ask("list", {}, 20000);
    case "vpn_connect":
      return ask("vpn_connect", {}, 180000);
    case "set_always_vpn":
      return ask("set_always_vpn", { on: !!msg.on }, 20000);
    case "fill-active":
      return fillActiveTab();
    case "settings":
      return { ok: true, ...(await settings()) };
    case "save-settings":
      await api.storage.local.set(msg.settings || {});
      return { ok: true };
    default:
      return { ok: false, error: "unknown request" };
  }
}

api.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  // Only our own pages and content scripts can reach this (no externally_connectable).
  handle(msg, sender).then(sendResponse, (e) => sendResponse({ ok: false, error: String(e) }));
  return true;
});
