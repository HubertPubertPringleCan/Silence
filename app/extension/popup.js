// silence extension: the toolbar popup.
const api = globalThis.browser ?? globalThis.chrome;
const $ = (id) => document.getElementById(id);
const send = async (msg) => {
  try {
    return (await api.runtime.sendMessage(msg)) || { ok: false };
  } catch (e) {
    return { ok: false, error: String(e) };
  }
};

function say(text, bad = false) {
  $("msg").textContent = text || "";
  $("msg").className = bad ? "msg bad" : "msg";
}

function showOnly(id) {
  for (const s of ["offline", "lock", "main"]) $(s).hidden = s !== id;
}

let identities = [];

async function refresh() {
  const st = await send({ type: "status" });
  if (!st.ok && (st.code === "offline" || st.code === "timeout" || !st.code)) {
    $("conn").textContent = "not connected";
    $("conn").className = "pill bad";
    $("offline-why").textContent = st.error || "";
    showOnly("offline");
    return;
  }
  $("conn").textContent = "connected";
  $("conn").className = "pill ok";

  if (st.vault_state === "needs_setup" || st.vault_state === "locked") {
    const setup = st.vault_state === "needs_setup";
    $("lock-title").textContent = setup ? "Create your silence vault" : "Unlock Silence";
    $("lock-text").textContent = setup
      ? "Choose a master password. Logins are encrypted with it on this computer and it can't be recovered."
      : `Type the master password of your ${st.vault_label || "vault"}.`;
    $("pw2").hidden = !setup;
    $("unlock").textContent = setup ? "Create vault" : "Unlock";
    $("unlock").dataset.setup = setup ? "1" : "";
    showOnly("lock");
    $("pw").focus();
    return;
  }
  showOnly("main");

  // VPN
  const vpn = st.vpn || {};
  $("always").checked = !!st.always_vpn;
  if (!vpn.configured) {
    $("vpn-dot").className = "dot";
    $("vpn-text").textContent = "No VPN set up in the Silence app";
    $("vpn-btn").hidden = true;
  } else {
    $("vpn-dot").className = vpn.connected ? "dot ok" : "dot warn";
    $("vpn-text").textContent = vpn.connected ? `VPN on${vpn.server ? " · " + vpn.server : ""}` : `VPN off (${vpn.name})`;
    $("vpn-btn").hidden = !!vpn.connected;
  }

  // This page
  const host = st.pageHost;
  $("here-host").textContent = host || "This tab isn't a web page";
  const list = await send({ type: "list" });
  identities = (list.ok && list.identities) || [];
  const mine = host && identities.find((i) => host === i.site || host.endsWith("." + i.site));
  $("here-fill").hidden = !mine;
  $("here-new").hidden = !host || !!mine;
  $("here-text").textContent = mine ? `Saved: ${mine.alias}` : host ? "No identity here yet." : "";
  render();

  const s = await send({ type: "settings" });
  $("s-prompt").checked = !!s.promptOnSignup;
  $("s-autofill").checked = !!s.autofill;
  $("incognito-note").textContent = st.incognitoAllowed
    ? "Sign-ups open in this browser's private windows."
    : "Allow Silence in private windows (extension settings) so sign-ups open in a private window. Until then Silence uses its own private browser profile.";
}

function render() {
  const q = $("search").value.trim().toLowerCase();
  const ul = $("list");
  ul.textContent = "";
  for (const i of identities.filter((i) => !q || i.site.includes(q) || i.alias.toLowerCase().includes(q))) {
    const li = document.createElement("li");
    const text = document.createElement("div");
    text.style.flex = "1";
    const site = document.createElement("div");
    site.className = "site";
    site.textContent = i.site;
    const alias = document.createElement("div");
    alias.className = "alias";
    alias.textContent = i.alias;
    text.append(site, alias);
    li.append(text);
    if (!i.active) {
      const off = document.createElement("span");
      off.className = "off";
      off.textContent = "alias off";
      li.append(off);
    }
    const copy = document.createElement("button");
    copy.textContent = "Copy alias";
    copy.onclick = async () => {
      await navigator.clipboard.writeText(i.alias);
      say(`Copied ${i.alias}`);
    };
    li.append(copy);
    ul.append(li);
  }
  if (!ul.children.length) {
    const li = document.createElement("li");
    li.className = "m";
    li.textContent = identities.length ? "Nothing matches." : "No identities yet. Sign up somewhere and Silence will offer one.";
    ul.append(li);
  }
}

$("unlock").onclick = async () => {
  const setup = !!$("unlock").dataset.setup;
  if (setup && $("pw").value !== $("pw2").value) {
    $("lock-err").textContent = "The two passwords are different.";
    return;
  }
  $("unlock").disabled = true;
  const r = await send({ type: setup ? "setup_vault" : "unlock", password: $("pw").value });
  $("pw").value = "";
  $("pw2").value = "";
  $("unlock").disabled = false;
  if (r.ok) refresh();
  else $("lock-err").textContent = r.error || "That didn't work.";
};
$("pw").addEventListener("keydown", (e) => e.key === "Enter" && $("pw2").hidden && $("unlock").click());

$("vpn-btn").onclick = async () => {
  $("vpn-btn").disabled = true;
  say("Connecting the VPN and checking your IP…");
  const r = await send({ type: "vpn_connect" });
  $("vpn-btn").disabled = false;
  say(r.ok ? r.detail || "VPN on." : r.error || "Couldn't connect.", !r.ok);
  refresh();
};

$("always").onchange = async () => {
  const r = await send({ type: "set_always_vpn", on: $("always").checked });
  say(r.ok ? ($("always").checked ? "Every sign-up and login will go through the VPN." : "The VPN is only used for identities set to use it.") : r.error, !r.ok);
};

$("here-fill").onclick = async () => {
  const r = await send({ type: "fill-active" });
  say(r.ok ? `Filled ${r.alias}.` : r.error || "Couldn't fill.", !r.ok);
  if (r.ok) setTimeout(() => window.close(), 800);
};

$("here-new").onclick = async () => {
  $("here-new").disabled = true;
  say("Checking the VPN, creating your alias and password…");
  const r = await send({ type: "create-active" });
  $("here-new").disabled = false;
  if (r.ok) {
    say(r.opened === "private" ? `Opened a private window with ${r.alias}.` : r.opened === "isolated" ? `Opened Silence's private profile with ${r.alias}.` : `Created ${r.alias}; use “Fill on this page”.`);
    refresh();
  } else say(r.error || "Couldn't create the identity.", true);
};

$("search").oninput = render;
$("s-prompt").onchange = () => send({ type: "save-settings", settings: { promptOnSignup: $("s-prompt").checked } });
$("s-autofill").onchange = () => send({ type: "save-settings", settings: { autofill: $("s-autofill").checked } });

refresh();
