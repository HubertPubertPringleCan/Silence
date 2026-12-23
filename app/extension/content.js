// silence extension: runs on web pages. Notices sign-up and login forms, offers an anonymous
// identity on sign-up pages, and fills the saved alias and password when it's safe (VPN on).
(() => {
  if (window.top !== window) return;
  if (!/^https?:$/.test(location.protocol)) return;
  const api = globalThis.browser ?? globalThis.chrome;
  const host = location.hostname.toLowerCase().replace(/^www\./, "");

  const SIGNUP = /sign\s*-?\s*up|register|registration|create\s+(an\s+|your\s+|new\s+)?account|join\s+(now|free|us|today)|get\s+started|new\s+account|registrieren|konto\s+erstellen|inscri|crear\s+(una\s+)?cuenta|créer\s+(un\s+)?compte/i;
  const LOGIN = /log\s*-?\s*in|sign\s*-?\s*in|anmelden|connexion|se\s+connecter|iniciar\s+sesi/i;

  let promptShown = false;
  let filledOnce = false;
  let busy = false;

  // Promise form works in both Chromium (MV3) and Firefox.
  const send = async (msg) => {
    try {
      return (await api.runtime.sendMessage(msg)) || { ok: false };
    } catch {
      return { ok: false, code: "offline" };
    }
  };

  // ---------------------------------------------------------------- finding forms

  function visible(el) {
    const r = el.getBoundingClientRect();
    if (r.width < 2 || r.height < 2) return false;
    const s = getComputedStyle(el);
    return s.visibility !== "hidden" && s.display !== "none" && s.opacity !== "0";
  }

  function describe(el) {
    return [el.type, el.name, el.id, el.autocomplete, el.placeholder, el.getAttribute("aria-label") || ""].join(" ").toLowerCase();
  }

  function idField(scope) {
    const skip = ["password", "hidden", "submit", "button", "checkbox", "radio", "file", "image", "reset", "range", "color", "date", "number", "tel"];
    const score = (i) => {
      const d = describe(i);
      if (i.type === "email" || /e-?mail/.test(d)) return 4;
      if (/user|login|account|ident/.test(d)) return 3;
      if (/name|first|last|search|captcha|code|phone/.test(d)) return 0;
      return i.type === "text" ? 1 : 0;
    };
    const c = [...scope.querySelectorAll("input")].filter((i) => !skip.includes(i.type) && visible(i) && score(i) > 0);
    c.sort((a, b) => score(b) - score(a));
    return c[0] || null;
  }

  function classify() {
    const pws = [...document.querySelectorAll('input[type="password"]')].filter(visible);
    if (!pws.length) return null;
    const scope = pws[0].form || pws[0].closest("form,[role='form'],main,section") || document.body;
    const own = pws.filter((p) => scope.contains(p));
    const fields = own.length ? own : pws;
    const auto = fields.map((p) => (p.autocomplete || "").toLowerCase());
    const buttons = [...scope.querySelectorAll("button,input[type='submit'],[role='button']")]
      .filter(visible)
      .map((b) => (b.innerText || b.value || "").trim())
      .join(" | ");
    let kind = "login";
    if (auto.some((a) => a.includes("new-password")) || fields.length >= 2) kind = "signup";
    else if (auto.some((a) => a.includes("current-password"))) kind = "login";
    else if (SIGNUP.test(buttons) && !LOGIN.test(buttons)) kind = "signup";
    else if (SIGNUP.test(location.pathname + " " + document.title) && !LOGIN.test(buttons)) kind = "signup";
    return { kind, scope, passwords: fields, id: idField(scope) };
  }

  // ---------------------------------------------------------------- filling

  function setValue(el, value) {
    const proto = Object.getPrototypeOf(el);
    const setter = Object.getOwnPropertyDescriptor(proto, "value")?.set || Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set;
    el.focus();
    setter.call(el, value);
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
    el.blur();
  }

  function fill(form, creds) {
    if (!form || !creds) return false;
    let did = false;
    if (form.id && (!form.id.value || form.kind === "signup")) {
      setValue(form.id, creds.alias);
      did = true;
    }
    const pws = form.kind === "signup" ? form.passwords : form.passwords.slice(0, 1);
    for (const p of pws) {
      if (!p.value || form.kind === "signup") {
        setValue(p, creds.password);
        did = true;
      }
    }
    return did;
  }

  // ---------------------------------------------------------------- the little card

  let root = null;
  function card() {
    if (root) return root;
    const holder = document.createElement("div");
    holder.style.cssText = "all:initial;position:fixed;top:16px;right:16px;z-index:2147483647;";
    const shadow = holder.attachShadow({ mode: "closed" });
    shadow.innerHTML = `
      <style>
        .c{font:14px/1.45 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;color:#e4e7ee;background:#1e222b;border:1px solid #2c313d;
           border-radius:12px;box-shadow:0 12px 32px rgba(0,0,0,.45);width:330px;padding:14px 16px}
        .h{display:flex;align-items:center;gap:8px;font-weight:700;font-size:15px;margin-bottom:6px}
        .logo{width:20px;height:20px;border-radius:6px;background:#6e8bff;position:relative;flex:none}
        .logo:after{content:"";position:absolute;left:7px;top:5px;width:6px;height:6px;border-radius:50%;background:#1e222b}
        .x{margin-left:auto;cursor:pointer;color:#8b93a5;font-size:18px;line-height:1;background:none;border:0}
        p{margin:4px 0 10px;color:#b9c0cf} .m{color:#8b93a5;font-size:12px}
        .row{display:flex;gap:8px;flex-wrap:wrap}
        button.b{font:600 13px system-ui,sans-serif;border-radius:8px;border:1px solid #2c313d;background:#262b37;color:#e4e7ee;padding:7px 12px;cursor:pointer}
        button.p{background:#6e8bff;border-color:#6e8bff;color:#fff}
        button.l{background:none;border:0;color:#8b93a5;padding:7px 4px}
        input{width:100%;box-sizing:border-box;margin:4px 0 8px;padding:8px 10px;border-radius:8px;border:1px solid #2c313d;background:#12141a;color:#e4e7ee;font:14px system-ui,sans-serif}
        .ok{color:#3dd68c} .warn{color:#ffb03b} .bad{color:#ff5c6c}
        .spin{display:inline-block;width:12px;height:12px;border:2px solid #6e8bff;border-right-color:transparent;border-radius:50%;animation:s .8s linear infinite;vertical-align:-2px;margin-right:6px}
        @keyframes s{to{transform:rotate(360deg)}}
        code{font:12px ui-monospace,monospace;background:#12141a;padding:2px 5px;border-radius:5px}
      </style>
      <div class="c"><div class="h"><span class="logo"></span><span id="t">Silence</span><button class="x" id="x" title="Close">×</button></div><div id="body"></div></div>`;
    document.documentElement.appendChild(holder);
    shadow.getElementById("x").onclick = () => close();
    root = { holder, shadow, body: shadow.getElementById("body"), title: shadow.getElementById("t") };
    return root;
  }

  function close() {
    if (root) root.holder.remove();
    root = null;
  }

  function show(title, html, wire) {
    const c = card();
    c.title.textContent = title;
    c.body.innerHTML = html;
    if (wire) wire(c.shadow);
  }

  const esc = (s) => String(s).replace(/[&<>"']/g, (ch) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[ch]);

  function toast(html, ms = 6000) {
    show("silence", `<p>${html}</p>`);
    if (ms) setTimeout(close, ms);
  }

  function offer(offline) {
    promptShown = true;
    show(
      "Sign up anonymously?",
      `<p>Silence can give <b>${esc(host)}</b> its own email alias and a strong password, saved only on this computer, and open the sign-up in a private window behind your VPN.</p>
       ${offline ? `<p class="m warn">The Silence app isn't connected yet — open it and click “Connect browsers”.</p>` : ""}
       <div class="row"><button class="b p" id="use">Use Silence</button><button class="b" id="no">Not now</button><button class="b l" id="never">Never here</button></div>`,
      (s) => {
        s.getElementById("use").onclick = () => useIdhub(false);
        s.getElementById("no").onclick = close;
        s.getElementById("never").onclick = () => {
          send({ type: "never", host });
          close();
        };
      }
    );
  }

  function askPassword(kind, after) {
    const setup = kind === "needs_setup";
    show(
      setup ? "Create your silence vault" : "Unlock Silence",
      `<p>${setup ? "Choose a master password. Your logins are encrypted with it on this computer; it can't be recovered, so keep it safe." : "Type your master password to use your saved identities."}</p>
       <input type="password" id="pw" placeholder="Master password" autocomplete="off">
       ${setup ? `<input type="password" id="pw2" placeholder="Same password again" autocomplete="off">` : ""}
       <div class="m bad" id="err"></div>
       <div class="row"><button class="b p" id="go">${setup ? "Create vault" : "Unlock"}</button><button class="b" id="no">Cancel</button></div>`,
      (s) => {
        const pw = s.getElementById("pw");
        pw.focus();
        const go = async () => {
          const v = pw.value;
          if (setup && v !== s.getElementById("pw2").value) {
            s.getElementById("err").textContent = "The two passwords are different.";
            return;
          }
          s.getElementById("go").disabled = true;
          const r = await send({ type: setup ? "setup_vault" : "unlock", password: v });
          pw.value = "";
          if (r.ok) after();
          else {
            s.getElementById("err").textContent = r.error || "That didn't work.";
            s.getElementById("go").disabled = false;
          }
        };
        s.getElementById("go").onclick = go;
        pw.onkeydown = (e) => e.key === "Enter" && !setup && go();
        s.getElementById("no").onclick = close;
      }
    );
  }

  async function useIdhub(overrideSameIp) {
    if (busy) return;
    busy = true;
    show("Preparing your identity", `<p><span class="spin"></span>Checking the VPN, creating your alias and password…</p>`);
    const r = await send({ type: "create", url: location.href, overrideSameIp });
    busy = false;
    if (r.ok) {
      const vpn = r.vpn ? `<div class="m ok">✔ ${esc(r.vpn)}</div>` : "";
      if (r.opened === "private") {
        show("Opened in a private window", `<p>Finish signing up there. Silence filled in <code>${esc(r.alias)}</code> and your new password.</p>${vpn}`);
      } else if (r.opened === "isolated") {
        show("Opened in Silence's private profile", `<p>Finish signing up in the window Silence opened, with <code>${esc(r.alias)}</code>.</p>${vpn}
          <p class="m">Tip: allow Silence in private windows (extension settings) to use this browser's private window instead.</p>`);
      } else {
        const f = classify();
        fill(f, r.creds);
        show("Filled in here", `<p>Silence filled <code>${esc(r.alias)}</code> and a new password into this form.</p>${vpn}
          <p class="m warn">For more privacy, allow Silence in private windows in the extension settings.</p>`);
      }
      return;
    }
    if (r.code === "locked" || r.code === "needs_setup") return askPassword(r.code, () => useIdhub(overrideSameIp));
    if (r.code === "vpn") {
      show("VPN check failed", `<p class="warn">${esc(r.error || "Your public IP didn't change after connecting the VPN.")}</p>
        <p class="m">Silence stopped so ${esc(host)} doesn't see your real address. Nothing was created.</p>
        <div class="row"><button class="b" id="again">Try again</button><button class="b l" id="anyway">Continue without VPN protection</button></div>`, (s) => {
        s.getElementById("again").onclick = () => useIdhub(false);
        s.getElementById("anyway").onclick = () => useIdhub(true);
      });
      return;
    }
    if (r.code === "offline") {
      show("Silence app not connected", `<p>Open the Silence desktop app and click <b>Connect browsers</b> (Setup), then reload this page.</p><p class="m">${esc(r.error || "")}</p>`);
      return;
    }
    show("Couldn't prepare the identity", `<p class="bad">${esc(r.error || "Something went wrong.")}</p>${r.created && r.created.length ? `<p class="m">Already created: ${esc(r.created.join("; "))}</p>` : ""}`);
  }

  function breachWarning(alias, b) {
    const what = b.title ? `${esc(b.title)}${b.date ? ` (${esc(b.date)})` : ""}` : "a known data breach";
    show(
      `⚠ ${host} had a data breach`,
      `<p>Silence filled <code>${esc(alias)}</code>, but this site is in ${what}.${b.password_leaks ? ` Your saved password also appears <b>${esc(b.password_leaks)}</b> times in leaked-password lists.` : ""}</p>
       <p class="warn">${esc(b.advice || "Change your password on this site.")}</p>
       <p class="m">Make a new password in the Silence app (Dashboard → Data breaches → New password).</p>
       <div class="row"><button class="b" id="ok">Got it</button></div>`,
      (s) => (s.getElementById("ok").onclick = close)
    );
  }

  // ---------------------------------------------------------------- watching the page

  async function check() {
    if (busy || filledOnce) return;
    const form = classify();
    if (!form) return;
    busy = true;
    const r = await send({ type: "page", host, kind: form.kind });
    busy = false;
    if (r.creds) {
      if (fill(form, r.creds)) {
        filledOnce = true;
        if (r.breach) breachWarning(r.creds.alias, r.breach);
        else toast(`Filled <code>${esc(r.creds.alias)}</code> and its password${r.vpn ? ` · <span class="ok">${esc(r.vpn)}</span>` : ""}.`, 5000);
      }
      return;
    }
    if (r.hasIdentity && r.code === "vpn") {
      promptShown = true;
      show("Not filled: VPN is off", `<p class="warn">${esc(r.error || "Your VPN isn't protecting this connection.")}</p>
        <div class="row"><button class="b p" id="vpn">Turn on VPN</button><button class="b" id="no">Not now</button></div>`, (s) => {
        s.getElementById("vpn").onclick = async () => {
          show("Connecting the VPN", `<p><span class="spin"></span>Connecting and checking your IP…</p>`);
          const v = await send({ type: "vpn_connect" });
          if (v.ok) {
            close();
            check();
          } else toast(`<span class="bad">${esc(v.error || "Couldn't connect.")}</span>`, 8000);
        };
        s.getElementById("no").onclick = close;
      });
      return;
    }
    if (r.hasIdentity && (r.code === "locked" || r.code === "needs_setup")) {
      if (!promptShown) {
        promptShown = true;
        askPassword(r.code, () => {
          close();
          check();
        });
      }
      return;
    }
    if (r.prompt && !promptShown && form.kind === "signup") offer(r.offline);
  }

  api.runtime.onMessage.addListener((msg) => {
    if (msg && msg.type === "fill" && msg.creds && (host === msg.creds.site || host.endsWith("." + msg.creds.site))) {
      const f = classify();
      if (fill(f, msg.creds)) {
        if (msg.breach) breachWarning(msg.creds.alias, msg.breach);
        else toast(`Filled <code>${esc(msg.creds.alias)}</code>.`, 4000);
      }
    }
  });

  let timer = null;
  const observer = new MutationObserver(() => {
    clearTimeout(timer);
    timer = setTimeout(check, 600);
  });
  observer.observe(document.documentElement, { childList: true, subtree: true });
  check();
})();
