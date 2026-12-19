const api = globalThis.browser ?? globalThis.chrome;
const $ = (id) => document.getElementById(id);
const send = (msg) => api.runtime.sendMessage(msg);
const plural = (n, one, many) => (n === 1 ? one : many);

let currentHost = null;

async function currentTabHost() {
  const [tab] = await api.tabs.query({ active: true, currentWindow: true });
  try {
    const u = new URL(tab?.url || "");
    return u.protocol.startsWith("http") ? u.hostname : null;
  } catch {
    return null;
  }
}

async function render() {
  const s = await send({ type: "status", host: currentHost });
  const paused = !s.enabled;
  document.body.classList.toggle("paused", paused);

  $("enabled").checked = s.enabled;
  $("devtoolsGuard").checked = s.devtoolsGuard;
  $("statusPill").textContent = paused ? "Paused" : "On";
  $("enabledSub").textContent = paused
    ? "Paused. New logins aren't locked."
    : "Locks login cookies as you sign in";

  $("locked").textContent = s.locked;
  $("lockedLabel").textContent = plural(s.locked, "cookie", "cookies");
  $("heroJar").src = paused ? "icons/jar-paused.svg" : "icons/jar-plain.svg";
  $("heroSub").textContent = paused
    ? (s.locked ? "still locked. New logins aren't being protected."
      : "The jar is open. Turn protection on to lock your logins.")
    : (s.locked ? "locked in the jar. Only this browser can open them."
      : "in the jar yet. Sign in to a site and its login cookies are locked here.");

  if (currentHost) {
    const excludedRule = s.excluded.find(
      (d) => currentHost === d || currentHost.endsWith("." + d)
    );
    $("site").hidden = false;
    $("host").textContent = currentHost;
    $("avatar").textContent = currentHost.replace(/^www\./, "").charAt(0);
    const chip = $("siteChip");
    chip.classList.toggle("off", !!excludedRule || paused);
    chip.textContent = excludedRule
      ? "Turned off for this site"
      : paused
        ? "Protection paused"
        : s.siteLocked
          ? `Protected · ${s.siteLocked} ${plural(s.siteLocked, "cookie", "cookies")} locked`
          : "Protected · nothing to lock yet";
    const btn = $("siteToggle");
    btn.textContent = excludedRule ? "Protect this site again" : "Don't protect this site";
    btn.classList.toggle("primary", !!excludedRule);
    btn.onclick = async () => {
      await send(excludedRule
        ? { type: "include", host: excludedRule }
        : { type: "exclude", host: currentHost });
      render();
    };
  }

  const list = $("excludedList");
  list.replaceChildren();
  for (const host of s.excluded) {
    const li = document.createElement("li");
    const name = document.createElement("span");
    name.textContent = host;
    const b = document.createElement("button");
    b.textContent = "Protect again";
    b.title = `Protect ${host} again`;
    b.onclick = async () => { await send({ type: "include", host }); render(); };
    li.append(name, b);
    list.append(li);
  }
  if (!s.excluded.length) {
    const li = document.createElement("li");
    li.className = "empty";
    li.textContent = "None. Every site is protected.";
    list.append(li);
  }
}

$("enabled").onchange = async (e) => {
  await send({ type: "setEnabled", enabled: e.target.checked });
  render();
};
$("devtoolsGuard").onchange = async (e) => {
  await send({ type: "setDevtoolsGuard", on: e.target.checked });
  render();
};

// "Unlock everything" signs nothing out, but undoes all protection, so it
// asks for a second click instead of acting on a stray one.
const unlockBtn = $("unlockAll");
const UNLOCK_LABEL = unlockBtn.textContent;
let confirmTimer = null;
unlockBtn.onclick = async () => {
  if (!unlockBtn.classList.contains("confirm")) {
    unlockBtn.classList.add("confirm");
    unlockBtn.textContent = "Click again to unlock everything";
    confirmTimer = setTimeout(() => {
      unlockBtn.classList.remove("confirm");
      unlockBtn.textContent = UNLOCK_LABEL;
    }, 4000);
    return;
  }
  clearTimeout(confirmTimer);
  unlockBtn.classList.remove("confirm");
  unlockBtn.textContent = UNLOCK_LABEL;
  await send({ type: "unlockAll" });
  render();
};

$("version").textContent = "v" + api.runtime.getManifest().version;
currentHost = await currentTabHost();
render();
