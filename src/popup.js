const api = globalThis.browser ?? globalThis.chrome;
const $ = (id) => document.getElementById(id);
const send = (msg) => api.runtime.sendMessage(msg);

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
  const s = await send({ type: "status" });
  $("enabled").checked = s.enabled;
  $("devtoolsGuard").checked = s.devtoolsGuard;
  $("locked").textContent = s.locked;

  if (currentHost) {
    const excludedRule = s.excluded.find(
      (d) => currentHost === d || currentHost.endsWith("." + d)
    );
    $("site").hidden = false;
    $("host").textContent = currentHost;
    $("siteToggle").textContent = excludedRule
      ? "Protect this site again"
      : "Don't protect this site";
    $("siteToggle").onclick = async () => {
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
    li.textContent = host;
    const b = document.createElement("button");
    b.textContent = "remove";
    b.onclick = async () => { await send({ type: "include", host }); render(); };
    li.append(b);
    list.append(li);
  }
  if (!s.excluded.length) {
    const li = document.createElement("li");
    li.textContent = "No sites excluded";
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
$("unlockAll").onclick = async () => {
  await send({ type: "unlockAll" });
  render();
};

currentHost = await currentTabHost();
render();
