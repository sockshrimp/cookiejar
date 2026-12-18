// Runs (invisibly) every time DevTools is opened on a tab. It tells
// CookieJar which tab is being inspected, so the real login cookies are kept
// out of that tab's requests, and therefore out of the Network panel, while
// DevTools is open. See "DevTools guard" in common.js.
const api = globalThis.browser ?? globalThis.chrome;
const tabId = api.devtools.inspectedWindow.tabId;

function connect() {
  const port = api.runtime.connect({ name: "cookiejar-devtools" });
  port.postMessage({ tabId });
  // Messages keep the background awake while DevTools is open.
  const ping = setInterval(() => port.postMessage({ tabId }), 20_000);
  port.onDisconnect.addListener(() => {
    clearInterval(ping);
    setTimeout(connect, 500); // background restarted: reconnect
  });
}
connect();

api.devtools.panels.create("CookieJar", "icons/icon32.png", "devtools-panel.html");
