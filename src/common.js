// Code shared by the Chrome and Firefox background scripts.
import { encryptValue, decryptValue, isEncrypted, isLegacy, encryptedLength } from "./crypto.js";
import { bareDomain, hostMatches, cookieScope, cookieExcluded } from "./cookies.js";

export const api = globalThis.browser ?? globalThis.chrome;
export const IS_FIREFOX = typeof globalThis.browser !== "undefined" &&
  typeof globalThis.browser.runtime?.getBrowserInfo === "function";

// ---------- settings ----------
const DEFAULTS = { enabled: true, excluded: [], devtoolsGuard: true, volatile: [], shared: [] };
let settingsCache = null;

export async function getSettings() {
  if (!settingsCache) {
    const stored = await api.storage.local.get(DEFAULTS);
    settingsCache = { ...DEFAULTS, ...stored };
  }
  return settingsCache;
}

export async function saveSettings(patch) {
  const next = { ...(await getSettings()), ...patch };
  settingsCache = next;
  await api.storage.local.set(next);
  return next;
}

api.storage.onChanged.addListener(() => {
  settingsCache = null;
  showStatusIcon();
});

// ---------- toolbar icon ----------
// A closed jar while protecting, a grey jar with its lid off while paused.
export async function showStatusIcon() {
  if (!api.action?.setIcon) return;
  try {
    const { enabled } = await getSettings();
    const path = enabled
      ? { 16: "icons/icon16.png", 32: "icons/icon32.png" }
      : { 16: "icons/paused16.png", 32: "icons/paused32.png" };
    await api.action.setIcon({ path });
    await api.action.setTitle({ title: enabled ? "CookieJar: protecting your logins" : "CookieJar: paused" });
  } catch {
    // not fatal: the icon is only decoration
  }
}
showStatusIcon();

// ---------- the vault (Chrome backend) ----------
// On Chrome a locked cookie's ciphertext lives in a companion cookie named
// `__cj__<name>`; the original slot stays empty (see background-chrome.js).
export const VAULT_PREFIX = "__cj__";
export const isVaultName = (name) => name.startsWith(VAULT_PREFIX);
export const vaultName = (name) => VAULT_PREFIX + name;
export const realName = (name) => name.slice(VAULT_PREFIX.length);
// The vault copy lives under its own path, which no page ever requests, so
// the browser doesn't send the ciphertext along with every request. (Sending
// it doubled the size of the Cookie header, and big headers get "400 Request
// Header Or Cookie Too Large" from many servers.) Vault copies made before
// 0.4.2 sit at the real path and are moved on start.
export const VAULT_PATH = "/__cookiejar__";
export const vaultPath = (path) => VAULT_PATH + (path || "/");
export const isVaultPath = (path) => path.startsWith(VAULT_PATH + "/");
export const realPath = (path) => (isVaultPath(path) ? path.slice(VAULT_PATH.length) : path);
/** The real cookie a vault copy stands for (name and path; value unchanged). */
export const fromVault = (v) => ({ ...v, name: realName(v.name), path: realPath(v.path) });

// A vault copy that doesn't fit in one cookie (the login cookie was close to
// the browser's 4 KB limit, and encrypting makes it about a third longer) is
// split: `__cj__<name>` holds the start of the ciphertext and
// `__cjp1__<name>`, `__cjp2__<name>`... the rest, in the same slot. AES-GCM
// authenticates the whole value, so a missing or stale part can only make it
// fail to decrypt, never decrypt to something else.
export const MAX_VAULT_PARTS = 4;
export const vaultPartName = (name, k) => `__cjp${k}__${name}`;
export const isVaultPart = (name) => /^__cjp\d+__/.test(name);

// Browsers refuse a cookie whose name and value add up to more than 4096
// bytes. Encrypting makes a value about a third longer, so a big cookie
// (chunked ASP.NET or NextAuth sessions, JWTs) would no longer fit: Firefox
// would drop it on arrival, so Firefox leaves such cookies as they are.
// Chrome splits the vault copy over several cookies instead.
const MAX_COOKIE_BYTES = 4096;
const utf8 = new TextEncoder();
export function fitsEncrypted(cookie) {
  const name = utf8.encode(VAULT_PREFIX + cookie.name).length;
  return name + encryptedLength(utf8.encode(cookie.value).length) <= MAX_COOKIE_BYTES;
}

/**
 * Splits a vault value into cookie-sized parts: [value for `__cj__<name>`,
 * value for `__cjp1__<name>`, ...]. Returns null if it needs too many.
 * The ciphertext is ASCII, so characters and bytes are the same here.
 */
export function splitVaultValue(name, value) {
  const parts = [];
  let rest = value;
  for (let k = 0; rest.length && k < MAX_VAULT_PARTS; k++) {
    const room = MAX_COOKIE_BYTES - utf8.encode(k ? vaultPartName(name, k) : VAULT_PREFIX + name).length;
    if (room < 64) return null;
    parts.push(rest.slice(0, room));
    rest = rest.slice(room);
  }
  return rest.length ? null : parts;
}

// ---------- which cookies we protect ----------
// A string as long as the cookie's value will be once encrypted.
const encryptedPlaceholder = (c) => "x".repeat(encryptedLength(utf8.encode(c.value).length));

/** Key used to remember per-site cookie decisions. */
export const slotKey = (c) => `${bareDomain(c.domain)}|${c.name}`;

/**
 * Extra conditions on Chrome, where values are put back by appending to the
 * Cookie header (see background-chrome.js). A cookie the site keeps changing
 * would then be sent twice for a moment, which some sites (GitHub) reject.
 * So Chrome locks only long-lived login tokens:
 *  - Secure, with an expiry date (session-only cookies such as GitHub's
 *    _gh_sess are often rewritten on every response),
 *  - a value of 16+ characters (short flags like logged_in=yes are no secret),
 *  - not SameSite=None: such cookies exist to be sent cross-site (sign-in
 *    pages inside other sites' frames, cross-site fetches with credentials,
 *    single sign-on between e.g. login.microsoftonline.com and office.com),
 *    which DNR can't reproduce: it can't see a request's credentials mode or
 *    the third-party-cookie setting. Locking them broke such sign-ins.
 *  - not marked "volatile": a site that replaced a locked cookie soon after
 *    it was locked shows it rotates it, so CookieJar leaves it alone after.
 *  - not marked "shared": a cookie that arrived on a request CookieJar can't
 *    see. Chrome hides other extensions' requests (Bitwarden, Grammarly...)
 *    and some of the browser's own from extensions, so CookieJar's rules
 *    never reach those requests. Locking such a cookie would take it away
 *    from the extension that needs it.
 */
export function isChromeLockable(cookie, settings) {
  if (!cookie.secure || cookie.session || !cookie.expirationDate) return false;
  if (cookie.value.length < 16) return false;
  if (cookie.sameSite === "no_restriction") return false;
  const key = slotKey(cookie);
  return !(settings.volatile || []).includes(key) && !(settings.shared || []).includes(key);
}

/**
 * We only encrypt cookies that are HttpOnly (page JavaScript can't read them,
 * so encrypting them can't break a site's scripts) and not partitioned.
 * On Chrome we additionally require Secure; see background-chrome.js.
 */
export function shouldProtect(cookie, settings) {
  if (!settings.enabled) return false;
  if (!cookie.httpOnly || cookie.partitionKey) return false;
  if (!cookie.value || isEncrypted(cookie.value) || isVaultName(cookie.name) || isVaultPart(cookie.name)) return false;
  // Firefox keeps the ciphertext under the cookie's own name, so it must fit
  // in one cookie. Chrome's vault copy can be split (see splitVaultValue).
  if (IS_FIREFOX ? !fitsEncrypted(cookie) : !splitVaultValue(cookie.name, encryptedPlaceholder(cookie))) return false;
  if (!IS_FIREFOX && !isChromeLockable(cookie, settings)) return false;
  return !cookieExcluded(cookie, settings.excluded);
}

// ---------- reading / writing cookies through the cookies API ----------
export function cookieUrl(cookie, path = cookie.path) {
  return `http${cookie.secure ? "s" : ""}://${bareDomain(cookie.domain)}${path}`;
}

/** Writes `cookie` back with a new value, keeping every other attribute. */
export function setCookieValue(cookie, value) {
  const details = {
    url: cookieUrl(cookie),
    name: cookie.name,
    value,
    path: cookie.path,
    secure: cookie.secure,
    httpOnly: cookie.httpOnly,
    storeId: cookie.storeId,
  };
  if (!cookie.hostOnly) details.domain = cookie.domain;
  if (!cookie.session && cookie.expirationDate) details.expirationDate = cookie.expirationDate;
  if (cookie.sameSite && cookie.sameSite !== "unspecified") details.sameSite = cookie.sameSite;
  if (IS_FIREFOX && cookie.firstPartyDomain) details.firstPartyDomain = cookie.firstPartyDomain;
  return api.cookies.set(details);
}

export async function getAllCookies() {
  const query = IS_FIREFOX ? { firstPartyDomain: null } : {};
  const stores = await api.cookies.getAllCookieStores();
  const lists = await Promise.all(
    stores.map((s) => api.cookies.getAll({ ...query, storeId: s.id }))
  );
  return lists.flat();
}

/** Encrypts every existing cookie that should be protected. */
export async function lockExisting() {
  const settings = await getSettings();
  let n = 0;
  for (const c of await getAllCookies()) {
    if (!shouldProtect(c, settings)) continue;
    await setCookieValue(c, await encryptValue(c.name, c.value, cookieScope(c)));
    n++;
  }
  return n;
}

/**
 * Restores plaintext values. With `onlyHosts`, only cookies for those sites.
 * Cookies that no longer decrypt (wrong key / corrupt) are deleted, because
 * the server could never accept them anyway.
 */
export async function unlockCookies(onlyHosts = null) {
  let n = 0;
  for (const c of await getAllCookies()) {
    if (!isEncrypted(c.value)) continue;
    if (onlyHosts && !cookieExcluded(c, onlyHosts)) continue;
    const plain = await decryptValue(c.name, c.value, cookieScope(c));
    if (plain === null) {
      const details = { url: cookieUrl(c), name: c.name, storeId: c.storeId };
      if (IS_FIREFOX && c.firstPartyDomain) details.firstPartyDomain = c.firstPartyDomain;
      await api.cookies.remove(details);
    } else {
      await setCookieValue(c, plain);
    }
    n++;
  }
  return n;
}

/**
 * Deletes cookies still holding v0.1.0 ("cl1.") values. Those were not bound
 * to their site and are never decrypted any more, so the sites concerned
 * would only see junk; deleting them makes the user log in again cleanly.
 */
export async function purgeLegacy() {
  let n = 0;
  for (const c of await getAllCookies()) {
    if (!isLegacy(c.value)) continue;
    const details = { url: cookieUrl(c), name: c.name, storeId: c.storeId };
    if (IS_FIREFOX && c.firstPartyDomain) details.firstPartyDomain = c.firstPartyDomain;
    await api.cookies.remove(details);
    n++;
  }
  return n;
}

export async function countLocked(host = null) {
  return (await getAllCookies()).filter((c) =>
    isEncrypted(c.value) && (!host || hostMatches(host, c.domain))).length;
}

// ---------- popup messages ----------
/**
 * Registers the popup's message handler. `afterChange` lets a backend do
 * extra work (Chrome rebuilds its header rules) after cookies change.
 */
export function handlePopupMessages({
  afterChange = async () => {},
  lockExisting: lock = lockExisting,
  unlockCookies: unlock = unlockCookies,
} = {}) {
  api.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    if (sender.id !== api.runtime.id) return false;
    (async () => {
      switch (msg?.type) {
        case "status": {
          const s = await getSettings();
          const host = typeof msg.host === "string" ? msg.host : null;
          return {
            ...s,
            locked: await countLocked(),
            siteLocked: host ? await countLocked(host) : 0,
          };
        }
        case "setEnabled": {
          await saveSettings({ enabled: !!msg.enabled });
          if (msg.enabled) await lock();
          await afterChange();
          return { ok: true };
        }
        case "exclude": {
          const host = String(msg.host || "").toLowerCase();
          if (!host) return { ok: false };
          const s = await getSettings();
          if (!s.excluded.includes(host)) {
            await saveSettings({ excluded: [...s.excluded, host] });
          }
          await unlock([host]);
          await afterChange();
          return { ok: true };
        }
        case "include": {
          const s = await getSettings();
          await saveSettings({ excluded: s.excluded.filter((h) => h !== msg.host) });
          await lock();
          await afterChange();
          return { ok: true };
        }
        case "setDevtoolsGuard": {
          await saveSettings({ devtoolsGuard: !!msg.on });
          await afterChange();
          return { ok: true };
        }
        case "unlockAll": {
          await saveSettings({ enabled: false });
          const n = await unlock();
          await afterChange();
          return { ok: true, n };
        }
        default:
          return { ok: false };
      }
    })().then(sendResponse, (e) => sendResponse({ ok: false, error: String(e) }));
    return true; // async response
  });
}

// ---------- DevTools guard (screen sharing / screenshots) ----------
//
// Browser DevTools show the request headers a page really sent, including
// the decrypted login cookie, in the Network panel (and in HAR exports).
// Someone watching a shared screen or a screenshot could copy it from there.
//
// devtools.js runs whenever DevTools opens on a tab and keeps a port open to
// us. While that port is open, the tab is "guarded": its requests carry no
// real login cookie values, so there is nothing secret to show. The site in
// that tab acts signed out until DevTools is closed.

const GUARD_PORT = "cookiejar-devtools";
const guardTabs = new Set();
const ports = new Map(); // tabId -> Set(port)
let guardListener = () => {};

export function guardedTabs() {
  return guardTabs;
}

/** True if `tabId` must not receive real login cookies right now. */
export async function isGuarded(tabId) {
  if (tabId == null || tabId < 0 || !guardTabs.has(tabId)) return false;
  return (await getSettings()).devtoolsGuard;
}

function setGuard(tabId, on) {
  const had = guardTabs.has(tabId);
  if (on) guardTabs.add(tabId); else guardTabs.delete(tabId);
  if (had !== on) {
    api.storage.session?.set({ guardTabs: [...guardTabs] }).catch(() => {});
    guardListener(tabId, on);
  }
}

/**
 * Starts tracking DevTools windows. `onChange(tabId, guarded)` lets a
 * backend react (Chrome rebuilds its header rules).
 */
export function watchDevtools(onChange) {
  guardListener = onChange;
  api.runtime.onConnect.addListener((port) => {
    if (port.name !== GUARD_PORT || port.sender?.id !== api.runtime.id) return;
    port.onMessage.addListener((msg) => {
      const tabId = Number(msg?.tabId);
      if (!Number.isInteger(tabId) || tabId < 0) return;
      if (!ports.has(tabId)) ports.set(tabId, new Set());
      ports.get(tabId).add(port);
      port.tabId = tabId;
      setGuard(tabId, true);
    });
    port.onDisconnect.addListener(() => {
      const set = ports.get(port.tabId);
      if (!set) return;
      set.delete(port);
      if (set.size === 0) {
        ports.delete(port.tabId);
        setGuard(port.tabId, false);
      }
    });
  });
  api.tabs.onRemoved.addListener((tabId) => {
    ports.delete(tabId);
    setGuard(tabId, false);
  });
  // If the background was restarted while DevTools stayed open, keep those
  // tabs guarded (fail safe); their DevTools reconnect within seconds and
  // anything that did not reconnect is released.
  api.storage.session?.get({ guardTabs: [] }).then(({ guardTabs: saved }) => {
    for (const t of saved) setGuard(t, true);
    setTimeout(() => {
      for (const t of saved) if (!ports.has(t)) setGuard(t, false);
    }, 15_000);
  }).catch(() => {});
}
