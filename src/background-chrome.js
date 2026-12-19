// Chrome / Edge / Brave backend (Manifest V3).
//
// Chrome MV3 does not let normal extensions rewrite headers on the fly
// (blocking webRequest is reserved for enterprise-installed extensions).
// So this backend works in two halves:
//
//  1. Storage side ("vault"): when a Secure+HttpOnly cookie lands in the
//     cookie jar, chrome.cookies.onChanged fires. We store its encrypted
//     value in a companion cookie named `__cj__<name>` (same domain, path,
//     expiry and flags) and delete the original. The jar then only holds
//     ciphertext. Chrome flushes the jar to disk on a timer (about every
//     30 s), so in practice the plaintext rarely reaches disk.
//
//  2. Network side: in-memory declarativeNetRequest *session* rules APPEND
//     `name=<decrypted value>` to the Cookie header of requests the cookie
//     applies to. One set of rules per locked cookie, so matching rules add
//     up to exactly the cookies the browser would have sent. Session rules
//     are never written to disk and are rebuilt from the vault at each start.
//
// Appending (rather than replacing the whole Cookie header) matters: the
// browser's own header always stays current. When a site sets or rotates a
// cookie and redirects at once (every login flow), the new value is in the
// jar and goes out first, even before CookieJar has caught up. Replacing the
// header with a snapshot sent the stale pre-login cookies instead, which made
// e.g. GitHub's sign-in end on a 404.
//
// Rules per cookie mirror SameSite, and err towards sending *less*:
//  * same-site requests whose top-level page is on the same site;
//  * cross-site top-level GET navigations: Lax cookies. SameSite=None
//    cookies are never locked on Chrome (see isChromeLockable), because
//    their cross-site uses can't be reproduced reliably;
//  * no rule for other cross-site requests. DNR cannot see a request's
//    credentials mode or the user's third-party-cookie setting, so a rule
//    there would attach cookies to `fetch(url)` / `credentials: "omit"`
//    requests that Chrome sends without cookies.
//
// Fail closed: if the rules cannot be rebuilt, they are all removed. The user
// may then look logged out, but no stale or wrong cookie is ever sent.
import { encryptValue, decryptValue, isEncrypted } from "./crypto.js";
import {
  bareDomain, hostMatches, cookieScope, parseSetCookie, isDeletion, setCookiePath,
} from "./cookies.js";
import {
  api, getSettings, saveSettings, shouldProtect, setCookieValue, purgeLegacy, cookieUrl, slotKey,
  handlePopupMessages, isVaultName, realName, vaultName, watchDevtools, guardedTabs,
} from "./common.js";

const dnr = api.declarativeNetRequest;
const ALL_TYPES = [
  "main_frame", "sub_frame", "stylesheet", "script", "image", "font", "object",
  "xmlhttprequest", "ping", "csp_report", "media", "websocket", "webtransport",
  "webbundle", "other",
];

const CONTEXTS = [
  // name, dnr condition extras, which SameSite values are sent, priority bonus.
  // "same" also gets topDomains (the site's root) when the rule is built.
  { name: "same", cond: { domainType: "firstParty" }, sameSite: true, allow: () => true, bonus: 0 },
  {
    name: "cross-nav-get",
    cond: { domainType: "thirdParty", resourceTypes: ["main_frame"], requestMethods: ["get"] },
    allow: (ss) => ss !== "strict",
    bonus: 1,
  },
];

const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\/]/g, "\\$&");

/**
 * URL condition for cookies with `path` on `host` (exact) or its subdomains.
 * Cookie paths match on a "/" boundary ("/admin" must not match
 * "/administrator") and are case-sensitive, so paths not ending in "/" need
 * a regex.
 */
function urlCondition(host, path, exact) {
  if (path.endsWith("/")) {
    return {
      urlFilter: exact ? `|https://${host}${path}` : `|https://*.${host}${path}`,
      isUrlFilterCaseSensitive: true,
    };
  }
  const hostRe = exact ? escapeRe(host) : `[^/?#@]+\\.${escapeRe(host)}`;
  return {
    regexFilter: `^https://${hostRe}${escapeRe(path)}([/?#]|$)`,
    isUrlFilterCaseSensitive: true,
  };
}

const keyOf = (c) => `${c.hostOnly ? "=" : "."}${bareDomain(c.domain)}|${c.path}|${c.name}`;

// Domains that currently hold a locked cookie (null = not computed yet).
let lockedCache = null;
// Earliest expiry (ms) among locked cookies.
let nextExpiry = Infinity;
// Cookies being moved into the vault right now (their original is still in
// the jar for a moment, but its rules must already exist).
const locking = new Set();
// rule id -> { name (real cookie name), domain, hostOnly }
let ruleOwners = new Map();

const now = () => Date.now();
const live = (c) => c.session || !c.expirationDate || c.expirationDate * 1000 > now();

/** Builds the session rules: a few per locked (vaulted) cookie. */
async function buildRules() {
  const all = (await api.cookies.getAll({ storeId: "0" })).filter(live);
  nextExpiry = Infinity;
  const owners = new Map();

  const realKeys = new Set(all.filter((c) => !isVaultName(c.name)).map(keyOf));
  const vault = all.filter((c) => isVaultName(c.name) && isEncrypted(c.value));
  lockedCache = new Set(vault.map((c) => bareDomain(c.domain)));
  if (!vault.length) return { rules: [], owners };

  // A host's "site" for topDomains: the broadest cookie domain it falls
  // under. Cookies can't be set on public suffixes, so this never widens to
  // e.g. "co.uk"; at worst it is narrower than the real site (sends less).
  const domains = [...new Set(all.map((c) => bareDomain(c.domain)))];
  const rootOf = (host) =>
    domains.filter((d) => hostMatches(host, d)).reduce((a, b) => (b.length < a.length ? b : a), host);

  // DevTools guard: tabs with DevTools open get no real values at all, so the
  // Network panel (and screenshots or screen shares of it) never shows them.
  const guard = (await getSettings()).devtoolsGuard ? [...guardedTabs()] : [];

  const rules = [];
  let id = 1;
  for (const v of vault) {
    const name = realName(v.name);
    // The site has just set this cookie again and it is not vaulted yet: the
    // browser sends the new value itself, so don't add the old one.
    const k = keyOf({ ...v, name });
    if (realKeys.has(k) && !locking.has(k)) continue;
    const value = await decryptValue(name, v.value, cookieScope(v));
    if (value === null) continue; // not ours / planted / corrupt
    if (!v.session && v.expirationDate) nextExpiry = Math.min(nextExpiry, v.expirationDate * 1000);

    const host = bareDomain(v.domain);
    const ss = v.sameSite === "unspecified" ? "lax" : v.sameSite;
    // Host-only cookies go to `host` only; Domain= cookies also to subdomains.
    for (const exact of v.hostOnly ? [true] : [true, false]) {
      for (const ctx of CONTEXTS) {
        if (!ctx.allow(ss)) continue;
        owners.set(id, { name, domain: host, hostOnly: v.hostOnly, value });
        rules.push({
          id: id++,
          priority: 1,
          action: {
            type: "modifyHeaders",
            requestHeaders: [{ header: "cookie", operation: "append", value: `${name}=${value}` }],
          },
          condition: {
            ...urlCondition(host, v.path || "/", exact),
            requestDomains: [host],
            resourceTypes: ALL_TYPES,
            ...ctx.cond,
            ...(ctx.sameSite ? { topDomains: [rootOf(host)] } : {}),
            ...(guard.length ? { excludedTabIds: guard } : {}),
          },
        });
      }
    }
  }
  return { rules, owners };
}

// Serialise rebuilds so overlapping cookie events can't interleave.
let chain = Promise.resolve();
let pending = null;
function rebuildRules() {
  if (pending) return pending;
  pending = chain = chain.then(() => {
    pending = null;
    return applyRules();
  });
  return pending;
}

/**
 * Rebuilds the rules and, at the same moment the new rules go live, runs
 * `alongside()` (used to delete a cookie's original once its rule exists).
 * Doing both together keeps the gap, in which a request could carry the
 * value twice or not at all, down to a millisecond or so.
 */
function rebuildRulesWith(alongside) {
  return (chain = chain.then(() => applyRules(alongside)));
}

async function applyRules(alongside = async () => {}) {
  {
    try {
      const { rules, owners } = await buildRules();
      const old = await dnr.getSessionRules();
      await Promise.all([
        dnr.updateSessionRules({
          removeRuleIds: old.map((r) => r.id),
          addRules: rules,
        }),
        alongside(),
      ]);
      ruleOwners = owners;
      scheduleExpiry();
    } catch (e) {
      console.error("CookieJar: rule rebuild failed, removing all rules", e);
      await dropAllRules();
    }
  }
}

/** Removes the rules of cookies whose owner matches `pred` right away. */
async function dropRules(pred) {
  const ids = [...ruleOwners].filter(([, o]) => pred(o)).map(([id]) => id);
  if (!ids.length) return;
  for (const id of ids) ruleOwners.delete(id);
  try {
    await dnr.updateSessionRules({ removeRuleIds: ids });
  } catch (e) {
    console.error("CookieJar: could not remove rules", e);
  }
}

async function dropAllRules() {
  try {
    const old = await dnr.getSessionRules();
    await dnr.updateSessionRules({ removeRuleIds: old.map((r) => r.id) });
    ruleOwners = new Map();
  } catch (e) {
    console.error("CookieJar: could not remove rules", e);
  }
}

// Cookies that expire must stop being sent. Chrome does not always report
// expiry through cookies.onChanged, so rebuild when the next one is due.
// A timer covers the near term while the worker is awake; an alarm (30 s
// minimum) covers the rest.
const EXPIRY_ALARM = "cookiejar-expiry";
let expiryTimer = null;
function scheduleExpiry() {
  clearTimeout(expiryTimer);
  api.alarms.clear(EXPIRY_ALARM);
  if (!Number.isFinite(nextExpiry)) return;
  const delay = Math.max(0, nextExpiry - Date.now()) + 500;
  expiryTimer = setTimeout(rebuildRules, Math.min(delay, 2 ** 31 - 1));
  api.alarms.create(EXPIRY_ALARM, { when: Date.now() + Math.max(delay, 30_000) });
}
api.alarms.onAlarm.addListener((a) => {
  if (a.name === EXPIRY_ALARM) rebuildRules();
});

// ---- the vault ----
function sameSlot(a, b) {
  return a.hostOnly === b.hostOnly && bareDomain(a.domain) === bareDomain(b.domain) && a.path === b.path;
}

async function findVault(cookie) {
  const list = await api.cookies.getAll({ name: vaultName(cookie.name), storeId: cookie.storeId });
  return list.filter((v) => sameSlot(v, cookie));
}

function removeCookie(c) {
  return api.cookies.remove({ url: cookieUrl(c), name: c.name, storeId: c.storeId });
}

/** Moves a plaintext cookie into the vault. `ciphertext` if already encrypted. */
async function lockCookie(cookie, ciphertext = null) {
  const value = ciphertext ?? await encryptValue(cookie.name, cookie.value, cookieScope(cookie));
  // 1. vault copy, 2. rules that add the real value, 3. remove the original.
  // In between, requests carry the same value twice at most, never none.
  const k = keyOf(cookie);
  locking.add(k);
  api.storage.session.get({ lockedAt: {} }).then(({ lockedAt }) =>
    api.storage.session.set({ lockedAt: { ...lockedAt, [k]: Date.now() } }));
  try {
    await setCookieValue({ ...cookie, name: vaultName(cookie.name) }, value);
    // The site may have changed or deleted the cookie while we were busy
    // (e.g. signed out right away). Then this vault copy is already stale.
    const now = (await api.cookies.getAll({ name: cookie.name, storeId: cookie.storeId }))
      .find((c) => sameSlot(c, cookie));
    if (!now || (ciphertext === null && now.value !== cookie.value)) {
      for (const v of await findVault(cookie)) await removeCookie(v);
      return;
    }
    await rebuildRulesWith(() => removeCookie(cookie));
  } finally {
    locking.delete(k);
  }
}

/** Puts a vaulted cookie's real value back into the jar and drops the vault. */
async function unlockVault(v) {
  const name = realName(v.name);
  const plain = await decryptValue(name, v.value, cookieScope(v));
  if (plain !== null) {
    ownWrites.set(keyOf({ ...v, name }), Date.now());
    await setCookieValue({ ...v, name }, plain);
  }
  await removeCookie(v);
}

/** Locks every cookie that should be, and moves v0.2 in-place values to the vault. */
async function lockExisting() {
  const settings = await getSettings();
  let n = 0;
  for (const c of await api.cookies.getAll({ storeId: "0" })) {
    if (isVaultName(c.name)) {
      // Locked by an older version but no longer something we lock (e.g. a
      // session-only cookie): put the real value back.
      const real = { ...c, name: realName(c.name) };
      const plain = await decryptValue(real.name, c.value, cookieScope(c));
      if (plain !== null && !shouldProtect({ ...real, value: plain }, settings)) await unlockVault(c);
      continue;
    }
    if (isEncrypted(c.value)) {
      // Locked in place by CookieJar 0.2: move it if it is really ours.
      if (await decryptValue(c.name, c.value, cookieScope(c)) !== null) {
        await lockCookie(c, c.value);
        n++;
      }
    } else if (shouldProtect(c, settings)) {
      await lockCookie(c);
      n++;
    }
  }
  await rebuildRules();
  return n;
}

async function unlockCookies(onlyHosts = null) {
  let n = 0;
  for (const v of await api.cookies.getAll({ storeId: "0" })) {
    if (!isVaultName(v.name) || !isEncrypted(v.value)) continue;
    if (onlyHosts && !onlyHosts.some((h) => hostMatches(bareDomain(v.domain), h))) continue;
    await unlockVault(v);
    n++;
  }
  await rebuildRules();
  return n;
}

// ---- lock only while the site is quiet ----
// Moving a cookie into the vault takes two steps (add its rule, delete the
// original) that can't happen at exactly the same instant. A request sent in
// between would carry the cookie twice or not at all, and some sites (GitHub)
// reject a duplicated cookie or show a 404. So new cookies are locked only
// once no request to their site has started for a while. Until then the
// browser keeps sending them as usual (and they stay in memory; Chrome writes
// cookies to disk only every 30 s or so).
//
// "A while" is long on purpose. Sign-in pages often move on by themselves a
// second or two after the new cookies arrive (GitHub Mobile 2FA: the
// background poll signs you in, the page shows a tick, then navigates), and
// that navigation must not land in the middle of a lock. Busy sites that are
// never quiet that long get a shorter quiet window later on.
const QUIET_STEPS = [
  [0, 5000], // waited < 1 min: need 5 s without a request
  [60_000, 1500], // then 1.5 s
  [10 * 60_000, 0], // after 10 min, lock anyway
];
const quietNeeded = (waited) => QUIET_STEPS.filter(([after]) => waited >= after).pop()[1];
const activity = new Map(); // host -> { last: ms, open: Map(requestId -> start) }

function track(host) {
  if (!activity.has(host)) activity.set(host, { last: 0, open: new Map() });
  return activity.get(host);
}
api.webRequest.onBeforeRequest.addListener((d) => {
  try {
    const a = track(new URL(d.url).hostname.toLowerCase());
    a.last = Date.now();
    if (d.type !== "websocket") a.open.set(d.requestId, a.last);
  } catch { /* ignore */ }
}, { urls: ["https://*/*"] });
const done = (d) => {
  try { activity.get(new URL(d.url).hostname.toLowerCase())?.open.delete(d.requestId); } catch { /* ignore */ }
};
api.webRequest.onCompleted.addListener(done, { urls: ["https://*/*"] });
api.webRequest.onErrorOccurred.addListener(done, { urls: ["https://*/*"] });

function siteIsQuiet(domain, quietMs) {
  if (quietMs <= 0) return true;
  const now = Date.now();
  for (const [host, a] of activity) {
    if (!hostMatches(host, domain) && !hostMatches(domain, host)) continue;
    if (now - a.last < quietMs) return false;
    // Long-lived requests (long polling, streams) don't count after 10 s.
    for (const [id, start] of a.open) {
      if (now - start > 10_000) a.open.delete(id);
      else return false;
    }
  }
  return true;
}

const scheduled = new Map(); // keyOf(cookie) -> first seen (ms)
function scheduleLock(cookie) {
  const k = keyOf(cookie);
  if (scheduled.has(k)) return;
  scheduled.set(k, Date.now());
  const tick = async () => {
    const first = scheduled.get(k);
    if (first === undefined) return;
    if (!siteIsQuiet(bareDomain(cookie.domain), quietNeeded(Date.now() - first))) {
      setTimeout(tick, 250);
      return;
    }
    scheduled.delete(k);
    // Lock the cookie as it is now (the site may have changed it meanwhile).
    const now = (await api.cookies.getAll({ name: cookie.name, storeId: cookie.storeId }))
      .find((c) => sameSlot(c, cookie));
    if (now && shouldProtect(now, await getSettings())) await lockCookie(now);
  };
  setTimeout(tick, 250);
}

// ---- storage side: lock cookies as they land in the jar ----
api.cookies.onChanged.addListener(async ({ removed, cookie }) => {
  if (cookie.storeId !== "0") return;
  if (isVaultName(cookie.name)) {
    if (removed) {
      // Logout, expiry or rotation: stop adding the old value at once.
      const name = realName(cookie.name);
      await dropRules((o) => o.name === name && o.domain === bareDomain(cookie.domain));
    }
    rebuildRules();
    return;
  }
  if (removed) return; // includes our own removal after vaulting

  // Set by a request CookieJar can't see (another extension's, or the
  // browser's own): stop locking this cookie for good. Only HttpOnly cookies
  // matter here; page scripts can't set those, so every HttpOnly cookie comes
  // from a response or from the cookies API.
  if (cookie.httpOnly && !wroteItOurselves(cookie) && !(await sawSetCookie(cookie))) {
    const settings = await getSettings();
    const key = slotKey(cookie);
    if (!(settings.shared || []).includes(key)) {
      await saveSettings({ shared: [...(settings.shared || []), key] });
    }
    scheduled.delete(keyOf(cookie));
    for (const v of await findVault(cookie)) await removeCookie(v);
    return;
  }

  // Set from a tab under the DevTools guard while we hold a locked value for
  // the same cookie: keep ours, drop the site's (likely anonymous) one. The
  // response observer may run a moment after this event, so wait briefly.
  if (guardedTabs().size) {
    const existing = await findVault(cookie);
    if (existing.length) {
      if (!guardWrite(cookie)) await new Promise((r) => setTimeout(r, 300));
      if (guardWrite(cookie)) {
        await removeCookie(cookie);
        return;
      }
    }
  }

  const settings = await getSettings();
  if (isEncrypted(cookie.value)) {
    // A v0.2 in-place value, or ciphertext someone planted. Only move ours.
    if (await decryptValue(cookie.name, cookie.value, cookieScope(cookie)) !== null) {
      await lockCookie(cookie, cookie.value);
    }
    return;
  }
  // The site replaced a cookie we hold locked. If that happens soon after
  // locking, it is a cookie the site rotates: stop locking it (see
  // isChromeLockable) and leave the new value in place.
  const vaults = await findVault(cookie);
  if (vaults.length) {
    const lockedAt = (await api.storage.session.get({ lockedAt: {} })).lockedAt[keyOf(cookie)];
    if (lockedAt && Date.now() - lockedAt < 10 * 60_000) {
      const volatile = [...new Set([...(settings.volatile || []), slotKey(cookie)])];
      await saveSettings({ volatile });
      for (const v of vaults) await removeCookie(v);
      return;
    }
  }
  if (shouldProtect(cookie, settings)) {
    scheduleLock(cookie); // replaces any older vault copy once the site is quiet
    return;
  }
  // A value we don't lock (e.g. emptied, or the site is excluded) replaces a
  // locked one: the old vault copy must go.
  for (const v of await findVault(cookie)) await removeCookie(v);
});

// ---- network side: react to Set-Cookie as early as possible ----
// When a response sets or deletes a cookie we hold in the vault, drop that
// cookie's rules right away so the old value stops being added, even before
// cookies.onChanged arrives. Deleting a cookie that only exists in the vault
// doesn't fire cookies.onChanged at all, so deletions are applied here.
// Cookies a site tried to set or delete from a tab under the DevTools guard.
// Such a tab sends no real values, so the site may think you are signed out
// and hand out a fresh anonymous cookie; that must not replace your real one.
const guardWrites = new Map(); // `${name}|${domain}` -> expiry time
const guardKey = (name, domain) => `${name}|${domain}`;
function guardWrite(cookie) {
  const k = guardKey(cookie.name, bareDomain(cookie.domain));
  const t = guardWrites.get(k);
  return t !== undefined && t > Date.now();
}

// ---- cookies set where CookieJar can't see ----
// Chrome hides other extensions' requests from CookieJar (webRequest and DNR
// both skip them). So when e.g. Bitwarden's background page calls its server,
// the cookies that server sets land in the jar, but if CookieJar locked them,
// no rule would ever put them back on Bitwarden's next request: Bitwarden
// would lose its cookie and stop loading. We record every Set-Cookie we do
// see; an HttpOnly cookie that appears without one came from somewhere else.
const seenSetCookies = new Map(); // name -> [{ host, at }]
const ownWrites = new Map(); // keyOf(cookie) -> when CookieJar wrote it back
const SEEN_FOR = 15_000;

function recordSetCookie(name, host) {
  const t = Date.now();
  const list = (seenSetCookies.get(name) || []).filter((e) => t - e.at < SEEN_FOR);
  list.push({ host, at: t });
  seenSetCookies.set(name, list);
  if (seenSetCookies.size > 2000) {
    for (const [n, l] of seenSetCookies) if (l.every((e) => t - e.at >= SEEN_FOR)) seenSetCookies.delete(n);
  }
}

function wroteItOurselves(cookie) {
  const k = keyOf(cookie);
  const t = ownWrites.get(k);
  if (t === undefined) return false;
  ownWrites.delete(k);
  return Date.now() - t < 10_000;
}

/**
 * True if a response CookieJar saw set this cookie. The response event and
 * cookies.onChanged arrive in either order, so wait up to 1.5 s for it.
 */
async function sawSetCookie(cookie) {
  const domain = bareDomain(cookie.domain);
  const seen = () => (seenSetCookies.get(cookie.name) || []).some((e) =>
    Date.now() - e.at < SEEN_FOR && (cookie.hostOnly ? e.host === domain : hostMatches(e.host, domain)));
  for (let i = 0; i < 15; i++) {
    if (seen()) return true;
    await new Promise((r) => setTimeout(r, 100));
  }
  return seen();
}

api.webRequest.onHeadersReceived.addListener(
  async (details) => {
    if (!details.responseHeaders) return;
    try {
      const host = new URL(details.url).hostname.toLowerCase();
      for (const h of details.responseHeaders) {
        if (h.name.toLowerCase() !== "set-cookie" || !h.value) continue;
        for (const line of h.value.split("\n")) {
          const c = parseSetCookie(line);
          if (c) recordSetCookie(c.name, host);
        }
      }
    } catch { /* ignore */ }
    const guarded = guardedTabs().has(details.tabId) && (await getSettings()).devtoolsGuard;
    if (guarded) {
      let host;
      try { host = new URL(details.url).hostname.toLowerCase(); } catch { return; }
      for (const h of details.responseHeaders) {
        if (h.name.toLowerCase() !== "set-cookie" || !h.value) continue;
        for (const line of h.value.split("\n")) {
          const c = parseSetCookie(line);
          if (c) guardWrites.set(guardKey(c.name, c.domain || host), Date.now() + 10_000);
        }
      }
      return; // keep the vault and its rules as they are
    }
    // Runs even when no rules exist yet: a lock may be in progress, and a
    // deletion must still remove its vault copy.
    let host;
    try { host = new URL(details.url).hostname.toLowerCase(); } catch { return; }
    for (const h of details.responseHeaders) {
      if (h.name.toLowerCase() !== "set-cookie" || !h.value) continue;
      for (const line of h.value.split("\n")) {
        const c = parseSetCookie(line);
        if (!c) continue;
        const domain = c.domain || host;
        // Only rules holding a *different* value: if cookies.onChanged was
        // faster and the rules already carry this value, keep them.
        const touches = (o) => o.name === c.name && o.value !== c.value &&
          (o.hostOnly ? !c.domain && o.domain === host : o.domain === domain);
        dropRules(touches);
        if (isDeletion(c)) {
          const path = setCookiePath(c, details.url);
          api.cookies.getAll({ name: vaultName(c.name), storeId: "0" }).then((list) => {
            for (const v of list) {
              const match = v.path === path && (c.domain
                ? !v.hostOnly && bareDomain(v.domain) === domain
                : v.hostOnly && bareDomain(v.domain) === host);
              if (match) removeCookie(v);
            }
          });
        } else {
          // If no cookies.onChanged follows (e.g. the browser rejected the
          // cookie), put the rules back.
          setTimeout(rebuildRules, 2000);
        }
      }
    }
  },
  { urls: ["https://*/*", "wss://*/*"] },
  ["responseHeaders", "extraHeaders"]
);

api.runtime.onInstalled.addListener(async () => {
  await purgeLegacy();
  await lockExisting();
});

// Service worker start (browser launch or wake-up): rules are memory-only,
// so make sure they exist before anything else. Then pick up cookies whose
// lock was still waiting for a quiet moment when the worker was stopped.
rebuildRules().then(async () => {
  const settings = await getSettings();
  for (const c of await api.cookies.getAll({ storeId: "0" })) {
    if (!isVaultName(c.name) && !isEncrypted(c.value) && shouldProtect(c, settings)) scheduleLock(c);
  }
});

handlePopupMessages({ afterChange: rebuildRules, lockExisting, unlockCookies });
watchDevtools(() => rebuildRules());
