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
//
// Fail open where CookieJar can see it is in the way: a locked cookie that
// should have gone out on a request but didn't (see "self-check" below) is
// put back in the jar for good.
import { encryptValue, decryptValue, isEncrypted } from "./crypto.js";
import {
  bareDomain, hostMatches, cookieScope, parseSetCookie, isDeletion, setCookiePath,
  cookieExcluded, cookieAppliesToHost, pathMatches, cookieUrlRegex, parseCookieHeader,
} from "./cookies.js";
import {
  api, getSettings, saveSettings, shouldProtect, setCookieValue, purgeLegacy, cookieUrl, slotKey,
  handlePopupMessages, isVaultName, realName, vaultName, vaultPath, isVaultPath, fromVault,
  watchDevtools, guardedTabs, isVaultPart, vaultPartName, splitVaultValue, MAX_VAULT_PARTS,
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

// Every rule is a regex rule (see cookieUrlRegex: one rule covers https and
// wss, any port, and a Domain= cookie's subdomains). Chrome caps both the
// number of session rules and of regex rules; going over made the whole
// update fail, which logged the user out of every site at once. Cookies
// past the cap are left unlocked instead.
const RULE_LIMIT = Math.min(
  dnr.MAX_NUMBER_OF_SESSION_RULES ?? 5000,
  dnr.MAX_NUMBER_OF_REGEX_RULES ?? 1000,
) - 10;

const keyOf = (c) => `${c.hostOnly ? "=" : "."}${bareDomain(c.domain)}|${c.path}|${c.name}`;

// Domains that currently hold a locked cookie (null = not computed yet).
let lockedCache = null;
// Earliest expiry (ms) among locked cookies.
let nextExpiry = Infinity;
// Cookies being moved into the vault right now (their original is still in
// the jar for a moment, but its rules must already exist).
const locking = new Set();
// Cookies being put back into the jar right now (their rules must go first).
const unlocking = new Set();
// rule id -> { condition, owners: [{ name (real cookie name), domain, hostOnly, path, sameSite, key, value }] }
let ruleDefs = new Map();
// When the rules last changed, and when they were first built by this worker.
let rulesChangedAt = 0;
let rulesReadyAt = 0;

const now = () => Date.now();
const live = (c) => c.session || !c.expirationDate || c.expirationDate * 1000 > now();

/** The header rule for a group of cookies that go out on the same requests. */
function makeRule(id, group) {
  return {
    id,
    priority: 1,
    action: {
      type: "modifyHeaders",
      requestHeaders: [{
        header: "cookie",
        operation: "append",
        value: group.owners.map((o) => `${o.name}=${o.value}`).join("; "),
      }],
    },
    condition: group.condition,
  };
}

/**
 * Builds the session rules. Locked cookies that are sent on exactly the same
 * requests (same host, path, host-only flag and context, which is the usual
 * case for a site's several login cookies) share one rule, so the rule cap
 * covers far more cookies than one rule per cookie did.
 */
async function buildRules() {
  const all = (await api.cookies.getAll({ storeId: "0" })).filter(live);
  nextExpiry = Infinity;
  const defs = new Map();

  const realKeys = new Set(all.filter((c) => !isVaultName(c.name) && !isVaultPart(c.name)).map(keyOf));
  const vault = all.filter((c) => isVaultName(c.name) && isEncrypted(c.value));
  lockedCache = new Set(vault.map((c) => bareDomain(c.domain)));
  if (!vault.length) return { rules: [], defs };

  // A host's "site" for topDomains: the broadest cookie domain it falls
  // under. Cookies can't be set on public suffixes, so this never widens to
  // e.g. "co.uk"; at worst it is narrower than the real site (sends less).
  const domains = [...new Set(all.map((c) => bareDomain(c.domain)))];
  const rootOf = (host) =>
    domains.filter((d) => hostMatches(host, d)).reduce((a, b) => (b.length < a.length ? b : a), host);

  // DevTools guard: tabs with DevTools open get no real values at all, so the
  // Network panel (and screenshots or screen shares of it) never shows them.
  const guard = (await getSettings()).devtoolsGuard ? [...guardedTabs()] : [];

  const groups = new Map(); // condition key -> { condition, owners }
  const overflow = [];
  for (const v of vault) {
    const real = fromVault(v);
    const name = real.name;
    const k = keyOf(real);
    if (unlocking.has(k)) continue;
    // The site has just set this cookie again and it is not vaulted yet: the
    // browser sends the new value itself, so don't add the old one.
    if (realKeys.has(k) && !locking.has(k)) continue;
    const value = await decryptValue(name, readVault(v, all), cookieScope(v));
    if (value === null) continue; // not ours / planted / corrupt / a part missing

    const host = bareDomain(v.domain);
    const path = real.path || "/";
    const ss = v.sameSite === "unspecified" ? "lax" : v.sameSite;
    const contexts = CONTEXTS.filter((ctx) => ctx.allow(ss));
    const regex = cookieUrlRegex(host, path, v.hostOnly);
    const gkey = (ctx) => `${ctx.name}|${regex}|${host}`;
    const fresh = contexts.filter((ctx) => !groups.has(gkey(ctx))).length;
    if (groups.size + fresh > RULE_LIMIT) {
      overflow.push(v);
      continue;
    }
    if (!v.session && v.expirationDate) nextExpiry = Math.min(nextExpiry, v.expirationDate * 1000);
    const owner = { name, domain: host, hostOnly: v.hostOnly, path, sameSite: ss, key: k, value };
    for (const ctx of contexts) {
      const g = gkey(ctx);
      if (!groups.has(g)) {
        groups.set(g, {
          owners: [],
          condition: {
            regexFilter: regex,
            isUrlFilterCaseSensitive: true,
            requestDomains: [host],
            resourceTypes: ALL_TYPES,
            ...ctx.cond,
            ...(ctx.sameSite ? { topDomains: [rootOf(host)] } : {}),
            ...(guard.length ? { excludedTabIds: guard } : {}),
          },
        });
      }
      groups.get(g).owners.push(owner);
    }
  }
  const rules = [];
  let id = 1;
  for (const group of groups.values()) {
    defs.set(id, group);
    rules.push(makeRule(id++, group));
  }
  return { rules, defs, overflow };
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
      const { rules, defs, overflow } = await buildRules();
      const old = await dnr.getSessionRules();
      await Promise.all([
        dnr.updateSessionRules({
          removeRuleIds: old.map((r) => r.id),
          addRules: rules,
        }),
        alongside(),
      ]);
      ruleDefs = defs;
      rulesChangedAt = Date.now();
      if (!rulesReadyAt) {
        rulesReadyAt = rulesChangedAt;
        firstRulesUp();
      }
      scheduleExpiry();
      // Over Chrome's rule cap: put those cookies back rather than lose them.
      // (Not awaited: unlocking queues another rebuild behind this one.)
      for (const v of overflow || []) unlockVault(v);
    } catch (e) {
      console.error("CookieJar: rule rebuild failed, removing all rules", e);
      await dropAllRules();
    }
  }
}

/**
 * Stops adding the cookies whose owner matches `pred`, right away. A rule
 * shared with other cookies is swapped for one without them in the same
 * update, so those keep going out. Returns how many cookies were dropped.
 */
async function dropRules(pred) {
  const hit = [...ruleDefs].filter(([, g]) => g.owners.some(pred));
  if (!hit.length) return 0;
  let n = 0;
  let id = Math.max(0, ...ruleDefs.keys()) + 1;
  const removeRuleIds = [];
  const addRules = [];
  for (const [oldId, g] of hit) {
    ruleDefs.delete(oldId);
    removeRuleIds.push(oldId);
    const rest = g.owners.filter((o) => !pred(o));
    n += g.owners.length - rest.length;
    if (rest.length) {
      const group = { ...g, owners: rest };
      ruleDefs.set(id, group);
      addRules.push(makeRule(id++, group));
    }
  }
  rulesChangedAt = Date.now();
  try {
    await dnr.updateSessionRules({ removeRuleIds, addRules });
  } catch (e) {
    console.error("CookieJar: could not remove rules", e);
  }
  return n;
}

async function dropAllRules() {
  try {
    const old = await dnr.getSessionRules();
    await dnr.updateSessionRules({ removeRuleIds: old.map((r) => r.id) });
    ruleDefs = new Map();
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
  return list.filter((v) => sameSlot(fromVault(v), cookie));
}

async function currentCookie(cookie) {
  return (await api.cookies.getAll({ name: cookie.name, storeId: cookie.storeId }))
    .find((c) => sameSlot(c, cookie));
}

function removeCookie(c) {
  return api.cookies.remove({ url: cookieUrl(c), name: c.name, storeId: c.storeId });
}

// ---- split vault copies (see splitVaultValue in common.js) ----
const partIndex = (c, name) => {
  const m = /^__cjp(\d+)__/.exec(c.name);
  return m && c.name.slice(m[0].length) === name ? Number(m[1]) : null;
};

/** Cookies near the vault copy `v` in the jar (its parts are among them). */
function jarNear(v) {
  return api.cookies.getAll({ domain: bareDomain(v.domain), storeId: v.storeId });
}

/** The whole ciphertext of vault copy `v`: its value plus parts 1, 2... from `jar`. */
function readVault(v, jar) {
  const name = realName(v.name);
  let value = v.value;
  for (let k = 1; k < MAX_VAULT_PARTS; k++) {
    const p = jar.find((c) => c.storeId === v.storeId && partIndex(c, name) === k && sameSlot(c, v));
    if (!p) break;
    value += p.value;
  }
  return value;
}

async function vaultValue(v) {
  return readVault(v, await jarNear(v));
}

/** Removes the parts of `name`'s vault copy in `slot` numbered `from` and up. */
async function removeParts(slot, name, from = 1) {
  for (const c of await jarNear(slot)) {
    const k = partIndex(c, name);
    if (k !== null && k >= from && sameSlot(c, slot)) await removeCookie(c);
  }
}

/** Removes a vault copy and its parts. */
async function removeVault(v) {
  await removeCookie(v);
  await removeParts(v, realName(v.name));
}

/**
 * Writes the vault copy of `cookie` holding `value` (ciphertext), split over
 * several cookies if it doesn't fit in one. Parts go first, so the moment the
 * main copy changes its parts are already there. Returns null if refused.
 */
async function writeVault(cookie, value) {
  const parts = splitVaultValue(cookie.name, value);
  if (!parts) return null;
  const base = { ...cookie, name: vaultName(cookie.name), path: vaultPath(cookie.path) };
  const set = (c, v) => setCookieValue(c, v).catch(() => null);
  for (let k = 1; k < parts.length; k++) {
    if (!(await set({ ...base, name: vaultPartName(cookie.name, k) }, parts[k]))) {
      await removeParts(base, cookie.name);
      return null;
    }
  }
  const written = await set(base, parts[0]);
  if (!written) {
    await removeParts(base, cookie.name);
    return null;
  }
  await removeParts(base, cookie.name, parts.length); // left over from a longer value
  return written;
}

// One lock or unlock at a time per cookie. Without this, the install/update
// pass (lockExisting) and the start-up pass (scheduleLock) could lock the same
// cookie at once; the slower one then found the original gone, took that for
// a sign-out and deleted the vault copy too, signing the user out. Both run
// together after every browser or extension update.
const busy = new Map(); // keyOf(cookie) -> promise
function exclusive(k, fn) {
  const run = (busy.get(k) || Promise.resolve()).catch(() => {}).then(fn);
  busy.set(k, run);
  run.catch(() => {}).finally(() => { if (busy.get(k) === run) busy.delete(k); });
  return run;
}

/** Moves a plaintext cookie into the vault. `ciphertext` if already encrypted. */
function lockCookie(cookie, ciphertext = null) {
  const k = keyOf(cookie);
  return exclusive(k, async () => {
    // Someone else may have got here first, or the site changed it meanwhile.
    const cur = await currentCookie(cookie);
    if (!cur || cur.value !== cookie.value) return false;
    if (ruleDefs.size + CONTEXTS.length > RULE_LIMIT) return false;
    const value = ciphertext ?? await encryptValue(cookie.name, cookie.value, cookieScope(cookie));
    // 1. vault copy, 2. rules that add the real value, 3. remove the original.
    // In between, requests carry the same value twice at most, never none.
    locking.add(k);
    api.storage.session.get({ lockedAt: {} }).then(({ lockedAt }) =>
      api.storage.session.set({ lockedAt: { ...lockedAt, [k]: Date.now() } }));
    try {
      const written = await writeVault(cookie, value);
      if (!written) {
        // Refused (e.g. too big): keep the original, and drop any older vault
        // copy so it can't come back once this cookie is gone.
        for (const v of await findVault(cookie)) await removeVault(v);
        return false;
      }
      // The site may have changed or deleted the cookie while we were busy
      // (e.g. signed out right away). Then this vault copy is already stale.
      const now = await currentCookie(cookie);
      if (!now || now.value !== cookie.value) {
        for (const v of await findVault(cookie)) await removeVault(v);
        return false;
      }
      await rebuildRulesWith(() => removeCookie(cookie));
      return true;
    } finally {
      locking.delete(k);
    }
  });
}

/** Puts a vaulted cookie's real value back into the jar and drops the vault. */
function unlockVault(v) {
  const real = fromVault(v);
  const k = keyOf(real);
  return exclusive(k, async () => {
    const plain = await decryptValue(real.name, await vaultValue(v), cookieScope(v));
    if (plain !== null) {
      // Take the rules down in the same moment the real cookie goes back, so
      // no request carries it twice (GitHub rejects that).
      ownWrites.set(k, Date.now());
      unlocking.add(k);
      try {
        await rebuildRulesWith(() => setCookieValue(real, plain));
      } finally {
        unlocking.delete(k);
      }
    }
    await removeVault(v);
  });
}

/** Moves vault copies made before 0.4.2 (at the real path) to the vault path. */
async function migrateVaults() {
  for (const v of await api.cookies.getAll({ storeId: "0" })) {
    if (!isVaultName(v.name) || isVaultPath(v.path)) continue;
    await exclusive(keyOf(fromVault(v)), async () => {
      const moved = await setCookieValue({ ...v, path: vaultPath(v.path) }, v.value).catch(() => null);
      if (moved) await removeCookie(v);
    });
  }
}

/** Locks every cookie that should be, and moves v0.2 in-place values to the vault. */
async function lockExisting() {
  const settings = await getSettings();
  await migrateVaults();
  // Paused: lock nothing new, and leave what is locked alone. (This also runs
  // after every browser update, which must not unlock everything.)
  if (!settings.enabled) {
    await rebuildRules();
    return 0;
  }
  let n = 0;
  for (const c of await api.cookies.getAll({ storeId: "0" })) {
    if (c.partitionKey) continue;
    if (isVaultName(c.name)) {
      // Locked by an older version but no longer something we lock (e.g. a
      // session-only cookie): put the real value back.
      const real = fromVault(c);
      const plain = await decryptValue(real.name, await vaultValue(c), cookieScope(c));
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
    // Also the parent domain's cookies that the excluded site receives.
    if (onlyHosts && !cookieExcluded(v, onlyHosts)) continue;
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
  // Partitioned (CHIPS) cookies are never locked, and one that shares a name
  // with a locked cookie must not knock the locked one out of the vault.
  if (cookie.storeId !== "0" || cookie.partitionKey) return;
  // Part of a split vault copy: written and removed together with the main
  // copy. One going missing breaks that copy, so rebuild to drop its rules.
  if (isVaultPart(cookie.name)) {
    if (removed) rebuildRules();
    return;
  }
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
  // CookieJar putting a value back (unlock, exclude, over the rule cap): the
  // caller handles the vault. Treating it as the site's doing used to mark
  // the cookie as "rotating", so it was never protected again.
  if (wroteItOurselves(cookie)) return;

  // Set by a request CookieJar can't see (another extension's, or the
  // browser's own): stop locking this cookie for good. Only HttpOnly cookies
  // matter here; page scripts can't set those, so every HttpOnly cookie comes
  // from a response or from the cookies API.
  if (cookie.httpOnly && !(await sawSetCookie(cookie))) {
    const settings = await getSettings();
    const key = slotKey(cookie);
    if (!(settings.shared || []).includes(key)) {
      await saveSettings({ shared: [...(settings.shared || []), key] });
    }
    scheduled.delete(keyOf(cookie));
    for (const v of await findVault(cookie)) await removeVault(v);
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
  const vaults = await findVault(cookie);
  if (vaults.length) {
    const v = vaults[0];
    const held = await decryptValue(cookie.name, await vaultValue(v), cookieScope(v));
    if (held === cookie.value) {
      // The same value again, with a new expiry: a "sliding" session that the
      // site renews as you use it. Not a rotation. The browser now sends it
      // itself, so stop adding our copy at once (else it goes out twice), and
      // lock it again, with its new expiry, once the site is quiet.
      rebuildRules();
      if (shouldProtect(cookie, settings)) scheduleLock(cookie);
      else for (const x of vaults) await removeVault(x);
      return;
    }
    // The site replaced a cookie we hold locked with a new value. Once is
    // normal (signing in again, switching accounts): lock the new one. Twice
    // within 10 minutes of locking means a cookie the site keeps rotating:
    // stop locking it (see isChromeLockable) and leave the new value in place.
    const k = keyOf(cookie);
    const { lockedAt, replacedAt } = await api.storage.session.get({ lockedAt: {}, replacedAt: {} });
    const recent = (t) => t && Date.now() - t < 10 * 60_000;
    if (recent(lockedAt[k])) {
      if (recent(replacedAt[k])) {
        const volatile = [...new Set([...(settings.volatile || []), slotKey(cookie)])];
        await saveSettings({ volatile });
        for (const x of vaults) await removeVault(x);
        return;
      }
      await api.storage.session.set({ replacedAt: { ...replacedAt, [k]: Date.now() } });
    }
  }
  if (shouldProtect(cookie, settings)) {
    scheduleLock(cookie); // replaces any older vault copy once the site is quiet
    return;
  }
  // A value we don't lock (e.g. emptied, or the site is excluded) replaces a
  // locked one: the old vault copy must go.
  for (const v of await findVault(cookie)) await removeVault(v);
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
// Matched by value too: a Set-Cookie for the same name from a tab a few
// seconds earlier (say, the user opened the extension's web vault) must not
// make a different value, issued to the extension, look like one we saw.
const seenSetCookies = new Map(); // name -> [{ host, value, at }]
const ownWrites = new Map(); // keyOf(cookie) -> when CookieJar wrote it back
const SEEN_FOR = 15_000;

function recordSetCookie(name, host, value) {
  const t = Date.now();
  const list = (seenSetCookies.get(name) || []).filter((e) => t - e.at < SEEN_FOR);
  list.push({ host, value, at: t });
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
  const unquote = (v) => v.replace(/^"(.*)"$/, "$1");
  const seen = () => (seenSetCookies.get(cookie.name) || []).some((e) =>
    Date.now() - e.at < SEEN_FOR && unquote(e.value) === unquote(cookie.value) &&
    (cookie.hostOnly ? e.host === domain : hostMatches(e.host, domain)));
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
          if (c) recordSetCookie(c.name, host, c.value);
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
        const dropped = dropRules(touches);
        if (isDeletion(c)) {
          const path = setCookiePath(c, details.url);
          api.cookies.getAll({ name: vaultName(c.name), storeId: "0" }).then((list) => {
            for (const v of list) {
              const match = fromVault(v).path === path && (c.domain
                ? !v.hostOnly && bareDomain(v.domain) === domain
                : v.hostOnly && bareDomain(v.domain) === host);
              if (match) removeVault(v);
            }
          });
        } else {
          // If no cookies.onChanged follows (e.g. the browser rejected the
          // cookie), put the rules back. Only when something was dropped:
          // rebuilding after every cookie any site sets was wasted work.
          dropped.then((n) => { if (n) setTimeout(rebuildRules, 2000); });
        }
      }
    }
  },
  { urls: ["https://*/*", "wss://*/*"] },
  ["responseHeaders", "extraHeaders"]
);

// ---- self-check: notice when a locked cookie didn't go out ----
// CookieJar's rules can only reproduce the cases it knows about. If a request
// carries the site's other SameSite cookies (so the browser treated it as
// same-site and credentialed) but not a locked cookie that applies to it just
// as much, the rules missed a case and the user would look signed out there.
// After two such misses, CookieJar puts that cookie back in the jar for good
// (like cookies other extensions need). The Cookie header seen here already
// includes what the rules added.
const misses = new Map(); // keyOf(cookie) -> count
const strictness = (ss) => (ss === "strict" ? 2 : ss === "no_restriction" ? 0 : 1);

function lockedFor(host, path) {
  const seen = new Map();
  for (const o of [...ruleDefs.values()].flatMap((g) => g.owners)) {
    if (!seen.has(o.key) && cookieAppliesToHost(o, host) && pathMatches(path, o.path)) seen.set(o.key, o);
  }
  return [...seen.values()];
}

async function releaseCookie(o) {
  const settings = await getSettings();
  const key = slotKey(o);
  if (!(settings.shared || []).includes(key)) await saveSettings({ shared: [...(settings.shared || []), key] });
  for (const v of await findVault({ ...o, storeId: "0" })) await unlockVault(v);
}

api.webRequest.onSendHeaders.addListener(async (d) => {
  // Only while the rules have been steady for a bit: right after a change, a
  // request may legitimately have gone out without them.
  if (!rulesReadyAt || d.timeStamp < rulesChangedAt + 3000) return;
  if (guardedTabs().has(d.tabId) && (await getSettings()).devtoolsGuard) return;
  // A cross-site form POST may carry fresh "Lax by default" cookies that
  // Chrome sends there for two minutes; nothing to compare against.
  if (d.method !== "GET" && (d.type === "main_frame" || d.type === "sub_frame")) return;
  let u;
  try { u = new URL(d.url); } catch { return; }
  const locked = lockedFor(u.hostname.toLowerCase(), u.pathname);
  if (!locked.length) return;
  const header = (d.requestHeaders || [])
    .filter((h) => h.name.toLowerCase() === "cookie").map((h) => h.value).join("; ");
  const sent = new Set(parseCookieHeader(header).map((p) => p.name));
  const missing = locked.filter((o) => !sent.has(o.name));
  if (!missing.length) return;
  const jar = await api.cookies.getAll({ url: d.url.replace(/^wss:/, "https:"), storeId: "0" });
  const witnesses = jar.filter((c) =>
    sent.has(c.name) && !isVaultName(c.name) && !c.partitionKey && strictness(c.sameSite) > 0);
  for (const o of missing) {
    if (!witnesses.some((w) => strictness(w.sameSite) >= strictness(o.sameSite))) continue;
    const n = (misses.get(o.key) || 0) + 1;
    misses.set(o.key, n);
    if (n >= 2) {
      misses.delete(o.key);
      console.warn("CookieJar: a locked cookie didn't reach", u.host, "- unlocking", o.name);
      releaseCookie(o);
    }
  }
}, { urls: ["https://*/*", "wss://*/*"] }, ["requestHeaders", "extraHeaders"]);

let extensionUpdated = false;
api.runtime.onInstalled.addListener(async ({ reason }) => {
  if (reason === "install" || reason === "update") extensionUpdated = true;
  await purgeLegacy();
  await lockExisting();
});

// ---- browser start ----
// Rules live in memory only, so after a browser restart they are rebuilt when
// this worker starts, and tabs restored at launch load before that: they came
// up signed out. Listening to onStartup gets the worker going as early as
// possible, and once the rules are up, tabs that already show a site with a
// locked cookie are reloaded once. Only when the rules were really gone (the
// browser started): not when the worker merely restarted (rules intact), nor
// after CookieJar itself was installed or updated (those tabs loaded fine
// before, and reloading them could lose what the user was typing).
let firstRulesUp;
const rulesUp = new Promise((r) => { firstRulesUp = r; });
api.runtime.onStartup.addListener(() => {});
const rulesWereGone = dnr.getSessionRules().then((r) => r.length === 0).catch(() => false);

async function reloadTabsLoadedTooEarly() {
  await rulesUp;
  await new Promise((r) => setTimeout(r, 1000)); // let onInstalled arrive first
  if (!(await rulesWereGone) || extensionUpdated) return;
  for (const tab of await api.tabs.query({})) {
    if (!tab.url || tab.discarded || tab.status === "unloaded") continue;
    let u;
    try { u = new URL(tab.url); } catch { continue; }
    if (u.protocol !== "https:" || !lockedFor(u.hostname.toLowerCase(), u.pathname).length) continue;
    api.tabs.reload(tab.id).catch(() => {});
  }
}
reloadTabsLoadedTooEarly();

// Service worker start (browser launch or wake-up): rules are memory-only,
// so make sure they exist before anything else. Then pick up cookies whose
// lock was still waiting for a quiet moment when the worker was stopped.
migrateVaults().catch(() => {}).then(rebuildRules).then(async () => {
  const settings = await getSettings();
  for (const c of await api.cookies.getAll({ storeId: "0" })) {
    if (!isVaultName(c.name) && !isEncrypted(c.value) && shouldProtect(c, settings)) scheduleLock(c);
  }
});

handlePopupMessages({ afterChange: rebuildRules, lockExisting, unlockCookies });
watchDevtools(() => rebuildRules());
