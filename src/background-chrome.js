// Chrome / Edge / Brave backend (Manifest V3).
//
// Chrome MV3 does not let normal extensions rewrite headers on the fly
// (blocking webRequest is reserved for enterprise-installed extensions).
// So this backend works in two halves:
//
//  1. Storage side: when a Secure+HttpOnly cookie lands in the cookie jar,
//     chrome.cookies.onChanged fires and we immediately overwrite it with
//     the encrypted value. Chrome flushes the jar to disk on a timer
//     (roughly every 30 s), so in practice the plaintext rarely hits disk.
//
//  2. Network side: we keep in-memory declarativeNetRequest *session* rules
//     that set the Cookie header to the decrypted values for each site.
//     Session rules are never written to disk and vanish when the browser
//     closes; they are rebuilt from the encrypted jar on every start.
//
// Rules are built per (host, cookie path, request context). Request context
// mirrors SameSite, and errs towards sending *less*:
//  * same-site requests whose top-level page is on the same site get every
//    cookie (topDomains also covers the site being framed by another site,
//    where Chrome itself would treat the requests as cross-site);
//  * cross-site top-level navigations get Lax/None cookies for GET and None
//    cookies for other methods (navigations always carry credentials);
//  * every other cross-site request gets no rule at all. DNR cannot see a
//    request's credentials mode or the user's third-party-cookie setting, so
//    a rule here would attach cookies to `fetch(url)` / `credentials: "omit"`
//    requests that Chrome sends without cookies. Instead Chrome's own header
//    is left as it is, which carries only the useless encrypted values.
//
// Fail closed: if the rules cannot be rebuilt, they are all removed. The user
// may then look logged out, but no stale or wrong cookie is ever sent.
import { encryptValue, decryptValue, isEncrypted } from "./crypto.js";
import { bareDomain, hostMatches, cookieScope } from "./cookies.js";
import {
  api, getSettings, shouldProtect, setCookieValue, lockExisting, purgeLegacy,
  handlePopupMessages,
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
  {
    name: "cross-nav-other",
    cond: { domainType: "thirdParty", resourceTypes: ["main_frame"], excludedRequestMethods: ["get"] },
    allow: (ss) => ss === "no_restriction",
    bonus: 0,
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

/** Cookies Chrome would attach to `url`, decrypted, in Chrome's own order. */
async function cookiesFor(url, storeId) {
  return api.cookies.getAll({ url, storeId });
}

function labelCount(host) {
  return host.split(".").length;
}

// Domains that currently hold an encrypted cookie (null = not computed yet).
let lockedCache = null;
// Earliest expiry (ms) among cookies the rules depend on.
let nextExpiry = Infinity;
function touchesLocked(domain) {
  if (!lockedCache) return true;
  const h = bareDomain(domain);
  return [...lockedCache].some((d) => hostMatches(h, d) || hostMatches(d, h));
}

/** Builds the full set of session rules from the current cookie jar. */
async function buildRules() {
  const store = "0"; // default (non-incognito) store
  const now = Date.now();
  const live = (c) => c.session || !c.expirationDate || c.expirationDate * 1000 > now;
  const all = (await api.cookies.getAll({ storeId: store })).filter(live);
  nextExpiry = Infinity;

  const lockedDomains = new Set(
    all.filter((c) => isEncrypted(c.value)).map((c) => bareDomain(c.domain))
  );
  lockedCache = lockedDomains;
  if (lockedDomains.size === 0) return [];

  // Every cookie host that shares a domain tree with a locked cookie needs
  // a rule, otherwise a broader rule could override its own cookies.
  const hosts = new Map(); // host -> Set(paths)
  for (const c of all) {
    const h = bareDomain(c.domain);
    const related = [...lockedDomains].some((d) => hostMatches(h, d) || hostMatches(d, h));
    if (!related) continue;
    if (!hosts.has(h)) hosts.set(h, new Set(["/"]));
    hosts.get(h).add(c.path || "/");
  }
  // Paths must be known for every related host so specific paths win.
  const allPaths = new Set([...hosts.values()].flatMap((s) => [...s]));
  // A host's "site" for topDomains: the broadest related cookie domain it
  // falls under. Cookies can't be set on public suffixes, so this never
  // widens to e.g. "co.uk"; at worst it is narrower than the real site.
  const rootOf = (host) =>
    [...hosts.keys()]
      .filter((d) => hostMatches(host, d))
      .reduce((a, b) => (b.length < a.length ? b : a), host);

  const rules = [];
  let id = 1;
  for (const [host, ownPaths] of hosts) {
    for (const exact of [true, false]) {
      // exact: requests to `host` itself; !exact: requests to its subdomains
      // that have no cookies of their own (only Domain= cookies apply there).
      const probeHost = exact ? host : `cookielock-probe.${host}`;
      const paths = exact ? ownPaths : allPaths;
      for (const path of paths) {
        const jar = (await cookiesFor(`https://${probeHost}${path}`, store)).filter(live);
        if (!jar.some((c) => isEncrypted(c.value))) continue; // browser's header is already right
        const decrypted = [];
        for (const c of jar) {
          // Decrypt with the cookie's own scope: a stolen value planted on
          // another site (or under another name) does not decrypt there.
          const v = isEncrypted(c.value)
            ? await decryptValue(c.name, c.value, cookieScope(c))
            : c.value;
          if (v === null) continue;
          decrypted.push({ ...c, value: v });
          if (!c.session && c.expirationDate) {
            nextExpiry = Math.min(nextExpiry, c.expirationDate * 1000);
          }
        }
        for (const ctx of CONTEXTS) {
          const sent = decrypted.filter((c) =>
            ctx.allow(c.sameSite === "unspecified" ? "lax" : c.sameSite)
          );
          const header = sent.map((c) => `${c.name}=${c.value}`).join("; ");
          const requestHeaders = header
            ? [{ header: "cookie", operation: "set", value: header }]
            : [{ header: "cookie", operation: "remove" }];
          const priority =
            labelCount(host) * 10000 + (exact ? 5000 : 0) + Math.min(path.length, 999) * 2 + ctx.bonus;
          rules.push({
            id: id++,
            priority,
            action: { type: "modifyHeaders", requestHeaders },
            condition: {
              ...urlCondition(host, path, exact),
              requestDomains: [host],
              resourceTypes: ALL_TYPES,
              ...ctx.cond,
              ...(ctx.sameSite ? { topDomains: [rootOf(host)] } : {}),
            },
          });
        }
      }
    }
  }
  return rules;
}

// Serialise rebuilds so overlapping cookie events can't interleave.
let chain = Promise.resolve();
let pending = null;
function rebuildRules() {
  if (pending) return pending;
  pending = chain = chain.then(async () => {
    pending = null;
    try {
      const rules = await buildRules();
      const old = await dnr.getSessionRules();
      await dnr.updateSessionRules({
        removeRuleIds: old.map((r) => r.id),
        addRules: rules,
      });
      scheduleExpiry();
    } catch (e) {
      console.error("CookieLock: rule rebuild failed, removing all rules", e);
      await dropRules(() => true);
    }
  });
  return pending;
}

/** Removes session rules matching `pred` right away (no rebuild). */
async function dropRules(pred) {
  try {
    const old = await dnr.getSessionRules();
    const ids = old.filter(pred).map((r) => r.id);
    if (ids.length) await dnr.updateSessionRules({ removeRuleIds: ids });
  } catch (e) {
    console.error("CookieLock: could not remove rules", e);
  }
}

// Cookies that expire must stop being sent. Chrome does not always report
// expiry through cookies.onChanged, so rebuild when the next one is due.
// A timer covers the near term while the worker is awake; an alarm (30 s
// minimum) covers the rest.
const EXPIRY_ALARM = "cookielock-expiry";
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

// ---- storage side: encrypt cookies as they land in the jar ----
api.cookies.onChanged.addListener(async ({ removed, cookie }) => {
  if (cookie.storeId !== "0") return;
  if (removed) {
    if (isEncrypted(cookie.value)) {
      // A locked cookie was deleted (logout) or replaced (session rotation).
      // Stop sending its old value at once, before the slower full rebuild:
      // drop every rule for a host this cookie could have been sent to.
      const d = bareDomain(cookie.domain);
      await dropRules((r) => (r.condition.requestDomains || []).some(
        (h) => h === d || (!cookie.hostOnly && hostMatches(h, d))));
      rebuildRules();
    } else if (touchesLocked(cookie.domain)) {
      rebuildRules();
    }
    return;
  }
  if (isEncrypted(cookie.value)) {
    rebuildRules();
    return;
  }
  const settings = await getSettings();
  if (!shouldProtect(cookie, settings)) {
    // A plain cookie next to locked ones changes what the rules must send.
    if (touchesLocked(cookie.domain)) rebuildRules();
    return;
  }
  const locked = await encryptValue(cookie.name, cookie.value, cookieScope(cookie));
  await setCookieValue(cookie, locked); // fires onChanged again -> rebuild
});

api.runtime.onInstalled.addListener(async () => {
  await purgeLegacy();
  await lockExisting();
  await rebuildRules();
});

// Service worker start (browser launch or wake-up): rules are memory-only,
// so make sure they exist before anything else.
rebuildRules();

handlePopupMessages(rebuildRules);
