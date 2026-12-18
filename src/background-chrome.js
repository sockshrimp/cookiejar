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
// mirrors SameSite: same-site requests get every cookie, cross-site
// top-level GET navigations get Lax/None cookies, and other cross-site
// requests get only SameSite=None cookies.
import { encryptValue, decryptValue, isEncrypted } from "./crypto.js";
import { bareDomain, hostMatches } from "./cookies.js";
import {
  api, getSettings, shouldProtect, setCookieValue, lockExisting, handlePopupMessages,
} from "./common.js";

const dnr = api.declarativeNetRequest;
const ALL_TYPES = [
  "main_frame", "sub_frame", "stylesheet", "script", "image", "font", "object",
  "xmlhttprequest", "ping", "csp_report", "media", "websocket", "webtransport",
  "webbundle", "other",
];

const CONTEXTS = [
  // name, dnr condition extras, which SameSite values are sent, priority bonus
  { name: "same", cond: { domainType: "firstParty" }, allow: () => true, bonus: 0 },
  {
    name: "cross-nav",
    cond: { domainType: "thirdParty", resourceTypes: ["main_frame"], requestMethods: ["get"] },
    allow: (ss) => ss !== "strict",
    bonus: 1,
  },
  { name: "cross", cond: { domainType: "thirdParty" }, allow: (ss) => ss === "no_restriction", bonus: 0 },
];

/** Cookies Chrome would attach to `url`, decrypted, in Chrome's own order. */
async function cookiesFor(url, storeId) {
  return api.cookies.getAll({ url, storeId });
}

function labelCount(host) {
  return host.split(".").length;
}

// Domains that currently hold an encrypted cookie (null = not computed yet).
let lockedCache = null;
function touchesLocked(domain) {
  if (!lockedCache) return true;
  const h = bareDomain(domain);
  return [...lockedCache].some((d) => hostMatches(h, d) || hostMatches(d, h));
}

/** Builds the full set of session rules from the current cookie jar. */
async function buildRules() {
  const store = "0"; // default (non-incognito) store
  const all = await api.cookies.getAll({ storeId: store });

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

  const rules = [];
  let id = 1;
  for (const [host, ownPaths] of hosts) {
    for (const exact of [true, false]) {
      // exact: requests to `host` itself; !exact: requests to its subdomains
      // that have no cookies of their own (only Domain= cookies apply there).
      const probeHost = exact ? host : `cookielock-probe.${host}`;
      const paths = exact ? ownPaths : allPaths;
      for (const path of paths) {
        const jar = await cookiesFor(`https://${probeHost}${path}`, store);
        if (!jar.some((c) => isEncrypted(c.value))) continue; // browser's header is already right
        const decrypted = [];
        for (const c of jar) {
          const v = isEncrypted(c.value) ? await decryptValue(c.name, c.value) : c.value;
          if (v !== null) decrypted.push({ ...c, value: v });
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
              urlFilter: exact ? `|https://${host}${path}` : `|https://*.${host}${path}`,
              requestDomains: [host],
              resourceTypes: ALL_TYPES,
              ...ctx.cond,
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
    const rules = await buildRules();
    const old = await dnr.getSessionRules();
    await dnr.updateSessionRules({
      removeRuleIds: old.map((r) => r.id),
      addRules: rules,
    });
  }).catch((e) => console.error("CookieLock: rule rebuild failed", e));
  return pending;
}

// ---- storage side: encrypt cookies as they land in the jar ----
api.cookies.onChanged.addListener(async ({ removed, cookie }) => {
  if (cookie.storeId !== "0") return;
  if (removed) {
    if (touchesLocked(cookie.domain)) rebuildRules();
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
  const locked = await encryptValue(cookie.name, cookie.value);
  await setCookieValue(cookie, locked); // fires onChanged again -> rebuild
});

api.runtime.onInstalled.addListener(async () => {
  await lockExisting();
  await rebuildRules();
});

// Service worker start (browser launch or wake-up): rules are memory-only,
// so make sure they exist before anything else.
rebuildRules();

handlePopupMessages(rebuildRules);
