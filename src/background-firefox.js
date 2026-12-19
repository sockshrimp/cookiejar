// Firefox backend.
//
// Firefox still lets extensions rewrite headers with blocking webRequest
// listeners (also under Manifest V3), so this backend is simple and tight:
//
//  * Incoming:  every HttpOnly Set-Cookie value is encrypted *before* the
//               browser stores it. The plaintext never reaches the cookie jar
//               or the cookies.sqlite file on disk.
//  * Outgoing:  every encrypted value in the Cookie header is decrypted just
//               before the request leaves, so the website sees the original.
import { encryptValue, decryptValue, isEncrypted } from "./crypto.js";
import {
  parseSetCookie, buildSetCookie, parseCookieHeader, buildCookieHeader, isExcluded, cookieExcluded,
  setCookieScope, requestScopes,
} from "./cookies.js";
import {
  api, getSettings, lockExisting, purgeLegacy, handlePopupMessages, watchDevtools, isGuarded,
  fitsEncrypted,
} from "./common.js";

const FILTER = { urls: ["<all_urls>"] };

// ---- incoming: encrypt HttpOnly cookies as they arrive ----
async function onHeadersReceived(details) {
  if (await isGuarded(details.tabId)) return guardResponse(details);
  const settings = await getSettings();
  if (!settings.enabled) return {};
  const host = new URL(details.url).hostname.toLowerCase();
  if (isExcluded(host, settings.excluded)) return {};

  let changed = false;
  for (const header of details.responseHeaders) {
    if (header.name.toLowerCase() !== "set-cookie" || !header.value) continue;
    // Firefox may join several Set-Cookie headers with "\n".
    const lines = header.value.split("\n");
    const out = [];
    for (const line of lines) {
      const c = parseSetCookie(line);
      // Domain= cookies set from www.example.com belong to example.com too;
      // too-big values would no longer fit once encrypted.
      if (c && c.httpOnly && !c.partitioned && c.value && !isEncrypted(c.value) &&
          !(c.domain && cookieExcluded({ domain: c.domain, hostOnly: false }, settings.excluded)) &&
          fitsEncrypted(c)) {
        c.value = await encryptValue(c.name, c.value, setCookieScope(c, host));
        out.push(buildSetCookie(c));
        changed = true;
      } else {
        out.push(line);
      }
    }
    header.value = out.join("\n");
  }
  return changed ? { responseHeaders: details.responseHeaders } : {};
}

// ---- outgoing: decrypt before the request is sent ----
// This always runs, even when protection is paused or a site is excluded,
// because cookies encrypted earlier still need decrypting.
//
// A value only decrypts with a scope this request's URL can legitimately
// carry (see requestScopes), so a stolen value planted as a cookie on another
// site is dropped instead of being decrypted for that site.
async function onBeforeSendHeaders(details) {
  const guarded = await isGuarded(details.tabId);
  let changed = false;
  let scopes = null;
  for (const header of details.requestHeaders) {
    if (header.name.toLowerCase() !== "cookie" || !/cl[12]\./.test(header.value)) continue;
    scopes ??= requestScopes(details.url);
    const pairs = parseCookieHeader(header.value);
    const out = [];
    for (const p of pairs) {
      if (isEncrypted(p.value) && guarded) {
        // DevTools guard: leave the real value out entirely, so the Network
        // panel never shows it. The site in this tab acts signed out.
        changed = true;
      } else if (isEncrypted(p.value)) {
        const plain = await decryptValue(p.name, p.value, scopes);
        changed = true;
        if (plain !== null) out.push({ name: p.name, value: plain });
        // else: not made by this browser for this site -> drop it
      } else {
        out.push(p);
      }
    }
    header.value = buildCookieHeader(out);
  }
  return changed ? { requestHeaders: details.requestHeaders } : {};
}

// DevTools guard, responses: the site saw no login cookie and may hand out a
// fresh anonymous one. Don't let it replace a cookie we hold locked.
async function guardResponse(details) {
  const locked = new Set(
    (await api.cookies.getAll({ url: details.url, firstPartyDomain: null }))
      .filter((c) => isEncrypted(c.value)).map((c) => c.name)
  );
  if (!locked.size) return {};
  let changed = false;
  details.responseHeaders = details.responseHeaders.filter((h) => {
    if (h.name.toLowerCase() !== "set-cookie" || !h.value) return true;
    const keep = h.value.split("\n").filter((line) => !locked.has(parseSetCookie(line)?.name));
    if (keep.length !== h.value.split("\n").length) changed = true;
    h.value = keep.join("\n");
    return keep.length > 0;
  });
  return changed ? { responseHeaders: details.responseHeaders } : {};
}

api.webRequest.onHeadersReceived.addListener(
  onHeadersReceived, FILTER, ["blocking", "responseHeaders"]
);
api.webRequest.onBeforeSendHeaders.addListener(
  onBeforeSendHeaders, FILTER, ["blocking", "requestHeaders"]
);

api.runtime.onInstalled.addListener(async () => {
  await purgeLegacy();
  await lockExisting();
});
handlePopupMessages();
watchDevtools(() => {});
