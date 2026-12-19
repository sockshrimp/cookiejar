// Small, dependency-free helpers for Set-Cookie and Cookie headers.

/**
 * Splits a Set-Cookie line into { name, value, attrs, httpOnly, partitioned }.
 * `attrs` is the untouched remainder (starting with ";" or empty) so the
 * header can be rebuilt byte-for-byte except for the value.
 * Returns null for lines we do not understand (they are passed through).
 */
export function parseSetCookie(line) {
  const semi = line.indexOf(";");
  const pair = semi === -1 ? line : line.slice(0, semi);
  const attrs = semi === -1 ? "" : line.slice(semi);
  const eq = pair.indexOf("=");
  if (eq <= 0) return null; // nameless cookies are left alone
  const name = pair.slice(0, eq).trim();
  const value = pair.slice(eq + 1).trim();
  const attrNames = attrs
    .split(";")
    .map((a) => a.split("=")[0].trim().toLowerCase())
    .filter(Boolean);
  // Domain= : the last one wins (RFC 6265 5.3); a leading dot is ignored.
  let domain = null;
  for (const a of attrs.split(";")) {
    const i = a.indexOf("=");
    if (i !== -1 && a.slice(0, i).trim().toLowerCase() === "domain") {
      const d = bareDomain(a.slice(i + 1).trim().toLowerCase());
      domain = d || null;
    }
  }
  return {
    name,
    value,
    attrs,
    domain,
    secure: attrNames.includes("secure"),
    httpOnly: attrNames.includes("httponly"),
    partitioned: attrNames.includes("partitioned"),
  };
}

/** Value of attribute `name` in a Set-Cookie attrs string (last one wins). */
export function cookieAttr(attrs, name) {
  let out = null;
  for (const a of attrs.split(";")) {
    const i = a.indexOf("=");
    const key = (i === -1 ? a : a.slice(0, i)).trim().toLowerCase();
    if (key === name) out = i === -1 ? "" : a.slice(i + 1).trim();
  }
  return out;
}

/** True if a parsed Set-Cookie deletes the cookie (expired or Max-Age<=0). */
export function isDeletion(parsed, now = Date.now()) {
  const maxAge = cookieAttr(parsed.attrs, "max-age");
  if (maxAge !== null && /^-?\d+$/.test(maxAge)) return Number(maxAge) <= 0;
  const expires = cookieAttr(parsed.attrs, "expires");
  if (expires !== null) {
    const t = Date.parse(expires);
    if (!Number.isNaN(t)) return t <= now;
  }
  return false;
}

/** Cookie path for a Set-Cookie received for `url` (RFC 6265 5.1.4 / 5.2.4). */
export function setCookiePath(parsed, url) {
  const p = cookieAttr(parsed.attrs, "path");
  if (p && p.startsWith("/")) return p;
  const path = new URL(url).pathname;
  const i = path.lastIndexOf("/");
  return i <= 0 ? "/" : path.slice(0, i);
}

export function buildSetCookie({ name, value, attrs }) {
  return `${name}=${value}${attrs}`;
}

/** "a=1; b=2" -> [{name:"a", value:"1"}, ...] (order and duplicates kept). */
export function parseCookieHeader(header) {
  if (!header) return [];
  return header
    .split(";")
    .map((part) => part.trim())
    .filter(Boolean)
    .map((part) => {
      const eq = part.indexOf("=");
      return eq === -1
        ? { name: "", value: part }
        : { name: part.slice(0, eq), value: part.slice(eq + 1) };
    });
}

export function buildCookieHeader(pairs) {
  return pairs.map((p) => (p.name ? `${p.name}=${p.value}` : p.value)).join("; ");
}

/** Strips one leading dot: ".example.com" -> "example.com". */
export function bareDomain(domain) {
  return domain.startsWith(".") ? domain.slice(1) : domain;
}

/** True if `host` is `domain` or a subdomain of it. */
export function hostMatches(host, domain) {
  const d = bareDomain(domain).toLowerCase();
  const h = host.toLowerCase();
  return h === d || h.endsWith("." + d);
}

/**
 * The scope an encrypted value is bound to: Secure flag, host-only ("=") or
 * Domain= cookie ("."), and the lower-cased domain. E.g. "s.example.com" for
 * `Domain=example.com; Secure`, "n=www.example.com" for a plain host-only one.
 */
export function makeScope({ secure, hostOnly, domain }) {
  return `${secure ? "s" : "n"}${hostOnly ? "=" : "."}${bareDomain(domain).toLowerCase()}`;
}

/** Scope of a cookie object from the cookies API. */
export function cookieScope(cookie) {
  return makeScope(cookie);
}

/** Scope of a Set-Cookie line received from `host`. */
export function setCookieScope(parsed, host) {
  return parsed.domain
    ? makeScope({ secure: parsed.secure, hostOnly: false, domain: parsed.domain })
    : makeScope({ secure: parsed.secure, hostOnly: true, domain: host });
}

/**
 * Every scope a cookie sent to `url` can legitimately have: host-only for
 * this exact host, or Domain= for this host or any parent domain. Secure
 * cookies only count on https, so a value planted over plain http can never
 * unlock a Secure cookie's ciphertext.
 */
export function requestScopes(url) {
  const u = new URL(url);
  const host = u.hostname.toLowerCase().replace(/\.$/, "");
  const flags = u.protocol === "https:" || u.protocol === "wss:" ? ["s", "n"] : ["n"];
  const out = [];
  for (const f of flags) {
    out.push(`${f}=${host}`);
    const labels = host.split(".");
    for (let i = 0; i < labels.length; i++) out.push(`${f}.${labels.slice(i).join(".")}`);
  }
  return out;
}

/** True if this site is on the user's "don't touch" list. */
export function isExcluded(host, excluded) {
  return excluded.some((d) => hostMatches(host, d));
}

/** True if a cookie (from the cookies API) is sent to `host`. */
export function cookieAppliesToHost(cookie, host) {
  const d = bareDomain(cookie.domain).toLowerCase();
  return cookie.hostOnly ? host.toLowerCase() === d : hostMatches(host, d);
}

/** RFC 6265 5.1.4 path-match. */
export function pathMatches(requestPath, cookiePath) {
  if (requestPath === cookiePath) return true;
  if (!requestPath.startsWith(cookiePath)) return false;
  return cookiePath.endsWith("/") || requestPath[cookiePath.length] === "/";
}

/**
 * True if the user turned CookieJar off for a site this cookie belongs to.
 * The popup excludes the host of the open tab (say www.example.com), but the
 * login cookie that tab gets is often set for the parent (Domain=example.com),
 * so a cookie counts as excluded if it is sent to an excluded host, as well as
 * if it lives on one.
 */
export function cookieExcluded(cookie, excluded) {
  const d = bareDomain(cookie.domain);
  return excluded.some((h) => hostMatches(d, h) || cookieAppliesToHost(cookie, h));
}

const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\/]/g, "\\$&");

/**
 * declarativeNetRequest regexFilter for the requests a cookie is sent on:
 * https and wss (WebSockets carry cookies too), on any port (cookies ignore
 * ports, so a site on :8443 gets them like one on :443), for `host` or, for
 * Domain= cookies, also its subdomains, and under `path` on a "/" boundary
 * ("/admin" must not match "/administrator").
 */
export function cookieUrlRegex(host, path, hostOnly) {
  const h = hostOnly ? escapeRe(host) : `(?:[^/?#@:]+\\.)?${escapeRe(host)}`;
  const p = path || "/";
  const tail = p.endsWith("/") ? escapeRe(p) : `${escapeRe(p)}(?:[/?#]|$)`;
  return `^(?:https|wss)://${h}(?::[0-9]+)?${tail}`;
}
