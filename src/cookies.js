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
  return {
    name,
    value,
    attrs,
    httpOnly: attrNames.includes("httponly"),
    partitioned: attrNames.includes("partitioned"),
  };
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

/** True if this site is on the user's "don't touch" list. */
export function isExcluded(host, excluded) {
  return excluded.some((d) => hostMatches(host, d));
}
