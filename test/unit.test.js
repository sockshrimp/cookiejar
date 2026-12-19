import test from "node:test";
import assert from "node:assert/strict";
import {
  setKeyForTesting, encryptValue, decryptValue, isEncrypted, PREFIX,
} from "../src/crypto.js";
import {
  parseSetCookie, buildSetCookie, parseCookieHeader, buildCookieHeader, hostMatches, isExcluded,
  cookieScope, setCookieScope, requestScopes,
} from "../src/cookies.js";

const S = "s.example.com"; // scope: Secure, Domain=example.com

const newKey = () =>
  crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);

test("round trip", async () => {
  setKeyForTesting(await newKey());
  const v = await encryptValue("sid", "abc123==", S);
  assert.ok(isEncrypted(v));
  assert.match(v.slice(PREFIX.length), /^[A-Za-z0-9_-]+$/); // cookie-safe
  assert.equal(await decryptValue("sid", v, S), "abc123==");
});

test("same value encrypts differently each time", async () => {
  setKeyForTesting(await newKey());
  assert.notEqual(await encryptValue("a", "x", S), await encryptValue("a", "x", S));
});

test("stolen cookie does not decrypt in another browser", async () => {
  setKeyForTesting(await newKey());
  const v = await encryptValue("sid", "secret", S);
  setKeyForTesting(await newKey()); // attacker's browser
  assert.equal(await decryptValue("sid", v, S), null);
});

test("value cannot be moved to another cookie name", async () => {
  setKeyForTesting(await newKey());
  const v = await encryptValue("sid", "secret", S);
  assert.equal(await decryptValue("other", v, S), null);
});

test("tampering is detected", async () => {
  setKeyForTesting(await newKey());
  const v = await encryptValue("sid", "secret", S);
  const flipped = v.slice(0, -2) + (v.at(-2) === "A" ? "B" : "A") + v.at(-1);
  assert.equal(await decryptValue("sid", flipped, S), null);
  assert.equal(await decryptValue("sid", PREFIX + "short", S), null);
});

test("plain values pass through", async () => {
  assert.equal(await decryptValue("a", "plain", S), "plain");
});

test("parseSetCookie keeps attributes byte-for-byte", () => {
  const line = "sid=abc; Path=/; Secure; HttpOnly; SameSite=Lax; Expires=Wed, 21 Oct 2037 07:28:00 GMT";
  const c = parseSetCookie(line);
  assert.equal(c.name, "sid");
  assert.equal(c.value, "abc");
  assert.ok(c.httpOnly);
  assert.ok(!c.partitioned);
  assert.equal(buildSetCookie(c), line);
  assert.equal(parseSetCookie("theme=dark").httpOnly, false);
  assert.equal(parseSetCookie("a=b; Partitioned; HttpOnly").partitioned, true);
  assert.equal(parseSetCookie("novalue"), null);
});

test("cookie header round trip", () => {
  const h = "a=1; b=x=y; c=";
  assert.equal(buildCookieHeader(parseCookieHeader(h)), h);
});

test("domain matching", () => {
  assert.ok(hostMatches("example.com", ".example.com"));
  assert.ok(hostMatches("a.example.com", "example.com"));
  assert.ok(!hostMatches("badexample.com", "example.com"));
  assert.ok(isExcluded("mail.google.com", ["google.com"]));
});

test("value planted on another site does not decrypt there", async () => {
  setKeyForTesting(await newKey());
  const v = await encryptValue("sid", "secret", "s.bank.example");
  // attacker's site sets sid=<stolen value> and the browser sends it there
  assert.equal(await decryptValue("sid", v, requestScopes("https://evil.example/")), null);
  // a sibling site under the same suffix gets nothing either
  assert.equal(await decryptValue("sid", v, requestScopes("https://notbank.example/")), null);
  // the real site and its subdomains do
  assert.equal(await decryptValue("sid", v, requestScopes("https://bank.example/")), "secret");
  assert.equal(await decryptValue("sid", v, requestScopes("https://www.bank.example/x")), "secret");
});

test("host-only and Secure are part of the scope", async () => {
  setKeyForTesting(await newKey());
  const hostOnly = await encryptValue("sid", "x", "s=bank.example");
  assert.equal(await decryptValue("sid", hostOnly, requestScopes("https://www.bank.example/")), null);
  assert.equal(await decryptValue("sid", hostOnly, requestScopes("https://bank.example/")), "x");
  const secure = await encryptValue("sid", "y", "s.bank.example");
  assert.equal(await decryptValue("sid", secure, requestScopes("http://bank.example/")), null);
});

test("legacy cl1 values are recognised but never decrypted", async () => {
  assert.ok(isEncrypted("cl1.AAAA"));
  assert.equal(await decryptValue("sid", "cl1.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", S), null);
});

test("scopes from cookies API and Set-Cookie agree", () => {
  const api = { domain: ".Bank.example", hostOnly: false, secure: true };
  const sc = parseSetCookie("sid=1; Domain=bank.example; Secure; HttpOnly");
  assert.equal(cookieScope(api), "s.bank.example");
  assert.equal(setCookieScope(sc, "www.bank.example"), "s.bank.example");
  assert.equal(setCookieScope(parseSetCookie("sid=1; HttpOnly"), "www.bank.example"), "n=www.bank.example");
  assert.equal(cookieScope({ domain: "www.bank.example", hostOnly: true, secure: false }), "n=www.bank.example");
});

import { isDeletion, setCookiePath, cookieAttr } from "../src/cookies.js";

test("Set-Cookie deletion and path helpers", () => {
  const p = (l) => parseSetCookie(l);
  assert.ok(isDeletion(p("a=; Max-Age=0")));
  assert.ok(isDeletion(p("a=; Expires=Thu, 01 Jan 1970 00:00:00 GMT")));
  assert.ok(!isDeletion(p("a=b; Max-Age=60")));
  assert.ok(!isDeletion(p("a=b; Path=/")));
  assert.equal(setCookiePath(p("a=b; Path=/x"), "https://h/y/z"), "/x");
  assert.equal(setCookiePath(p("a=b"), "https://h/y/z"), "/y");
  assert.equal(setCookiePath(p("a=b"), "https://h/z"), "/");
  assert.equal(cookieAttr("; Path=/a; path=/b", "path"), "/b");
});

test("Chrome locks only long-lived login tokens", async () => {
  globalThis.chrome ??= { storage: { onChanged: { addListener() {} } }, runtime: {} };
  const { isChromeLockable } = await import("../src/common.js");
  const base = { secure: true, session: false, expirationDate: 2e9, domain: "x.com", name: "s", value: "a".repeat(20) };
  const st = { volatile: [] };
  assert.ok(isChromeLockable(base, st));
  assert.ok(!isChromeLockable({ ...base, session: true, expirationDate: undefined }, st));
  assert.ok(!isChromeLockable({ ...base, value: "yes" }, st));
  assert.ok(!isChromeLockable({ ...base, secure: false }, st));
  assert.ok(!isChromeLockable({ ...base, sameSite: "no_restriction" }, st));
  assert.ok(isChromeLockable({ ...base, sameSite: "lax" }, st));
  assert.ok(!isChromeLockable(base, { volatile: ["x.com|s"] }));
});

// ---- v0.4.2 review fixes ----
import { encryptedLength } from "../src/crypto.js";
import { cookieUrlRegex, cookieExcluded, pathMatches, cookieAppliesToHost } from "../src/cookies.js";

test("encryptedLength matches encryptValue's output", async () => {
  setKeyForTesting(await newKey());
  for (const n of [0, 1, 16, 100, 2900, 3500]) {
    assert.equal((await encryptValue("a", "x".repeat(n), S)).length, encryptedLength(n));
  }
});

test("rule regex: https and wss, any port, path boundary", () => {
  const sub = new RegExp(cookieUrlRegex("ex.com", "/admin", false));
  for (const u of ["https://ex.com/admin", "https://a.b.ex.com:8443/admin/x", "wss://ex.com/admin?x=1", "https://ex.com/admin#h"]) {
    assert.ok(sub.test(u), u);
  }
  for (const u of ["https://ex.com/administrator", "http://ex.com/admin", "ws://ex.com/admin",
    "https://evilex.com/admin", "https://ex.com.evil.net/admin", "https://ex.com:1@evil.net/admin"]) {
    assert.ok(!sub.test(u), u);
  }
  const exact = new RegExp(cookieUrlRegex("ex.com", "/", true));
  assert.ok(exact.test("https://ex.com:8123/"));
  assert.ok(exact.test("wss://ex.com/socket"));
  assert.ok(!exact.test("https://www.ex.com/"));
});

test("excluding a host also covers parent-domain cookies it receives", () => {
  const ex = ["www.example.com"];
  assert.ok(cookieExcluded({ domain: ".example.com", hostOnly: false }, ex)); // sent to www
  assert.ok(cookieExcluded({ domain: "www.example.com", hostOnly: true }, ex));
  assert.ok(cookieExcluded({ domain: "a.www.example.com", hostOnly: true }, ex));
  assert.ok(!cookieExcluded({ domain: "example.com", hostOnly: true }, ex)); // not sent to www
  assert.ok(!cookieExcluded({ domain: "mail.example.com", hostOnly: true }, ex));
  assert.ok(!cookieExcluded({ domain: ".other.com", hostOnly: false }, ex));
});

test("cookie host and path matching", () => {
  assert.ok(cookieAppliesToHost({ domain: ".ex.com", hostOnly: false }, "a.ex.com"));
  assert.ok(!cookieAppliesToHost({ domain: "ex.com", hostOnly: true }, "a.ex.com"));
  assert.ok(pathMatches("/admin", "/admin"));
  assert.ok(pathMatches("/admin/x", "/admin"));
  assert.ok(pathMatches("/admin/x", "/admin/"));
  assert.ok(!pathMatches("/administrator", "/admin"));
  assert.ok(pathMatches("/anything", "/"));
});
