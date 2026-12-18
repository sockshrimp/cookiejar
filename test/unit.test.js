import test from "node:test";
import assert from "node:assert/strict";
import {
  setKeyForTesting, encryptValue, decryptValue, isEncrypted, PREFIX,
} from "../src/crypto.js";
import {
  parseSetCookie, buildSetCookie, parseCookieHeader, buildCookieHeader, hostMatches, isExcluded,
} from "../src/cookies.js";

const newKey = () =>
  crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);

test("round trip", async () => {
  setKeyForTesting(await newKey());
  const v = await encryptValue("sid", "abc123==");
  assert.ok(isEncrypted(v));
  assert.match(v.slice(PREFIX.length), /^[A-Za-z0-9_-]+$/); // cookie-safe
  assert.equal(await decryptValue("sid", v), "abc123==");
});

test("same value encrypts differently each time", async () => {
  setKeyForTesting(await newKey());
  assert.notEqual(await encryptValue("a", "x"), await encryptValue("a", "x"));
});

test("stolen cookie does not decrypt in another browser", async () => {
  setKeyForTesting(await newKey());
  const v = await encryptValue("sid", "secret");
  setKeyForTesting(await newKey()); // attacker's browser
  assert.equal(await decryptValue("sid", v), null);
});

test("value cannot be moved to another cookie name", async () => {
  setKeyForTesting(await newKey());
  const v = await encryptValue("sid", "secret");
  assert.equal(await decryptValue("other", v), null);
});

test("tampering is detected", async () => {
  setKeyForTesting(await newKey());
  const v = await encryptValue("sid", "secret");
  const flipped = v.slice(0, -2) + (v.at(-2) === "A" ? "B" : "A") + v.at(-1);
  assert.equal(await decryptValue("sid", flipped), null);
  assert.equal(await decryptValue("sid", PREFIX + "short"), null);
});

test("plain values pass through", async () => {
  assert.equal(await decryptValue("a", "plain"), "plain");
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
