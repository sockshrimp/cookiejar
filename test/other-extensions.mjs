// End-to-end test: CookieJar must not break other extensions (Bitwarden etc.)
// that talk to their own server with cookies.
//   npm i --no-save puppeteer-core
//   CHROME_PATH=/path/to/chrome npm run build && npm run test:extensions
//
// Chrome hides other extensions' requests from CookieJar, so its rules can't
// add a locked cookie back to them. A cookie such an extension's server sets
// must therefore stay in the jar as it is.
import https from "node:https";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import assert from "node:assert/strict";
import puppeteer from "puppeteer-core";

const CHROME = process.env.CHROME_PATH || "google-chrome";
const EXT = resolve("dist/chrome");
const OTHER = resolve("test/fixtures/other-extension");
const PORT = Number(process.env.PORT || 443);
const LOCK_WAIT = 6500; // CookieJar locks after 5 s of site quiet

const dir = mkdtempSync(join(tmpdir(), "cj-"));
execFileSync("openssl", [
  "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=bw.test",
  "-keyout", join(dir, "k.pem"), "-out", join(dir, "c.pem"),
], { stdio: "ignore" });

// "Vault server": hands out a long-lived HttpOnly cookie (think load-balancer
// affinity or an anti-forgery token) and refuses requests that lack it once
// it has been issued, like a stuck "loading" screen.
let issued = 0;
const server = https.createServer(
  { key: readFileSync(join(dir, "k.pem")), cert: readFileSync(join(dir, "c.pem")) },
  (req, res) => {
    const url = new URL(req.url, `https://${req.headers.host}`);
    const has = /(?:^|; )affinity=AFF-[a-z0-9]{20}/.test(req.headers.cookie || "");
    if (url.pathname === "/config") {
      if (!has) {
        res.setHeader("Set-Cookie",
          `affinity=AFF-${String(++issued).padStart(20, "0")}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=86400`);
      }
      return res.end(has ? "OK" : "NEW");
    }
    if (url.pathname === "/sync") return res.end(has ? "SYNCED" : "MISSING COOKIE");
    if (url.pathname === "/login") {
      // A site visited in a tab, to make sure CookieJar still locks those.
      res.setHeader("Set-Cookie",
        `sid=SESSION-${"x".repeat(30)}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=3600`);
      return res.end("logged in");
    }
    res.end(req.headers.cookie || "");
  }
);
await new Promise((r) => server.listen(PORT, r));

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let failed = false;
const check = (label, fn) => {
  try { fn(); console.log("PASS", label); } catch (e) { failed = true; console.log("FAIL", label, "\n ", e.message); }
};

const browser = await puppeteer.launch({
  executablePath: CHROME,
  headless: true,
  pipe: true,
  enableExtensions: [EXT, OTHER],
  userDataDir: mkdtempSync(join(tmpdir(), "cj-profile-")),
  args: ["--no-sandbox", "--ignore-certificate-errors", "--no-proxy-server", "--host-resolver-rules=MAP * 127.0.0.1"],
});
console.log("browser:", await browser.version());
try {
  await sleep(1500);
  const otherTarget = await browser.waitForTarget(
    (t) => t.type() === "service_worker" && t.url().endsWith("/sw.js") && !t.url().includes("background-chrome"));
  const other = await otherTarget.worker();
  const call = (path) => other.evaluate((u) => globalThis.api(u), `https://bw.test${path}`);

  console.log("config #1:", await call("/config"));
  console.log("config #2:", await call("/config"));
  await sleep(LOCK_WAIT); // CookieJar would lock it now
  const sync = await call("/sync");
  console.log("sync after lock wait:", sync);
  check("other extension's request still carries its cookie", () => assert.equal(sync, "SYNCED"));
  const again = await call("/config");
  check("server didn't have to issue a new cookie", () => assert.equal(again, "OK"));
  const issuedFirst = issued;
  check("server issued the cookie once", () => assert.equal(issuedFirst, 1));

  const page = await browser.newPage();
  const cdp = await page.createCDPSession();
  let { cookies } = await cdp.send("Storage.getCookies");
  check("its cookie stays as it is in the jar", () => {
    assert.ok(!cookies.some((c) => c.name === "__cj__affinity"));
    assert.match(cookies.find((c) => c.name === "affinity")?.value ?? "", /^AFF-/);
  });

  // The user visits the same server in a tab: still left alone, since the
  // extension needs it.
  await page.goto("https://bw.test/config");
  await sleep(LOCK_WAIT);
  ({ cookies } = await cdp.send("Storage.getCookies"));
  check("cookie still unlocked after a tab visit", () =>
    assert.ok(!cookies.some((c) => c.name === "__cj__affinity")));
  const sync2 = await call("/sync");
  check("other extension still synced after a tab visit", () => assert.equal(sync2, "SYNCED"));

  // Cookie first set in a tab (so CookieJar locked it), then needed by the
  // extension: once its server hands the extension a new one, CookieJar
  // lets go of it for good.
  await page.goto("https://bw2.test/config");
  await sleep(LOCK_WAIT);
  ({ cookies } = await cdp.send("Storage.getCookies"));
  check("cookie set in a tab is locked at first",
    () => assert.ok(cookies.some((c) => c.name === "__cj__affinity" && c.domain === "bw2.test")));
  const call2 = (path) => other.evaluate((u) => globalThis.api(u), `https://bw2.test${path}`);
  console.log("bw2 config from the extension:", await call2("/config"));
  await sleep(LOCK_WAIT);
  const sync3 = await call2("/sync");
  check("extension keeps the cookie its server re-issued", () => assert.equal(sync3, "SYNCED"));
  ({ cookies } = await cdp.send("Storage.getCookies"));
  check("old locked copy is gone",
    () => assert.ok(!cookies.some((c) => c.name === "__cj__affinity" && c.domain === "bw2.test")));
  await page.goto("https://bw2.test/sync");
  const tabSync = await page.evaluate(() => document.body.innerText);
  check("the site in a tab still works too", () => assert.equal(tabSync, "SYNCED"));

  // Ordinary sign-ins in tabs are still protected.
  await page.goto("https://site.test/login");
  await sleep(LOCK_WAIT);
  ({ cookies } = await cdp.send("Storage.getCookies"));
  check("a tab sign-in is still locked", () =>
    assert.match(cookies.find((c) => c.name === "__cj__sid")?.value ?? "", /^cl2\./));
  await page.goto("https://site.test/echo");
  const seen = await page.evaluate(() => document.body.innerText);
  check("and the site still receives it", () => assert.match(seen, /sid=SESSION-/));
} finally {
  await browser.close();
  server.close();
}
process.exit(failed ? 1 : 0);
