// End-to-end test of the DevTools guard (screen sharing / screenshots).
//   npm i --no-save puppeteer-core && npm run build
//   CHROME_PATH=/path/to/chrome xvfb-run -a node test/devtools-guard.mjs
// Needs a display (DevTools only opens in a headed browser) and port 443.
//
// 1. Sign in with DevTools closed.
// 2. Reopen the browser with DevTools open on every tab and record exactly
//    what DevTools' Network panel receives (the same CDP events it uses).
//    No real cookie value may appear there, and the site, which then thinks
//    the visitor is signed out and hands out a new anonymous session, must
//    not overwrite the real one.
// 3. Reopen without DevTools: still signed in.
import https from "node:https";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import assert from "node:assert/strict";
import puppeteer from "puppeteer-core";

const CHROME = process.env.CHROME_PATH || "google-chrome";
const EXT = resolve("dist/chrome");
const SECRET = "SECRET-SESSION-123";

const dir = mkdtempSync(join(tmpdir(), "cj-"));
execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
  "-subj", "/CN=site.test", "-keyout", join(dir, "k.pem"), "-out", join(dir, "c.pem")], { stdio: "ignore" });
const received = [];
const server = https.createServer(
  { key: readFileSync(join(dir, "k.pem")), cert: readFileSync(join(dir, "c.pem")) },
  (req, res) => {
    received.push(req.headers.cookie || "");
    const has = (req.headers.cookie || "").includes(`sess=${SECRET}`);
    if (req.url === "/login") {
      res.setHeader("Set-Cookie", `sess=${SECRET}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=3600`);
    } else if (!/(^|; )sess=/.test(req.headers.cookie || "")) {
      // Like many sites: no session cookie -> hand out an anonymous one.
      res.setHeader("Set-Cookie", "sess=anonymous; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=3600");
    }
    res.setHeader("content-type", "text/plain");
    res.end(has ? "SIGNED IN" : "SIGNED OUT");
  });
await new Promise((r) => server.listen(443, r));

const profile = mkdtempSync(join(tmpdir(), "cj-profile-"));
const launch = (devtools) => puppeteer.launch({
  executablePath: CHROME, headless: false, devtools, pipe: true,
  enableExtensions: [EXT], userDataDir: profile,
  args: ["--no-sandbox", "--ignore-certificate-errors", "--no-proxy-server",
    "--host-resolver-rules=MAP * 127.0.0.1"],
});
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let failed = false;
const check = (label, fn) => {
  try { fn(); console.log("PASS", label); } catch (e) { failed = true; console.log("FAIL", label, "\n ", e.message); }
};

// 1. sign in, DevTools closed
let browser = await launch(false);
console.log("browser:", await browser.version());
let page = await browser.newPage();
await sleep(1500);
await page.goto("https://site.test/login");
await sleep(3000); // locked once the site has been quiet for a second
await page.goto("https://site.test/");
const before = await page.evaluate(() => document.body.innerText);
check("signed in with DevTools closed", () => assert.equal(before, "SIGNED IN"));
await browser.close();

// 2. DevTools open
browser = await launch(true);
page = await browser.newPage();
// Wait until CookieJar's DevTools page for *this* tab has connected and the
// guard is in the rules (slow CI machines can take seconds to open DevTools).
{
  await page.goto("https://other.test/"); // no cookies here; lets us find the tab
  const sw = await (await browser.waitForTarget((t) => t.type() === "service_worker")).worker();
  const tabId = await sw.evaluate(async () =>
    (await chrome.tabs.query({ url: "https://other.test/*" }))[0]?.id);
  const t0 = Date.now();
  let ready = false;
  while (!ready && Date.now() - t0 < 30_000) {
    ready = await sw.evaluate(async (id) =>
      (await chrome.declarativeNetRequest.getSessionRules())
        .some((r) => r.condition.excludedTabIds?.includes(id)), tabId);
    if (!ready) await sleep(250);
  }
  console.log(`guard active for tab ${tabId} after ${Date.now() - t0} ms:`, ready);
  check("DevTools guard switches on when DevTools opens", () => assert.ok(ready));
}
const cdp = await page.createCDPSession();
await cdp.send("Network.enable");
const shown = [];
cdp.on("Network.requestWillBeSentExtraInfo", (e) => shown.push(JSON.stringify(e.headers)));
cdp.on("Network.responseReceivedExtraInfo", (e) => shown.push(JSON.stringify(e.headers)));
cdp.on("Network.requestWillBeSent", (e) => shown.push(JSON.stringify(e.request.headers)));
received.length = 0;
await page.goto("https://site.test/");
await sleep(500);
await page.goto("https://site.test/page2");
await sleep(1000);
const during = await page.evaluate(() => document.body.innerText);
console.log("with DevTools open the site says:", during);
check("Network panel never shows the real session value", () =>
  assert.ok(!shown.some((h) => h.includes(SECRET)), shown.find((h) => h.includes(SECRET))));
check("the site never received it while DevTools was open", () =>
  assert.ok(!received.some((c) => c.includes(SECRET))));
await browser.close();

// 3. DevTools closed again
browser = await launch(false);
page = await browser.newPage();
await sleep(1500);
await page.goto("https://site.test/");
const after = await page.evaluate(() => document.body.innerText);
check("still signed in after closing DevTools (anonymous cookie did not replace it)", () =>
  assert.equal(after, "SIGNED IN"));
await browser.close();
server.close();
process.exit(failed ? 1 : 0);
