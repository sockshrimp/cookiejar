// End-to-end tests for logic flaws found in review (v0.4.2): cases where a
// locked cookie didn't reach the site, or CookieJar quietly stopped
// protecting a cookie it should have kept, or kept one it should have let go.
//   npm i --no-save puppeteer-core
//   CHROME_PATH=/path/to/chrome npm run build && npm run test:flaws
// Needs ports 443 and 8443 (run as root, or set up port forwarding).
import https from "node:https";
import crypto from "node:crypto";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync, cpSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import assert from "node:assert/strict";
import puppeteer from "puppeteer-core";

const CHROME = process.env.CHROME_PATH || "google-chrome";
const EXT = resolve("dist/chrome");
const LOCK_WAIT = 6500; // CookieJar locks after 5 s of site quiet
const SID = "SID-" + "s".repeat(30);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const dir = mkdtempSync(join(tmpdir(), "cj-"));
execFileSync("openssl", [
  "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=flaw.test",
  "-keyout", join(dir, "k.pem"), "-out", join(dir, "c.pem"),
], { stdio: "ignore" });

const requests = []; // "host/path cookie-header"
const lax = "Path=/; Secure; HttpOnly; SameSite=Lax";
function handler(req, res) {
  const url = new URL(req.url, `https://${req.headers.host}`);
  const cookie = req.headers.cookie || "";
  requests.push(`${url.host}${url.pathname} ${cookie}`);
  const set = (...c) => res.setHeader("Set-Cookie", c);
  const html = (b) => { res.setHeader("content-type", "text/html"); res.end(b); };
  switch (url.pathname) {
    case "/login": set(`sid=${SID}; ${lax}; Max-Age=3600`, "pref=1; Path=/; Secure; SameSite=Lax; Max-Age=3600"); return html("ok");
    case "/refresh": set(`sid=${SID}; ${lax}; Max-Age=7200`); return html("ok");
    case "/relogin": set(`sid=${SID}-${url.searchParams.get("n")}; ${lax}; Max-Age=3600`); return html("ok");
    case "/parent-login": set(`psid=${SID}; Domain=flaw.test; ${lax}; Max-Age=3600`); return html("ok");
    case "/big": set(
      `big=${"b".repeat(3500)}; ${lax}; Max-Age=3600`,
      `mid=${"m".repeat(2900)}; ${lax}; Max-Age=3600`,
      `huge=${"h".repeat(4000)}; ${lax}; Max-Age=3600`,
    ); return html("ok");
    case "/logout-big": set(`big=; ${lax}; Max-Age=0`); return html("ok");
    case "/embed": return html(`<iframe src="https://${url.searchParams.get("h")}/set-partitioned"></iframe>`);
    case "/set-partitioned":
      set(`sid=PART-${"p".repeat(30)}; Path=/; Secure; HttpOnly; SameSite=None; Partitioned; Max-Age=3600`);
      return html("partitioned");
    case "/whoami": return html(/(?:^|; )sid=SID-/.test(cookie) ? "IN" : "OUT");
    case "/cors-whoami":
      res.setHeader("Access-Control-Allow-Origin", req.headers.origin || "*");
      res.setHeader("Access-Control-Allow-Credentials", "true");
      return res.end(/(?:^|; )sid=SID-/.test(cookie) ? "IN" : "OUT");
    default: return res.end(cookie);
  }
}
const tls = { key: readFileSync(join(dir, "k.pem")), cert: readFileSync(join(dir, "c.pem")) };
const servers = [443, 8443].map((port) => {
  const s = https.createServer(tls, handler);
  // Minimal WebSocket handshake: the first message is the Cookie header.
  s.on("upgrade", (req, sock) => {
    const accept = crypto.createHash("sha1")
      .update(req.headers["sec-websocket-key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest("base64");
    sock.write(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`);
    const msg = Buffer.from((req.headers.cookie || "none").slice(0, 120));
    sock.write(Buffer.concat([Buffer.from([0x81, msg.length]), msg]));
  });
  s.listen(port);
  return s;
});

let failed = false;
const check = (label, fn) => {
  try { fn(); console.log("PASS", label); } catch (e) { failed = true; console.log("FAIL", label, "\n ", e.message); }
};

// Puppeteer loads the extension afresh at every launch, which Chrome reports
// as a new install, and CookieJar skips the restart reload after an install
// or update. A copy without that check stands in for an installed CookieJar.
// (The same copy throughout: an unpacked extension's ID, and so its key,
// comes from its folder.)
const EXT_RESTART = mkdtempSync(join(tmpdir(), "cj-ext-"));
cpSync(EXT, EXT_RESTART, { recursive: true });
{
  const f = join(EXT_RESTART, "background-chrome.js");
  const src = readFileSync(f, "utf8");
  assert.ok(src.includes(" || extensionUpdated) return;"));
  writeFileSync(f, src.replace(" || extensionUpdated) return;", ") return;"));
}

const profile = mkdtempSync(join(tmpdir(), "cj-profile-"));
const launch = (urls = [], ext = EXT_RESTART) => puppeteer.launch({
  executablePath: CHROME,
  headless: true,
  pipe: true,
  enableExtensions: [ext],
  userDataDir: profile,
  args: ["--no-sandbox", "--ignore-certificate-errors", "--no-proxy-server",
    "--host-resolver-rules=MAP * 127.0.0.1", ...urls],
});

let browser = await launch();
console.log("browser:", await browser.version());
try {
  const page = await browser.newPage();
  const cdp = await page.createCDPSession();
  const jar = async () => (await cdp.send("Storage.getCookies")).cookies;
  const text = async (u) => { await page.goto(u); return page.evaluate(() => document.body.innerText); };
  const sw = await (await browser.waitForTarget((t) => t.url().includes("background-chrome"))).worker();
  const settings = () => sw.evaluate(() => chrome.storage.local.get(null));
  const popup = await browser.newPage();
  await popup.goto(await sw.evaluate(() => chrome.runtime.getURL("popup.html")));
  const send = (msg) => popup.evaluate((m) => chrome.runtime.sendMessage(m), msg);

  await text("https://flaw.test/login");
  await sleep(LOCK_WAIT);
  const locked = (await jar()).find((c) => c.name === "__cj__sid");
  check("login cookie is locked", () => assert.match(locked?.value ?? "", /^cl2\./));

  // 1. Cookies ignore ports, so the site on :8443 must get it too (NAS,
  //    router, self-hosted Vaultwarden, Home Assistant...).
  const onPort = await text("https://flaw.test:8443/echo");
  console.log("on :8443 server saw:", onPort.slice(0, 100));
  check("site on a non-default port receives the locked cookie", () => assert.match(onPort, new RegExp(`sid=${SID}`)));

  // 2. WebSockets carry cookies too (Rails ActionCable, Socket.IO sessions).
  await text("https://flaw.test/page");
  const ws = await page.evaluate(() => new Promise((r) => {
    const w = new WebSocket("wss://flaw.test/ws");
    w.onmessage = (e) => r(e.data);
    w.onerror = () => r("error");
  }));
  console.log("WebSocket handshake saw:", ws);
  check("WebSocket handshake receives the locked cookie", () => assert.match(ws, new RegExp(`sid=${SID}`)));

  // 3. The vault copy stays out of requests (it doubled the Cookie header).
  const echo = await text("https://flaw.test/echo");
  console.log("server saw:", echo.slice(0, 100));
  check("vault copy isn't sent to the site", () => assert.doesNotMatch(echo, /__cj__/));
  check("real value sent exactly once", () => assert.equal(echo.split("sid=").length - 1, 1));

  // 4. Sliding expiry: the site sends the same value again with a new expiry.
  //    That isn't rotation; keep protecting it, with the new expiry.
  await text("https://flaw.test/refresh");
  await sleep(300);
  const during = await text("https://flaw.test/echo");
  check("renewed cookie isn't sent twice", () => assert.equal(during.split("sid=").length - 1, 1));
  await sleep(LOCK_WAIT);
  const renewed = (await jar()).find((c) => c.name === "__cj__sid");
  check("renewed cookie is still protected", () => assert.match(renewed?.value ?? "", /^cl2\./));
  check("vault copy took the new expiry", () => assert.ok(renewed.expires > locked.expires + 3000));
  let s = await settings();
  let cookies;
  check("renewed cookie not marked as rotating", () => assert.ok(!(s.volatile || []).includes("flaw.test|sid")));

  // 5. One new value (signing in again) is locked again; a second within
  //    10 minutes means the site rotates it, so CookieJar lets go.
  await text("https://flaw.test/relogin?n=1");
  await sleep(LOCK_WAIT);
  s = await settings();
  cookies = await jar();
  check("one new value is locked again", () => {
    assert.ok(!(s.volatile || []).includes("flaw.test|sid"));
    assert.ok(cookies.some((c) => c.name === "__cj__sid" && c.domain === "flaw.test"));
    assert.ok(!cookies.some((c) => c.name === "sid" && c.domain === "flaw.test"));
  });
  const re1 = await text("https://flaw.test/echo");
  check("site gets the new value", () => assert.match(re1, new RegExp(`sid=${SID}-1(;|$)`)));
  await text("https://flaw.test/relogin?n=2");
  await sleep(1500);
  s = await settings();
  check("second new value soon after: treated as rotating", () => assert.ok((s.volatile || []).includes("flaw.test|sid")));
  const re2 = await text("https://flaw.test/echo");
  check("site gets the latest value", () => assert.match(re2, new RegExp(`sid=${SID}-2(;|$)`)));

  // 6. Cookies near the 4 KB limit: encrypted they no longer fit in one
  //    cookie, so the vault copy is split over several. They share one rule
  //    per context (same host and path), and logging out of one leaves the
  //    others going out.
  await text("https://flaw.test/big");
  await sleep(LOCK_WAIT);
  cookies = await jar();
  s = await settings();
  const names = cookies.filter((c) => c.domain === "flaw.test").map((c) => c.name);
  console.log("flaw.test jar:", names.join(" "));
  check("big cookies are locked, not left as they are", () => {
    for (const n of ["big", "mid", "huge"]) {
      assert.ok(names.includes(`__cj__${n}`), `${n} vaulted`);
      assert.ok(!names.includes(n), `${n} original gone`);
    }
  });
  check("vault copies too big for one cookie are split", () => {
    assert.ok(names.includes("__cjp1__big") && names.includes("__cjp1__huge"));
    assert.ok(!names.includes("__cjp1__mid"));
    assert.ok(!(s.shared || []).some((k) => k.includes("__cjp")));
  });
  const bigEcho = await text("https://flaw.test/echo");
  check("site receives each big cookie exactly once", () => {
    assert.match(bigEcho, /(^|; )big=b{3500}(;|$)/);
    assert.match(bigEcho, /(^|; )mid=m{2900}(;|$)/);
    assert.match(bigEcho, /(^|; )huge=h{4000}(;|$)/);
    assert.equal(bigEcho.split("huge=").length - 1, 1);
    assert.doesNotMatch(bigEcho, /__cj/);
  });
  const flawRules = (await sw.evaluate(() => chrome.declarativeNetRequest.getSessionRules()))
    .filter((r) => r.condition.requestDomains?.[0] === "flaw.test");
  console.log("flaw.test rules:", flawRules.length);
  check("cookies on the same host and path share rules", () => assert.equal(flawRules.length, 2));
  await text("https://flaw.test/logout-big");
  await sleep(1500);
  cookies = await jar();
  const afterLogout = await text("https://flaw.test/echo");
  check("logging out of a split cookie removes all its parts", () =>
    assert.ok(!cookies.some((c) => /^(__cj__|__cjp\d+__)?big$/.test(c.name))));
  check("and the cookies sharing its rule still go out", () => {
    assert.doesNotMatch(afterLogout, /(^|; )big=/);
    assert.match(afterLogout, /(^|; )mid=m{2900}(;|$)/);
    assert.match(afterLogout, /(^|; )huge=h{4000}(;|$)/);
  });

  // 7. A partitioned cookie with the same name (set inside another site's
  //    frame) must not knock the locked one out of the vault.
  await text("https://other.test/login"); // other.test: plain login, locked
  await sleep(LOCK_WAIT);
  await page.goto("https://embedder.test/embed?h=other.test");
  await sleep(2000);
  cookies = await jar();
  check("partitioned twin doesn't unlock the locked cookie", () =>
    assert.ok(cookies.some((c) => c.name === "__cj__sid" && c.domain === "other.test")));
  const otherIn = await text("https://other.test/whoami");
  check("site still signed in after its partitioned twin", () => assert.equal(otherIn, "IN"));

  // 8. "Don't protect this site" on www.flaw.test must release the login
  //    cookie it actually gets, which lives on the parent (Domain=flaw.test).
  await text("https://www.flaw.test/parent-login");
  await sleep(LOCK_WAIT);
  cookies = await jar();
  check("parent-domain cookie locked", () => assert.ok(cookies.some((c) => c.name === "__cj__psid")));
  await send({ type: "exclude", host: "www.flaw.test" });
  await sleep(1000);
  cookies = await jar();
  check("excluding www.flaw.test releases its parent-domain cookie", () => {
    assert.ok(!cookies.some((c) => c.name === "__cj__psid"));
    assert.equal(cookies.find((c) => c.name === "psid")?.value, SID);
  });
  const exEcho = await text("https://www.flaw.test/echo");
  check("and it is sent once, as a normal cookie", () => assert.equal(exEcho.split("psid=").length - 1, 1));
  await send({ type: "include", host: "www.flaw.test" });

  // 9. "Unlock all" then turning protection back on locks cookies again
  //    (they used to be marked "rotating" by CookieJar's own unlock).
  await text("https://unlock.test/login");
  await sleep(LOCK_WAIT);
  await send({ type: "unlockAll" });
  await sleep(1000);
  await send({ type: "setEnabled", enabled: true });
  await sleep(1500);
  cookies = await jar();
  s = await settings();
  check("unlock all, then on again: locked again", () => {
    assert.ok(!(s.volatile || []).includes("unlock.test|sid"));
    assert.ok(cookies.some((c) => c.name === "__cj__sid" && c.domain === "unlock.test"));
  });

  // 10. Self-check: a request the rules miss. Here a page on www.site2.test
  //     calls app.site2.test (same site) with credentials, and the jar holds
  //     no cookie on site2.test itself, so CookieJar's guess at the site is
  //     too narrow. The browser sends app's short "pref" cookie (so it treats
  //     the call as same-site) but not the locked one. CookieJar notices and
  //     puts that cookie back.
  await text("https://app.site2.test/login");
  await sleep(LOCK_WAIT + 3500);
  await text("https://www.site2.test/page");
  const calls = [];
  for (let i = 0; i < 4; i++) {
    calls.push(await page.evaluate(() =>
      fetch("https://app.site2.test/cors-whoami", { credentials: "include" }).then((r) => r.text())));
    await sleep(800);
  }
  console.log("same-site calls from www:", calls.join(" "));
  check("self-check puts back a cookie the rules missed", () => assert.equal(calls.at(-1), "IN"));
  s = await settings();
  check("and stops locking it", () => assert.ok((s.shared || []).includes("app.site2.test|sid")));
  check("no other cookie was released by the self-check", () =>
    assert.deepEqual((s.shared || []).filter((k) => k !== "app.site2.test|sid"), []));

  // 11. Browser restart that restores a tab, which loads before CookieJar's
  //     rules exist: that tab is reloaded once they are up. (Tab restored
  //     from the last session; some Chrome builds ignore a URL given at
  //     launch, so that is only a fallback.)
  await text("https://restart.test/login");
  await sleep(LOCK_WAIT);
  await page.goto("https://restart.test/whoami");
  await popup.close();
  await sleep(1000);
  await browser.close();
  requests.length = 0;
  browser = await launch(["--restore-last-session"]);
  await sleep(2000);
  if (!requests.some((r) => r.startsWith("restart.test/whoami"))) {
    // Nothing restored: open it the other way, straight at launch.
    await browser.close();
    browser = await launch(["https://restart.test/whoami"]);
  }
  await sleep(5000);
  const restartHits = requests.filter((r) => r.startsWith("restart.test/whoami"));
  console.log("restart.test/whoami requests after launch:", restartHits.map((r) => (r.includes(`sid=${SID}`) ? "IN" : "OUT")));
  const pages = (await browser.pages()).filter((p) => p.url().includes("restart.test"));
  const texts = await Promise.all(pages.map((p) => p.evaluate(() => document.body.innerText)));
  check("tab restored at launch ends up signed in", () => {
    assert.ok(texts.length, "no restored tab");
    assert.ok(texts.every((t) => t === "IN"), texts.join(","));
  });
} finally {
  await browser.close();
  servers.forEach((s) => s.close());
}
process.exit(failed ? 1 : 0);
