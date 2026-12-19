// Renders the store screenshots (1280x800) into store/screenshots/.
//   npm i --no-save puppeteer-core && npm run build
//   sudo env "PATH=$PATH" CHROME_PATH=/path/to/chrome node scripts/screenshots.mjs
import https from "node:https";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import puppeteer from "puppeteer-core";

const dir = mkdtempSync(join(tmpdir(), "cl-shot-"));
execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
  "-subj", "/CN=mail.example.com", "-keyout", join(dir, "k.pem"), "-out", join(dir, "c.pem")],
  { stdio: "ignore" });
const server = https.createServer(
  { key: readFileSync(join(dir, "k.pem")), cert: readFileSync(join(dir, "c.pem")) },
  (req, res) => {
    res.setHeader("Set-Cookie", [
      "session=s3cr3t-session-token; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=3600",
      "auth=refresh-abc; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=3600",
      "csrf=xyz; Path=/; Secure; HttpOnly; Max-Age=3600",
    ]);
    res.setHeader("content-type", "text/html");
    res.end(`<body style="font:16px system-ui;margin:40px;background:#f6f7fb">
      <h2>Inbox</h2><p>You're signed in.</p></body>`);
  });
await new Promise((r) => server.listen(443, r));

const browser = await puppeteer.launch({
  executablePath: process.env.CHROME_PATH, headless: true, pipe: true,
  enableExtensions: [resolve("dist/chrome")],
  userDataDir: mkdtempSync(join(tmpdir(), "cl-prof-")),
  args: ["--no-sandbox", "--ignore-certificate-errors", "--no-proxy-server",
    "--host-resolver-rules=MAP * 127.0.0.1"],
});
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
try {
  await sleep(1500);
  const page = await browser.newPage();
  await page.goto("https://mail.example.com/");
  await sleep(1000);
  const sw = await (await browser.waitForTarget((t) => t.type() === "service_worker")).worker();
  const extId = new URL(sw.url()).host;
  const jar = (await (await page.createCDPSession()).send("Storage.getCookies")).cookies
    .find((c) => c.name === "__cj__session").value;

  // Real popup, opened on the signed-in tab.
  await page.bringToFront();
  await sw.evaluate(() => chrome.action.openPopup());
  const popupTarget = await browser.waitForTarget((t) => t.url().endsWith("popup.html"));
  const popup = await popupTarget.asPage();
  await sleep(500);
  await popup.evaluate(() => document.querySelector("details").open = true);
  await sleep(200);
  const popupPng = await popup.screenshot({ encoding: "base64", fullPage: true });

  const shot = await browser.newPage();
  await shot.setViewport({ width: 1280, height: 800 });
  const icon = readFileSync("src/icons/icon128.png").toString("base64");
  const frame = (body) => `<!doctype html><html><body style="margin:0;width:1280px;height:800px;
    font-family:system-ui,sans-serif;background:linear-gradient(135deg,#1d2433,#2f3d5c);color:#fff;
    display:flex;align-items:center;gap:64px;padding:0 90px;box-sizing:border-box">${body}</body></html>`;

  // 1: the popup
  await shot.setContent(frame(`
    <div style="flex:1">
      <img src="data:image/png;base64,${icon}" width="96">
      <h1 style="font-size:52px;margin:16px 0">Stolen cookies<br>stop working.</h1>
      <p style="font-size:24px;line-height:1.5;color:#c9d2e6">CookieJar encrypts your login cookies with a
      key that only exists in your browser. Websites still see the real cookie.</p>
    </div>
    <img src="data:image/png;base64,${popupPng}" style="width:400px;border-radius:12px;
      box-shadow:0 20px 60px rgba(0,0,0,.5)">`));
  await shot.screenshot({ path: "store/screenshots/1-popup.png" });

  // 2: what's stored vs what the site sees
  const box = (title, text, color) => `<div style="background:#0f1420;border-radius:14px;padding:26px 30px;
    margin:14px 0;border-left:6px solid ${color}"><div style="color:#9aa6c0;font-size:18px">${title}</div>
    <code style="font-size:21px;word-break:break-all;color:${color}">${text}</code></div>`;
  await shot.setContent(frame(`
    <div style="width:100%">
      <h1 style="font-size:44px;margin:0 0 20px">What a cookie thief gets</h1>
      ${box("Saved in your browser's cookie file", `__cj__session=${jar}`, "#f0a35e")}
      ${box("Sent to mail.example.com by your browser", "session=s3cr3t-session-token", "#6fd39a")}
      ${box("Sent from the thief's browser with the copied cookie", `__cj__session=${jar.slice(0, 34)}… → not signed in`, "#ef6b6b")}
    </div>`));
  await shot.screenshot({ path: "store/screenshots/2-how-it-works.png" });

  // 3: privacy
  await shot.setContent(frame(`
    <div style="flex:1">
      <h1 style="font-size:50px;margin:0 0 28px">Free. Open source.<br>Nothing leaves your device.</h1>
      <ul style="font-size:26px;line-height:1.9;color:#c9d2e6;padding-left:28px">
        <li>No accounts, servers, tracking or ads</li>
        <li>Works on every website, no setup</li>
        <li>Only touches login cookies scripts can't read</li>
        <li>One click to turn it off for any site</li>
      </ul>
    </div>
    <img src="data:image/png;base64,${icon}" width="260">`));
  await shot.screenshot({ path: "store/screenshots/3-privacy.png" });
  console.log("extension", extId, "done");
} finally {
  await browser.close();
  server.close();
}
