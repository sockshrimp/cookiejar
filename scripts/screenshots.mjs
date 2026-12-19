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
  await sleep(6500); // cookies are locked once the site has been quiet for 5 s
  const sw = await (await browser.waitForTarget((t) => t.type() === "service_worker")).worker();
  const extId = new URL(sw.url()).host;
  const jar = (await (await page.createCDPSession()).send("Storage.getCookies")).cookies
    .find((c) => c.name === "__cj__session").value;

  // The real popup page, rendered in a tab at 2x (a headless popup window
  // can't be resized), told that the signed-in tab is the active one.
  const popup = await browser.newPage();
  await popup.setViewport({ width: 320, height: 600, deviceScaleFactor: 2 });
  await popup.evaluateOnNewDocument(() => {
    chrome.tabs.query = async () => [{ url: "https://mail.example.com/" }];
  });
  await popup.goto(`chrome-extension://${extId}/popup.html`);
  await sleep(500);
  await popup.evaluate(() => document.querySelector("details").open = true);
  await sleep(300);
  const popupHeight = await popup.evaluate(() => document.documentElement.scrollHeight);
  await popup.setViewport({ width: 320, height: popupHeight, deviceScaleFactor: 2 });
  const popupPng = await popup.screenshot({ encoding: "base64" });

  const shot = await browser.newPage();
  await shot.setViewport({ width: 1280, height: 800 });
  const icon = `data:image/svg+xml;base64,${readFileSync("src/icons/jar.svg").toString("base64")}`;
  // Same warm "cookie jar" palette as the popup (src/theme.css).
  const frame = (body) => `<!doctype html><html><body style="margin:0;width:1280px;height:800px;
    font-family:ui-rounded,'SF Pro Rounded',Nunito,system-ui,sans-serif;color:#fdf6ec;
    background:radial-gradient(90% 120% at 0% 0%,#6b4325 0%,transparent 60%),linear-gradient(135deg,#4a2c17,#2a170b);
    display:flex;align-items:center;gap:64px;padding:0 90px;box-sizing:border-box">${body}</body></html>`;

  // 1: the popup
  await shot.setContent(frame(`
    <div style="flex:1">
      <img src="${icon}" width="104">
      <h1 style="font-size:56px;margin:16px 0;font-weight:800;letter-spacing:-.01em">Stolen cookies<br>
        <span style="color:#f0b471">stop working.</span></h1>
      <p style="font-size:24px;line-height:1.5;color:#e8d3bd">CookieJar encrypts your login cookies with a
      key that only exists in your browser. Websites still see the real cookie.</p>
    </div>
    <img src="data:image/png;base64,${popupPng}" style="width:380px;border-radius:16px;
      box-shadow:0 24px 70px rgba(0,0,0,.55),0 0 0 1px rgba(255,255,255,.08)">`));
  await shot.screenshot({ path: "store/screenshots/1-popup.png" });

  // 2: what's stored vs what the site sees
  const box = (title, text, color, emoji) => `<div style="background:rgba(20,10,4,.55);border-radius:18px;
    padding:24px 30px;margin:14px 0;border:1px solid rgba(255,255,255,.08);display:flex;gap:22px;align-items:center">
    <div style="flex:none;width:54px;height:54px;border-radius:14px;background:${color}22;color:${color};
      display:grid;place-items:center;font-size:28px">${emoji}</div>
    <div style="min-width:0"><div style="color:#cdb7a2;font-size:18px;margin-bottom:4px">${title}</div>
    <code style="font-size:20px;word-break:break-all;color:${color}">${text}</code></div></div>`;
  await shot.setContent(frame(`
    <div style="width:100%">
      <h1 style="font-size:46px;margin:0 0 20px;font-weight:800">What a cookie thief gets</h1>
      ${box("Saved in your browser's cookie file: locked in the jar", `__cj__session=${jar}`, "#f0b471", "🔒")}
      ${box("Sent to mail.example.com by your browser", "session=s3cr3t-session-token", "#7fdba4", "✓")}
      ${box("Sent from the thief's browser with the copied cookie", `__cj__session=${jar.slice(0, 34)}… → not signed in`, "#ff8a80", "✕")}
    </div>`));
  await shot.screenshot({ path: "store/screenshots/2-how-it-works.png" });

  // 3: privacy
  await shot.setContent(frame(`
    <div style="flex:1">
      <h1 style="font-size:52px;margin:0 0 28px;font-weight:800">Free. Open source.<br>
        <span style="color:#f0b471">Nothing leaves your device.</span></h1>
      <ul style="font-size:26px;line-height:1.9;color:#e8d3bd;padding-left:28px">
        <li>No accounts, servers, tracking or ads</li>
        <li>Works on every website, no setup</li>
        <li>Only touches login cookies scripts can't read</li>
        <li>One click to turn it off for any site</li>
      </ul>
    </div>
    <img src="${icon}" width="300" style="filter:drop-shadow(0 20px 40px rgba(0,0,0,.45))">`));
  await shot.screenshot({ path: "store/screenshots/3-privacy.png" });
  console.log("extension", extId, "done");
} finally {
  await browser.close();
  server.close();
}
