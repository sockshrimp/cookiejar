# CookieJar

**Encrypts your login cookies so they only work in the browser that received them.**
Free and open source (MIT). No accounts, no servers, no data collection.

![What a cookie thief gets with CookieJar installed](store/screenshots/2-how-it-works.png)

Cookie theft ("pass-the-cookie") is one of the most common ways accounts get
hijacked: info-stealer malware copies the browser's cookie database, and the
attacker loads those cookies into their own browser to skip passwords and 2FA.
CookieJar makes a copied cookie database far less useful: the session cookies
inside it are ciphertext that only your browser profile can turn back into the
real value.

## How it works

```
 website ──Set-Cookie: sid=abc──▶  CookieJar encrypts  ──▶  cookie jar / disk: sid=cl2.Xq9…
 website ◀──Cookie: sid=abc─────   CookieJar decrypts  ◀──  cookie jar:        sid=cl2.Xq9…
```

1. On first run the extension creates one random **AES-256-GCM key** for your
   browser profile with WebCrypto. The key is *non-extractable*: no script,
   including the extension itself, can export its raw bytes through the API.
2. When a site sets an **HttpOnly** cookie (the kind used for login sessions),
   CookieJar replaces the value with `cl2.<encrypted value>` before it is kept.
3. When your browser sends that cookie back, CookieJar decrypts it, so the
   website sees exactly what it set. Sites need no changes.
4. A copied cookie only contains `cl2.…`. Loaded into another browser it is
   sent as gibberish, and the site treats the visitor as logged out.

Each value uses a fresh random IV. The cookie's name and scope (its domain,
whether it is host-only, and its Secure flag) are authenticated data, so a
value only decrypts for the same cookie on the same site. Values can't be
swapped between cookies, a stolen value planted as a cookie on another site
is never decrypted for that site, and any tampering is detected.

Only HttpOnly cookies are touched. Page JavaScript can't read those anyway, so
encrypting them can't break a site's scripts.

### Firefox vs Chrome

| | Firefox (`background-firefox.js`) | Chrome / Edge / Brave (`background-chrome.js`) |
|---|---|---|
| Encrypt incoming | Rewrites `Set-Cookie` with blocking `webRequest`, before the cookie is stored. Plaintext never reaches the jar. | Chrome MV3 forbids blocking `webRequest`, so once the site has been quiet for 5 seconds the cookie is moved into an encrypted companion cookie, `__cj__<name>`, and the original is deleted. Chrome writes cookies to disk on a timer (about every 30 s), so the plaintext very rarely reaches disk. |
| Decrypt outgoing | Rewrites the `Cookie` header with blocking `webRequest`. | In-memory `declarativeNetRequest` **session rules** *append* `name=<real value>` for each locked cookie, per site, path and SameSite context. The browser's own cookies are never replaced, so cookies a site has only just set (login redirects) always go out fresh. Rules are never written to disk, are rebuilt at each start, and are removed (fail closed) if they can't be rebuilt. |
| Cookies covered | HttpOnly | HttpOnly **and** Secure (HTTPS sites) |

## What it protects against, honestly

**Helps against**
- Info-stealers and scripts that copy the cookie database (`Cookies` SQLite
  file, `cookies.sqlite`) and replay it elsewhere.
- Cookies exported through browser-debugging or sync tools that read the jar.
- Accidental leaks of cookie files in backups, bug reports or shared profiles.

**Does not fully protect against**
- Malware that runs as you and targets CookieJar specifically. The key is
  stored in the extension's IndexedDB in your profile folder. "Non-extractable"
  stops the API from exporting it, but an attacker who copies the *whole*
  profile, or reads browser memory, can still get it. CookieJar raises the bar
  for commodity stealers; it is not a hardware-backed guarantee.
- Theft on the network or on the website's side (use HTTPS; the site must
  protect its own sessions).
- Malicious extensions with cookie permissions, or someone using your unlocked
  computer directly.

**The real fix is server-side binding.** Google's
[Device Bound Session Credentials (DBSC)](https://blog.google/security/protecting-cookies-with-device-bound-session-credentials/)
ties a session to a key in your device's TPM, and the website checks it. It
needs each website to support it. CookieJar works today, on every site, with no
website changes, and is a useful layer until DBSC is everywhere. Chrome on
Windows also has App-Bound Encryption for its cookie file; CookieJar adds
protection on top, and on browsers and platforms that lack it.

## Screen sharing and screenshots

Scammers ask people to open DevTools and share their screen, or to send a
screenshot or HAR file. A login cookie is a password-equivalent string, and
the Network panel shows the `Cookie` header your browser really sent. Where can
a real value show up on screen, and what CookieJar does about it:

| Place | Without CookieJar | With CookieJar |
|---|---|---|
| DevTools → Application → Cookies | real value | only `__cj__…` / `cl2.` ciphertext |
| `document.cookie`, console | hidden (HttpOnly) | hidden (HttpOnly) |
| DevTools → Network → request `Cookie` header, HAR export | real value | **nothing**: while DevTools is open on a tab, CookieJar keeps real values out of that tab's requests (DevTools guard) |
| DevTools → Network → response `Set-Cookie` while you sign in | real value | **still visible**: the site sends it, and Chrome doesn't let extensions change it. Don't sign in with DevTools open while sharing. |
| The CookieJar popup, logs | – | never shows or logs values |
| Inspecting CookieJar's own service worker | – | its in-memory rules contain real values. Never run commands someone sends you in any DevTools console. |

**DevTools guard** (on by default, *More → Hide login cookies from DevTools*):
CookieJar's DevTools page tells it which tab is being inspected. While DevTools
is open, that tab's requests carry no real login values, so the Network panel,
screenshots, screen shares and HAR exports only ever contain ciphertext. The
site in that tab acts as if you're signed out until you close DevTools and
reload. If the site hands out a new anonymous session meanwhile, CookieJar
keeps your real one (signing in or out *inside* that tab doesn't stick either).
A "CookieJar" panel in DevTools explains this. Turn the guard off to debug a
signed-in session, and don't share your screen while it is off.

The guard needs about a second to switch on after DevTools opens (its
DevTools page has to load); a request sent in that first second can still
show a real value. Open DevTools before you start sharing, not while.

In Chrome there is also a moment, right after a site sets a new login cookie
and before CookieJar locks it, when the browser itself sends the new value;
a request in that moment can show it in the Network panel.

## Known limitations

- **Uninstalling without unlocking logs you out** of sites, because the jar
  still holds encrypted values. Use *More → Unlock everything and pause* first.
- Chrome: SameSite is emulated with the rule's first-party / third-party
  context and the top-level site, and errs towards sending less. Protected
  cookies are **not** decrypted for cross-site requests other than top-level
  navigations (third-party iframes, cross-site `fetch()`), because the rules
  can't see a request's credentials mode or your third-party-cookie setting.
  Logins embedded in another site may need *Don't protect this site*.
- Chrome: same-site requests get protected cookies even when the page asked
  for none (`fetch(url, {credentials: "omit"})` from a sibling subdomain).
- Chrome: **self-check.** If a request carries a site's other SameSite
  cookies but not a locked cookie that applies to it just as much, CookieJar's
  rules missed a case (for example a page and API on different subdomains
  with only host-only cookies). After two such misses CookieJar puts that
  cookie back in the jar and stops locking it, rather than leave you signed
  out there.
- Chrome: the encrypted `__cj__<name>` copies are stored under the path
  `/__cookiejar__/`, which no page requests, so they aren't sent to sites.
- Chrome: cookies too big to stay under the browser's 4 KB limit once
  encrypted (chunked ASP.NET / NextAuth sessions, large JWTs) are left alone.
- Chrome: the browser caps extension rules (about 500 locked cookies). Cookies
  past the cap are left unlocked rather than dropped.
- Chrome: after a browser restart, tabs that loaded a protected site before
  CookieJar's rules were back are reloaded once.
- Chrome: only **long-lived login tokens** are locked: Secure + HttpOnly
  cookies with an expiry date and a value of 16+ characters, and not
  `SameSite=None`. `SameSite=None` cookies are meant to be sent cross-site
  (sign-in frames, single sign-on such as Microsoft 365 / office.com), which
  Chrome's extension API can't reproduce, so locking them broke those
  sign-ins. Session-only
  cookies (often rewritten on every page, like GitHub's `_gh_sess`) and short
  flags are left alone, because putting values back by appending to the
  `Cookie` header would briefly send a constantly changing cookie twice, and
  sites like GitHub reject that ("What‽ Your browser did something
  unexpected"). If a site replaces a locked cookie with a new value twice
  within 10 minutes of locking it, CookieJar stops locking that cookie for
  that site. A site that only renews a cookie's expiry, or one new value
  (signing in again), is locked again as usual.
- Chrome: cookies that **other extensions** (Bitwarden, for example) get from
  their own servers are never locked. Chrome hides other extensions' requests
  from CookieJar, so it couldn't put such a cookie back on them, and the
  other extension would stop working. CookieJar spots these cookies because
  they arrive without a response it saw. A cookie it already locked from a
  site you visited is let go the next time that extension's server sends a
  new one. An extension that only *reads* a site's login cookie without its
  server ever setting one (some web clippers and sidebars that embed a site)
  can't be detected; use *Don't protect this site* for that site. The same
  goes for checks the browser itself makes with your cookies, such as
  Chrome's own Google-account sign-in check.
- Chrome: a new cookie is locked once its site has had no new requests for 5
  seconds (1.5 s after the first minute, at the latest after 10 minutes), so
  the switch never lands in the middle of a sign-in. Until then it stays in
  the jar as the site set it.
- Chrome: SameSite=Strict cookies are added on same-site requests but not on
  typed URLs, bookmarks or reloads, which the rules can't tell apart from
  cross-site links. Sites still see their Lax session cookie there.
- Partitioned (CHIPS) cookies and private/incognito windows are skipped.
- If a site misbehaves, open the popup and choose *Don't protect this site*.
  Its cookies are restored to normal, including cookies it gets from its
  parent domain (excluding `www.example.com` also releases `Domain=example.com`
  cookies it receives).

## Install for development

```bash
npm run build            # creates dist/chrome, dist/firefox and store zips
```

- **Chrome / Brave (141+):** `chrome://extensions` → Developer mode → *Load unpacked* → `dist/chrome`
- **Microsoft Edge (141+):** `edge://extensions` → Developer mode → *Load unpacked* → `dist/chrome`.
  Edge uses the same package as Chrome.
- **Firefox (142+):** `about:debugging#/runtime/this-firefox` → *Load Temporary Add-on* → `dist/firefox/manifest.json`

## Tests

CI runs all of these on every push and pull request
(`.github/workflows/ci.yml`). Pushing a tag like `v0.1.0` builds the store zips
and attaches them to a GitHub Release.

```bash
npm test                                   # crypto + parsing unit tests (Node 20+)
npm i --no-save puppeteer-core
CHROME_PATH=/path/to/chrome npm run test:chrome   # real-browser end-to-end test
CHROME_PATH=$(readlink -f "$(which microsoft-edge)") npm run test:chrome   # same test in Edge
CHROME_PATH=/path/to/chrome xvfb-run -a npm run test:devtools          # DevTools guard (needs a display)
CHROME_PATH=/path/to/chrome npm run test:extensions   # other extensions (Bitwarden etc.) keep their cookies
```

The end-to-end test passes in Chrome for Testing 158 and Microsoft Edge 159
(Linux). Edge needs no separate code: it runs the Chrome build, and every API
CookieJar uses (`cookies`, `alarms`, `declarativeNetRequest` session rules
including `topDomains`) is part of the Chromium version Edge ships.

The end-to-end test runs a local HTTPS site and checks that the stored cookie
is encrypted, the site still receives the real value (page loads, subdomains,
`fetch()`, same-site and cross-site navigations), SameSite=Lax is respected
cross-site and inside cross-site iframes, cookie paths match on `/`
boundaries, expired cookies stop being sent, rotation and logout work,
sessions survive a browser restart, and a copied cookie is useless in another
browser. It also runs attacks: a stolen value planted on another site must
not be decrypted there, and a non-credentialed cross-site `fetch()` to a
`Access-Control-Allow-Origin: *` endpoint must not carry cookies. It needs to
bind port 443.
Store screenshots are regenerated with `scripts/screenshots.mjs`, and the icons (drawn as SVG in
`src/icons/`) with `scripts/make-icons.mjs`. Both need `puppeteer-core` and `CHROME_PATH`.

## Publishing (free)

- Chrome Web Store: one-time $5 developer fee, upload `dist/cookiejar-chrome.zip`.
- Firefox Add-ons (AMO): free. Upload `dist/cookiejar-firefox.zip`; AMO also
  asks for a source zip (`git archive -o source.zip HEAD`).
- Microsoft Edge Add-ons: free. Register at
  [Partner Center](https://partner.microsoft.com/dashboard/microsoftedge/overview),
  choose *Create new extension* and upload `dist/cookiejar-chrome.zip`
  (the Chrome build works unchanged). Use the Edge notes in
  [`store/listing.md`](store/listing.md).

All stores will ask why you need `<all_urls>` and `cookies`: the extension
must see cookies on every site to protect them. All processing is local.

Listing text and the privacy policy are in [`store/listing.md`](store/listing.md)
and [`PRIVACY.md`](PRIVACY.md).

## Project layout

```
src/crypto.js              key creation/storage, encrypt/decrypt
src/cookies.js             Set-Cookie / Cookie header parsing
src/common.js              settings, lock/unlock existing cookies, popup messages
src/background-firefox.js  Firefox backend (blocking webRequest)
src/background-chrome.js   Chrome backend (encrypted __cj__ vault cookies + DNR append rules)
src/popup.*                toolbar popup
src/devtools*.{html,js}     DevTools guard: hides real cookie values while DevTools is open
manifests/                 per-browser manifest.json
test/                      unit + Chrome end-to-end tests
```

## License

MIT. Use it, fork it, ship it.
