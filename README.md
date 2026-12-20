# CookieJar

[![CI](https://github.com/sockshrimp/cookiejar/actions/workflows/ci.yml/badge.svg)](https://github.com/sockshrimp/cookiejar/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**A browser extension that encrypts your login cookies, so a copy of your
cookie store only works in the browser profile that received it.**

Free and open source (MIT). No accounts, no servers, no telemetry, no
dependencies in the shipped code. Firefox, Chrome, Edge and Brave.

![What a cookie thief gets with CookieJar installed](store/screenshots/2-how-it-works.png)

> [!IMPORTANT]
> CookieJar is a defence-in-depth layer against commodity cookie theft. It is
> **not** a hardware-backed guarantee, and it has **not** had an independent
> security audit. Read [Threat model](#threat-model) and
> [Known limitations](#known-limitations) before you rely on it. Reviews,
> attacks and bug reports are very welcome: see [SECURITY.md](SECURITY.md).

## Contents

- [Why](#why)
- [TL;DR for security people](#tldr-for-security-people)
- [Threat model](#threat-model)
- [Design](#design)
  - [Cryptography](#cryptography)
  - [Firefox backend](#firefox-backend)
  - [Chrome, Edge and Brave backend](#chrome-edge-and-brave-backend)
  - [Which cookies get locked](#which-cookies-get-locked)
  - [Where the plaintext still exists](#where-the-plaintext-still-exists)
- [How to check it's working](#how-to-check-its-working)
- [Screen sharing, screenshots and DevTools](#screen-sharing-screenshots-and-devtools)
- [Known limitations](#known-limitations)
- [Compared with DBSC and App-Bound Encryption](#compared-with-dbsc-and-app-bound-encryption)
- [Permissions, and why each one is needed](#permissions-and-why-each-one-is-needed)
- [Privacy](#privacy)
- [Build and install](#build-and-install)
- [Tests](#tests)
- [Project layout](#project-layout)
- [Contributing and security reports](#contributing-and-security-reports)

## Why

Pass-the-cookie is one of the most common ways accounts are taken over today.
Info-stealer malware (RedLine, Lumma, Vidar and friends) copies the browser's
cookie database, and the attacker imports those cookies into their own
browser. The site sees a valid session cookie, so passwords, passkeys and 2FA
never come into it.

CookieJar makes the session cookies inside that copied database useless on
their own: they hold ciphertext under a key that lives in your browser
profile, and that decrypts only for the exact cookie and site it was issued
to. Websites don't need to change anything.

## TL;DR for security people

- **AES-256-GCM**, one key per browser profile, generated with WebCrypto as a
  **non-extractable** `CryptoKey` and stored in the extension's IndexedDB.
- Wire format: `cl2.` + base64url(`IV(12) ‖ ciphertext ‖ tag(16)`). A fresh
  random 96-bit IV per encryption.
- **AAD** = `"cl2" 0x00 <cookie name> 0x00 <scope>`, where scope encodes the
  Secure flag, host-only vs `Domain=`, and the domain. A value can't be moved
  to another cookie, another site, or from `https` to `http`.
- **Firefox:** blocking `webRequest` encrypts `Set-Cookie` before the cookie is
  stored and decrypts `Cookie` on the way out. Plaintext never enters the
  cookie store.
- **Chromium:** MV3 has no blocking `webRequest`, so the cookie is moved into
  an encrypted companion cookie after it lands, and in-memory
  `declarativeNetRequest` session rules append `name=value` to outgoing
  requests. Plaintext sits in the cookie store for a few seconds, and lives
  in browser memory for as long as the cookie is locked.
- **Not covered:** malware that also takes the extension's IndexedDB (the key
  is stored there unwrapped), memory scraping, session riding through your
  running browser, and attackers on the server or network side. Details
  below.
- No network requests, no remote code, no runtime dependencies, about 1,900
  lines of plain JavaScript. Read it in an afternoon: start with
  [`src/crypto.js`](src/crypto.js).

## Threat model

### Assets

The values of long-lived login cookies (session tokens, refresh tokens,
"remember me" cookies). Anyone holding one can usually act as you on that
site until it expires or is revoked.

### Attackers, and what CookieJar does about each

| Attacker | Example | Protected? | Why |
|---|---|---|---|
| Copies the cookie database and replays it on another machine | Commodity info-stealers that grab `Cookies` / `cookies.sqlite` | **Yes**, for the cookies CookieJar locks | The DB holds `cl2.` ciphertext. Without this profile's key it's noise, and the site sees a logged-out visitor. |
| Exports cookies through the browser's own APIs | Cookie-export tools, CDP `Network.getAllCookies` / `Storage.getCookies`, another extension calling `cookies.getAll()` | **Yes** for locked cookies on Chromium; on Firefox they see `cl2.` values | The browser's cookie store only holds ciphertext. |
| Backups, sync, support bundles, leaked profile folders | A profile folder in a cloud backup or a bug report | **Partly** | The cookie DB alone is useless. A **full** profile copy includes the key; see the next row. |
| Copies the **whole profile**, including extension storage | Stealers that also take extension data (many already do, for crypto wallets), or a targeted attacker | **No** | The key is in the extension's IndexedDB, serialised unwrapped. "Non-extractable" only stops JavaScript from exporting it. Someone with the files can load them into a browser and use the key. |
| Reads browser memory, or injects into the browser | Memory scrapers, debuggers, DLL injection | **No** | On Chromium the decrypted values sit in the DNR rules and the service worker's memory. On Firefox they exist briefly while a request is being sent. |
| Rides your session through your own running browser | Malware driving the browser via CDP or UI automation, or a malicious extension with host access | **No** | Requests made from inside your browser get the real cookies, as they should. CookieJar stops cookies leaving the browser, not misuse of the browser itself. |
| Malicious website | XSS on the site, or a hostile site you visit | **Same as without CookieJar** | Only HttpOnly cookies are locked, which page scripts can't read anyway. CookieJar never sends a cookie where the browser wouldn't (it errs towards sending less). |
| Related-domain attacker plants cookies | `evil.example.com` sets a `Domain=example.com` cookie | **Yes** (can't get plaintext) | A planted value only decrypts if it is real ciphertext made by your key for that exact name and scope. See the replay note under [Cryptography](#cryptography). |
| Network attacker | Wi-Fi MITM | **Out of scope** | Use HTTPS (Chromium locks only Secure cookies, and Secure binding stops a value planted over `http` from unlocking a Secure cookie). |
| Server-side compromise or token leak | Breach at the website | **Out of scope** | |
| Someone at your unlocked computer | | **Out of scope** | |
| Social engineering via DevTools ("share your screen and open the Network tab") | Support scams | **Mostly** | See [the DevTools guard](#screen-sharing-screenshots-and-devtools). The `Set-Cookie` response during sign-in is still visible. |

**In short:** CookieJar turns "copy one SQLite file" into "find and copy the
right extension's IndexedDB as well, then import both into a matching browser
profile". That breaks today's commodity stealer tooling. It does not stop a
stealer that is updated to target CookieJar, and it can't, without a key the
operating system or hardware protects (see
[DBSC](#compared-with-dbsc-and-app-bound-encryption)). Treat it as a speed
bump with real value, not a wall.

## Design

```
                Firefox                                      Chromium (MV3)
 site ──Set-Cookie: sid=abc──▶ webRequest (blocking)   site ──Set-Cookie: sid=abc──▶ cookie store (plaintext, briefly)
                               encrypt                                                  │ site quiet for 5 s
                                  ▼                                                     ▼
                       cookie store: sid=cl2.Xq9…            cookie store: __cj__sid=cl2.Xq9…  (path /__cookiejar__/)
                                  │                                                     │ decrypt once
 site ◀──Cookie: sid=abc───── webRequest (blocking)   site ◀──Cookie: …; sid=abc──── DNR session rule (in memory):
                               decrypt                                          append "sid=abc" to Cookie
```

### Cryptography

Source: [`src/crypto.js`](src/crypto.js), [`src/cookies.js`](src/cookies.js).

**Key.** On first use the extension runs
`crypto.subtle.generateKey({name: "AES-GCM", length: 256}, false, ["encrypt", "decrypt"])`
and stores the resulting `CryptoKey` in its own IndexedDB (database
`cookiejar`, store `keys`, id `profile-key-v1`). It is never exported,
derived from a password, synced, or sent anywhere. Removing the extension
deletes it.

Be clear about what "non-extractable" means: no JavaScript, including
CookieJar's own, can read the raw key bytes through WebCrypto. It does **not**
mean the key is encrypted at rest. Browsers serialise a `CryptoKey` into
IndexedDB with its key material, so it sits in the profile folder
(Chromium: `IndexedDB/chrome-extension_<id>_0.indexeddb.leveldb`, Firefox:
`storage/default/moz-extension+++<uuid>/idb`). Neither browser lets an
extension store a key in the OS keychain or a TPM, which is why this is the
main limit of the design.

**Format.**

```
cl2.<base64url( IV[12] ‖ AES-GCM ciphertext[n] ‖ tag[16] )>
length = 4 + ceil((28 + n) × 8 / 6)          n = UTF-8 length of the value
```

base64url without padding keeps the value inside the cookie-safe character
set. The prefix is a version tag: values from v0.1 (`cl1.`, bound to the name
only) are recognised but never decrypted, and are deleted on upgrade.

**IV.** 96 bits from `crypto.getRandomValues` for every encryption. With
random IVs the usual limit is about 2³² encryptions per key. A busy profile
locks maybe a few thousand cookies a year, so this is many orders of
magnitude away.

**Associated data.** Each value is bound to its cookie with AES-GCM AAD:

```
AAD   = "cl2" ‖ 0x00 ‖ name ‖ 0x00 ‖ scope
scope = ("s" | "n") ‖ ("=" | ".") ‖ lowercase(domain)
          Secure?      host-only or Domain=
e.g.    "s.example.com"        Domain=example.com; Secure
        "s=www.example.com"    host-only, Secure
```

Cookie names can't contain NUL, so the encoding is unambiguous. Because of the
binding:

- a value can't be swapped onto a cookie with another name;
- a stolen value planted as a cookie on the attacker's own site never
  decrypts there (otherwise the extension would act as a decryption oracle
  and hand the attacker the plaintext);
- a value planted over plain `http` can never unlock a Secure cookie's
  ciphertext;
- any change to the ciphertext fails the tag check, and the cookie is dropped
  instead of sent.

On Firefox, a request to `https://a.b.example.com/` tries the scopes that URL
can legitimately carry (`s=a.b.example.com`, `s.a.b.example.com`,
`s.b.example.com`, `s.example.com`, `s.com`, then the `n` versions) and keeps
the first that verifies. On Chromium the vault cookie is decrypted with its
own scope when the rules are built.

**No freshness.** The binding doesn't include a timestamp or counter, so an
attacker who already has an *older* ciphertext of the same cookie and can
write cookies for that scope could plant it back (a rollback to an older
session value). They can't learn the plaintext this way, and they would need
the ciphertext from your machine in the first place, so we consider this low
risk. It is listed for completeness.

**No key rotation.** One key lives for the life of the install. Rotation would
add little: a cookie only stays locked until it expires or the site replaces
it.

### Firefox backend

Source: [`src/background-firefox.js`](src/background-firefox.js).

Firefox still supports blocking `webRequest` under MV3, so this backend is
short and strict:

- `onHeadersReceived` (blocking): every HttpOnly, non-partitioned
  `Set-Cookie` value is replaced with its ciphertext **before** Firefox
  stores it. Plaintext never reaches the cookie store or `cookies.sqlite`.
- `onBeforeSendHeaders` (blocking): `cl2.` values in the `Cookie` header are
  decrypted against the request URL's scopes. Values that don't verify are
  removed from the header.
- Decryption runs even while protection is paused or a site is excluded, so
  cookies locked earlier keep working.

### Chrome, Edge and Brave backend

Source: [`src/background-chrome.js`](src/background-chrome.js).

Chromium's MV3 reserves blocking `webRequest` for enterprise-installed
extensions, so CookieJar can't rewrite headers on the fly. It works in two
halves instead.

**1. The vault (storage side).** When a cookie that should be locked lands in
the cookie store (`cookies.onChanged`), CookieJar waits until the site has
been quiet, then:

1. writes a companion cookie `__cj__<name>` with the ciphertext, the same
   domain, expiry, SameSite and flags, at path `/__cookiejar__<original path>`.
   No page requests that path, so the browser never sends the ciphertext to
   the site (sending it doubled the header size and triggered
   "400 Request Header Too Large" on some servers). A cookie close to the
   browser's 4 KB limit no longer fits in one cookie once encrypted, so its
   ciphertext is split: `__cj__<name>` holds the start and `__cjp1__<name>`
   the rest, in the same slot. AES-GCM authenticates the whole value, so a
   missing or stale part makes it fail to decrypt, never decrypt wrongly;
2. installs the rules that add the real value (step 2 below);
3. deletes the original, in the same tick as the rules go live.

At worst a request in between carries the value twice, never zero times. Each
cookie has its own lock mutex, so start-up and install passes can't race.

**Why wait for quiet:** sign-in flows set cookies and then navigate on their
own a second or two later (GitHub Mobile 2FA, for example). A lock landing in
the middle sent a duplicated cookie, and GitHub rejects that ("What‽ Your
browser did something unexpected"). So a new cookie is locked after 5 s with
no new request to its site, 1.5 s after the first minute, and unconditionally
after 10 minutes. Requests that stay open longer than 10 s (long polling,
streams) don't count as activity.

**2. The rules (network side).** For locked cookies CookieJar adds
`declarativeNetRequest` **session** rules with
`modifyHeaders → requestHeaders → cookie → append "name=value"`. Session rules
are held in memory, never written to disk, and rebuilt from the vault when the
service worker starts. Cookies that go out on exactly the same requests (same
host, path and context, as a site's several login cookies usually do) share
one rule that appends `a=1; b=2`. Each rule matches:

- a regex for the cookie's domain (host-only or with subdomains), path
  (on `/` boundaries), `https` and `wss`, any port;
- `requestDomains` = the cookie's domain;
- one of two SameSite contexts, erring towards sending *less* than the
  browser would:

| Context | DNR condition | Cookies |
|---|---|---|
| same-site | `domainType: firstParty` and `topDomains: [site]` | Lax and Strict |
| cross-site top-level GET navigation | `domainType: thirdParty`, `main_frame`, `GET` | Lax only |
| any other cross-site request | no rule | none |

Appending, rather than replacing the whole `Cookie` header, matters: the
browser's own cookies always go out as they are. When a site rotates a cookie
and redirects in one response (every login flow), the new value is already in
the cookie store and is sent, even before CookieJar catches up. An earlier
design that replaced the header with a snapshot sent stale cookies and broke
GitHub's sign-in.

**Keeping the rules honest.**

- *Fail closed.* If the rules can't be rebuilt, all of them are removed. You
  may look signed out, but no stale or wrong value is sent.
- *Rotation and logout.* A non-blocking `onHeadersReceived` observer drops a
  cookie's rule the moment a `Set-Cookie` for it arrives, and deletes the vault
  copy on deletion (deleting a cookie that only exists in the vault fires no
  `cookies.onChanged`). If the browser then rejects the new cookie, the rules
  are rebuilt after 2 s.
- *Expiry.* A timer and an alarm rebuild the rules when the next locked
  cookie expires, since Chromium doesn't always report expiry.
- *Sliding sessions.* A site renewing the same value with a new expiry is
  unlocked at once (so it isn't sent twice) and locked again when quiet.
- *Volatile cookies.* A cookie replaced with a new value twice within 10
  minutes of being locked is one the site keeps rotating. CookieJar stops
  locking it for that site.
- *Self-check.* An observer (`onSendHeaders`) compares each request's final
  `Cookie` header with the locked cookies that apply to its URL. If the
  request carries the site's other SameSite cookies (so Chromium treated it as
  same-site and credentialed) but not a locked one, the rules missed a case.
  After two misses that cookie is released for good. Fail open, but only
  where CookieJar can see it is in the way.
- *Other extensions.* Chromium hides other extensions' requests from
  `webRequest` and DNR. An HttpOnly cookie that appears without a matching
  `Set-Cookie` CookieJar saw (by name, host and value, within 15 s) must have
  come from such a request (Bitwarden, for example), so it's never locked.
  Otherwise the other extension would lose its cookie.
- *Restarts.* Session rules die with the browser. Tabs restored at launch can
  load before the rules are back, so once they are, tabs showing a site with
  a locked cookie are reloaded once (not after an install or update of
  CookieJar itself).
- *Rule cap.* Chromium allows about 1,000 regex rules per extension. Since
  cookies on the same host and path share rules, that is about 500 *sites*
  rather than 500 cookies. Cookies past the cap are left unlocked rather than
  making the whole update fail. Dropping one cookie from a shared rule swaps
  the rule for one without it in a single update, so the others keep going
  out.

### Which cookies get locked

| Condition | Firefox | Chromium |
|---|---|---|
| HttpOnly | required | required |
| Not partitioned (CHIPS) | required | required |
| Not in a private/incognito window (those never touch the disk anyway) | required | required |
| Still fits the 4 KB cookie limit once encrypted | required | – (split over two cookies instead) |
| Site not on your "Don't protect this site" list | required | required |
| Secure | – | required |
| Persistent (has an expiry; not a session cookie) | – | required |
| Value of 16+ characters | – | required |
| Not `SameSite=None` | – | required |
| Not marked volatile, or as used by another extension | – | required |

Only HttpOnly cookies are touched because page JavaScript can't read them, so
encrypting them can't break a site's scripts. The extra Chromium rules exist
because appending to the header can't reproduce every case Firefox's
rewriting can (see [Known limitations](#known-limitations)). Chromium
therefore protects fewer cookies than Firefox. In practice the
long-lived "stay signed in" tokens that stealers want most are usually
Secure, HttpOnly, persistent and Lax, so they are covered.

### Where the plaintext still exists

| Location | Firefox | Chromium |
|---|---|---|
| Cookie store on disk | never | only if the browser flushes during the few seconds before locking (Chromium writes cookies to disk on a timer, roughly every 30 s). The value is then protected by Chromium's own OS-level cookie encryption, and SQLite may keep a deleted row in free pages until they are reused. |
| Cookie store in memory | never | from arrival until locked (normally 5 s after the site goes quiet) |
| Extension memory | while a request is being processed | for as long as the cookie is locked: in DNR rules and the service worker |
| Outgoing requests | yes, to the site (that's the point) | yes, to the site |
| CookieJar's storage (`storage.local`) | never: only settings and lists of `domain|cookie name` | same |
| Logs, popup | never | never |

## How to check it's working

The popup shows how many cookies are locked in total and on the current site.
To see it for yourself:

### Firefox

1. Sign in to a site.
2. DevTools → **Storage** → **Cookies**. Login cookies keep their names, and
   their values start with `cl2.`.

### Chrome, Edge, Brave

Locked cookies **disappear** from DevTools → Application → Cookies. That is
expected: the original is deleted and the encrypted copy lives at the path
`/__cookiejar__/`, and DevTools only lists cookies for the paths of the page
you're on. To see the copies:

1. Sign in to a site, wait about 10 seconds, then open
   `https://<that site>/__cookiejar__/` in a new tab. The page itself will be
   a 404; that's fine.
2. DevTools → **Application** → **Cookies**. The `__cj__<name>` cookies are
   listed, with `cl2.` values. (A cookie whose original path wasn't `/` lives
   at `/__cookiejar__<path>`, so open that path instead.)
3. The original `<name>` cookie is gone from the list, yet the site still
   treats you as signed in. That is the DNR rule adding it to requests.

Or from the extension's own console: `chrome://extensions` → CookieJar →
*Inspect views: service worker* → Console:

```js
// Lists locked cookies: domain, name and the first characters of the ciphertext.
(await chrome.cookies.getAll({}))
  .filter((c) => c.name.startsWith("__cj__"))
  .map((c) => [c.domain, c.name.slice(6), c.value.slice(0, 12) + "…"])
```

This only reads names and ciphertext. As a rule, never paste code someone
sends you into a console; this snippet is here so you can read it first.

### Replay test (what a thief gets)

1. Copy a `__cj__<name>` value from step 2 above (Firefox: the `cl2.` value).
2. Send it to the site from outside the browser:

   ```bash
   curl -s -o /dev/null -w '%{http_code} %{redirect_url}\n' \
     -H 'Cookie: <name>=cl2.…' https://<site>/<a page that needs login>
   ```

3. You get the login page or a redirect to it. The same cookie in a second
   browser profile (with or without CookieJar) behaves the same way: only
   the profile that holds the key can turn it back into a session.

CI runs an automated version of this on every push ("stolen cookie is useless
elsewhere" in [`test/chrome-e2e.mjs`](test/chrome-e2e.mjs)).

## Screen sharing, screenshots and DevTools

Scammers ask people to open DevTools and share their screen, or to send a
screenshot or a HAR file. A login cookie works like a password, and the
Network panel shows the `Cookie` header your browser really sent.

| Place | Without CookieJar | With CookieJar |
|---|---|---|
| DevTools → Application/Storage → Cookies | real value | ciphertext only (Chromium: locked cookies aren't listed, see above) |
| `document.cookie`, console | hidden (HttpOnly) | hidden (HttpOnly) |
| DevTools → Network → request `Cookie` header, HAR export | real value | **nothing**: while DevTools is open on a tab, real values are kept out of that tab's requests |
| DevTools → Network → response `Set-Cookie` while you sign in | real value | **still visible**: the site sends it and Chromium doesn't let extensions change it. Don't sign in with DevTools open while sharing. |
| The CookieJar popup, logs | – | never shows or logs values |
| CookieJar's own service worker console | – | its in-memory rules contain real values. Never run commands someone sends you there. |

**DevTools guard** (on by default; *Settings → Hide login cookies from
DevTools*): CookieJar's DevTools page tells it which tab is being inspected.
While DevTools is open, that tab's requests carry no real login values
(Chromium: `excludedTabIds` on the rules; Firefox: the values are removed from
the header). The site in that tab acts as if you're signed out until you
close DevTools and reload. If it hands out a new anonymous session in the
meantime, CookieJar keeps your real one. A "CookieJar" panel in DevTools
explains this. Turn the guard off to debug a signed-in session, and don't
share your screen while it's off.

The guard takes about a second to switch on after DevTools opens (its
DevTools page has to load), so open DevTools before you start sharing, not
while. On Chromium, there's also the short window after a site sets a new
login cookie and before it's locked, when the browser sends the value
itself.

## Known limitations

Grouped by why they exist. Everything that could be fixed inside an
extension has been; what's left is either the price of the threat model or
something browsers don't let extensions see.

**What an extension can't protect against**

- **The key is on disk, in the profile.** See [Threat model](#threat-model).
  A stealer that copies the extension's IndexedDB as well as the cookie DB
  defeats CookieJar. Fixing this for real needs a key the operating system or
  hardware guards, which extensions can't reach (that's what
  [DBSC](#compared-with-dbsc-and-app-bound-encryption) is for).
- **Memory.** On Chromium decrypted values live in memory for as long as a
  cookie is locked, because the header rules hold them. On Firefox they exist
  only while a request is being sent.
- **Uninstalling without unlocking logs you out**, because the key goes with
  the extension and the cookie store still holds ciphertext. Browsers give an
  extension no chance to run when it's removed. Use *Unlock everything and
  pause* first.

**Things CookieJar can't see**

- **Extensions that only read cookies.** An extension that reads a site's
  login cookie through the `cookies` API, without its own server ever setting
  one (some web clippers, sidebars that embed a site), sees the ciphertext.
  Reading leaves no trace CookieJar could notice. Use *Don't protect this
  site* for that site. (Extensions whose servers *set* cookies, such as
  Bitwarden, are detected and left alone.)
- **The browser's own checks.** Requests the browser makes with your cookies
  outside any tab, such as Chrome's Google-account sign-in check, are hidden
  from extensions. If the browser keeps saying you're signed out of your
  Google account, use *Don't protect this site* on `google.com`.

**Chromium trade-offs** (Firefox rewrites headers directly and has none of
these). MV3 extensions can't edit a request's headers as it leaves, only
declare rules in advance, and those rules can't see a request's credentials
mode, your third-party-cookie setting or how a navigation started. Where that
makes an exact copy of the browser's behaviour impossible, CookieJar sends
less rather than more, or doesn't lock the cookie.

- **`SameSite=None` cookies aren't locked.** They exist to be sent cross-site
  (sign-in frames, single sign-on such as Microsoft 365's
  `login.microsoftonline.com` ↔ `office.com`), and whether the browser sends
  them there depends on things rules can't see. Locking them broke those
  sign-ins. Some important session cookies (Microsoft's `ESTSAUTH*`, for
  example) are therefore unprotected.
- **Session-only and short cookies aren't locked.** Cookies without an expiry
  are often rewritten on every response (GitHub's `_gh_sess`). A rule can
  only be swapped a moment after a new value arrives, so a request in that
  moment would carry the cookie twice, and sites like GitHub reject that.
  Values under 16 characters (`logged_in=yes`) aren't secrets.
- **SameSite=Strict cookies aren't added on typed URLs, bookmarks or
  reloads.** Rules see those navigations exactly like a link from another
  site (tested on Chrome 158), so the Strict cookie is held back. Sites still
  get their Lax session cookie there, which is what keeps you signed in.
- **Same-site requests with `credentials: "omit"` still get locked cookies.**
  A `fetch(url, {credentials: "omit"})` to a same-site sibling origin
  receives them, because rules can't see the credentials mode. The browser
  would have sent none.
- **The plaintext window.** A new cookie stays in the cookie store as the
  site set it until the site has been quiet (5 s, at most 10 minutes).
  Locking sooner sent duplicated cookies during sign-in redirects.
- **Rotation followed by an immediate redirect** can send the new value and
  then the old one in the same header for one request. Servers that take the
  first occurrence (almost all) are unaffected.
- **Rule cap:** about 500 sites' worth of locked cookies (cookies on the same
  host and path share rules); beyond that, new ones are left unlocked.
- **After a browser restart,** tabs that loaded a protected site before the
  rules were back are reloaded once. Rules that survived restarts would have
  to be written to disk in plaintext.

**Firefox only**

- **Cookies over about 3 KB** (chunked ASP.NET or NextAuth sessions, large
  JWTs) are left alone, because Firefox stores the ciphertext under the
  cookie's own name and encryption would take it past the browser's 4 KB
  limit. Chromium splits such cookies over two vault cookies and locks them.

**Not limitations, just scope**

- **Private/incognito windows** are skipped: their cookies are never written
  to disk, so there is nothing for a stealer to copy.
- **Partitioned (CHIPS) cookies** are skipped. They are third-party cookies
  kept per embedding site, not first-party logins.
- **Cross-site subresources** (third-party iframes, cross-site `fetch()`)
  don't get locked cookies on Chromium. Neither would they without
  CookieJar: only `SameSite=None` cookies go there, and those aren't locked.
- If a site misbehaves, choose *Don't protect this site* in the popup. Its
  cookies are restored, including ones it receives from its parent domain
  (excluding `www.example.com` also releases `Domain=example.com` cookies).

## Compared with DBSC and App-Bound Encryption

**[Device Bound Session Credentials (DBSC)](https://github.com/w3c/webappsec-dbsc)**
is the real fix: the browser proves possession of a TPM-backed key, and the
website checks the proof, so a stolen cookie is useless even with full disk
access. It needs every site to adopt it. CookieJar works today, on every
site, with no server changes, but its key isn't hardware-protected.

**Chrome's App-Bound Encryption** (Windows) encrypts the cookie DB with a key
that only Chrome's elevated service will release to Chrome itself. It raises
the bar for stealers that read the file, and stealers have shipped bypasses
(injecting into Chrome, or using its debugging interface). CookieJar's layer
sits on top: a stealer that defeats App-Bound Encryption still gets `cl2.`
values for locked cookies. On macOS and Linux, and in browsers without
App-Bound Encryption, CookieJar is the only per-profile layer above the OS
keychain.

| | CookieJar | App-Bound Encryption | DBSC |
|---|---|---|---|
| Needs site support | no | no | **yes** |
| Key protected by OS/hardware | no | yes (OS service) | yes (TPM) |
| Survives a full profile copy | no | depends | yes |
| Works on macOS / Linux / Firefox | yes | no | Chromium, TPM-equipped devices |

## Permissions, and why each one is needed

| Permission | Browser | Used for |
|---|---|---|
| `<all_urls>` host access | both | seeing and protecting login cookies on any site |
| `cookies` | both | reading the cookie store, writing vault copies, unlocking |
| `webRequest` | both | Firefox: rewriting headers. Chromium: observing `Set-Cookie`, site activity and the self-check (no blocking) |
| `webRequestBlocking` | Firefox | encrypting and decrypting in the header path |
| `declarativeNetRequestWithHostAccess` | Chromium | the session rules that put real values back |
| `storage` | both | settings, the excluded-site list, and lists of cookies not to lock |
| `alarms` | Chromium | rebuilding rules when a locked cookie expires |
| `tabs` | both | the current site in the popup; reloading tabs once after a restart |
| `devtools_page` | both | the DevTools guard |
| `incognito: not_allowed` | both | never runs in private windows |

No `scripting`, no content scripts, no remote code, no `externally_connectable`.
The extension makes no network requests of its own.

## Privacy

Everything happens on your device. No accounts, analytics, telemetry or
servers. The only things stored are the key, your settings, and lists of
`domain|cookie name` pairs (never values). See [PRIVACY.md](PRIVACY.md).

## Build and install

Needs only `bash` and `zip`; nothing is downloaded to build. (Tests need Node 20+.)

```bash
npm run build      # dist/chrome, dist/firefox, dist/cookiejar-{chrome,firefox}.zip
```

- **Chrome / Brave (141+):** `chrome://extensions` → Developer mode →
  *Load unpacked* → `dist/chrome`
- **Microsoft Edge (141+):** `edge://extensions` → Developer mode →
  *Load unpacked* → `dist/chrome` (same package as Chrome)
- **Firefox (142+):** `about:debugging#/runtime/this-firefox` →
  *Load Temporary Add-on* → `dist/firefox/manifest.json`

`build.sh` only copies `src/` and the right manifest; there is no bundler or
minifier, so what you load is the source you read. To check a store build,
unzip it and diff it against `src/`.

## Tests

CI ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) runs everything
below on every push and pull request, in Chrome for Testing and in Microsoft
Edge stable. Pushing a `v*` tag builds the zips and attaches them to a GitHub
Release.

```bash
npm test                                             # crypto + parsing unit tests
npm i --no-save puppeteer-core
CHROME_PATH=/path/to/chrome npm run test:chrome      # end-to-end (binds port 443)
CHROME_PATH=/path/to/chrome xvfb-run -a npm run test:devtools   # DevTools guard
CHROME_PATH=/path/to/chrome npm run test:extensions  # other extensions keep their cookies
CHROME_PATH=/path/to/chrome npm run test:flaws       # logic-flaw regressions
```

The end-to-end tests run a real local HTTPS site and check, among other
things:

- the stored cookie is ciphertext and the site still receives the real value
  (page loads, subdomains, `fetch()`, same-site and cross-site navigations,
  WebSockets, non-default ports);
- SameSite=Lax is respected cross-site and inside cross-site iframes; paths
  match on `/` boundaries; expired cookies stop being sent;
- rotation, sliding renewal and logout work; sessions survive a browser
  restart;
- **attacks:** a stolen value planted on another site is not decrypted there;
  a non-credentialed cross-site `fetch()` to an
  `Access-Control-Allow-Origin: *` endpoint carries no cookies; a copied
  cookie is useless in another browser;
- the DevTools guard keeps real values out of an inspected tab's requests;
- cookies set by another extension's own requests are left alone.
- cookies near the 4 KB limit are locked (split vault copies) and sent once;
  cookies sharing a rule keep going out when one of them is logged out.

There is no automated Firefox end-to-end test yet; contributions welcome.

## Project layout

```
src/crypto.js              key creation and storage, encrypt/decrypt, wire format
src/cookies.js             Set-Cookie / Cookie parsing, scopes, domain and path matching
src/common.js              settings, lock rules, vault naming, popup messages, DevTools guard
src/background-firefox.js  Firefox backend (blocking webRequest)
src/background-chrome.js   Chromium backend (vault cookies + DNR append rules)
src/popup.*                toolbar popup
src/devtools*              DevTools guard page and panel
manifests/                 per-browser manifest.json
test/                      unit tests and Chromium end-to-end tests
store/                     store listing text and screenshots
```

## Contributing and security reports

- Found a way to get a plaintext value out of what CookieJar stores, to make
  it send a cookie where the browser wouldn't, or a crypto mistake? Please
  report it privately: **Security → Report a vulnerability**. See
  [SECURITY.md](SECURITY.md).
- A site broke? Open an issue with the *Site broken* template.
- Code: see [CONTRIBUTING.md](CONTRIBUTING.md). The one rule that matters most
  is to keep this README's threat model and limitations accurate when
  behaviour changes.

## License

MIT. Use it, fork it, ship it.
