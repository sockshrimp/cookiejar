# Security policy

CookieJar is a security tool, so bugs that weaken it matter. Thank you for
looking.

## Reporting a vulnerability

Please **don't open a public issue** for a vulnerability. Use GitHub's private
reporting instead: **Security → Report a vulnerability** on this repository.

Useful details: browser and version, what an attacker needs (local malware,
a malicious website, another extension, network position), and steps to
reproduce. We aim to reply within a week.

## In scope

- Ways to recover a plaintext cookie value from what CookieJar stores on disk
  without breaking into the browser process or copying the extension's key.
- A website or page script being able to read or influence decrypted values.
- CookieJar sending a cookie somewhere the browser normally would not
  (wrong site, wrong SameSite context, HTTP instead of HTTPS).
- Crypto mistakes (IV reuse, missing authentication, weak key generation).

## Known and accepted

These are documented in the README's
[Threat model](README.md#threat-model) and
[Known limitations](README.md#known-limitations), and are not treated as
vulnerabilities unless you find a cheaper way to do them than described there:

- Malware running as the user that copies the whole browser profile,
  including the extension's IndexedDB (where the key is stored), or reads
  browser memory.
- Session riding through the user's running browser (CDP, UI automation).
- Malicious extensions with cookie or host permissions.
- The Chromium-only gaps listed in the README (`SameSite=None` and
  session-only cookies aren't locked, the plaintext window before locking,
  `credentials: "omit"` on same-site requests, and so on).
- Rollback of a cookie to an older ciphertext by someone who already holds
  that ciphertext and can write cookies for its scope.

## Supported versions

Only the latest release gets fixes.
