# Security policy

CookieLock is a security tool, so bugs that weaken it matter. Thank you for
looking.

## Reporting a vulnerability

Please **don't open a public issue** for a vulnerability. Use GitHub's private
reporting instead: **Security → Report a vulnerability** on this repository.

Useful details: browser and version, what an attacker needs (local malware,
a malicious website, another extension, network position), and steps to
reproduce. We aim to reply within a week.

## In scope

- Ways to recover a plaintext cookie value from what CookieLock stores on disk
  without breaking into the browser process or copying the extension's key.
- A website or page script being able to read or influence decrypted values.
- CookieLock sending a cookie somewhere the browser normally would not
  (wrong site, wrong SameSite context, HTTP instead of HTTPS).
- Crypto mistakes (IV reuse, missing authentication, weak key generation).

## Known and accepted (see README "What it protects against")

- Malware running as the user that copies the whole browser profile, including
  the extension's IndexedDB, or reads browser memory.
- Malicious extensions with cookie permissions.
