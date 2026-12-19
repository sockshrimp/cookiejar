# Contributing

Contributions are welcome. CookieJar is MIT-licensed and will stay free.

## Getting started

```bash
npm test                 # unit tests (Node 20+)
npm run build            # dist/chrome and dist/firefox
```

Load `dist/chrome` via `chrome://extensions` → *Load unpacked*, or
`dist/firefox/manifest.json` via `about:debugging` → *Load Temporary Add-on*.

The end-to-end test needs Chrome for Testing and port 443:

```bash
npx @puppeteer/browsers install chrome@stable
npm i --no-save puppeteer-core
sudo env "PATH=$PATH" CHROME_PATH=/path/to/chrome npm run test:chrome
```

## Guidelines

- No network requests, analytics, or remote code. Everything stays local.
- No dependencies in the shipped extension; plain JavaScript modules only.
- Changes to the Chrome backend should come with an end-to-end check in
  `test/chrome-e2e.mjs`.
- Keep the README's "honest limits" section accurate when behaviour changes.

## Good first issues

- An end-to-end test for Firefox (e.g. with Selenium + geckodriver).
- Translations of the popup and store listing.

## Releasing (maintainers)

1. Bump `version` in `package.json` and both files in `manifests/`.
2. Push a tag like `v0.4.2`. The Release workflow builds and attaches
   `cookiejar-chrome.zip` and `cookiejar-firefox.zip`.
3. Upload them:
   - Chrome Web Store (one-time $5 developer fee): `cookiejar-chrome.zip`.
   - Microsoft Edge Add-ons (free, via Partner Center): the same Chrome zip.
   - Firefox Add-ons (free): `cookiejar-firefox.zip`, plus a source zip
     (`git archive -o source.zip HEAD`).

Listing text, permission justifications and the Edge notes are in
[`store/listing.md`](store/listing.md).
