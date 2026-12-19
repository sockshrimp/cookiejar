// Like Bitwarden's ApiService: fetches its server with credentials: "include".
// The test calls api() inside this worker through the DevTools protocol.
globalThis.api = (url) => fetch(url, { credentials: "include" }).then((r) => r.text());
