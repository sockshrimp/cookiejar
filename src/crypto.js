// CookieJar crypto: one AES-256-GCM key per browser profile.
//
// The key is generated inside the browser with WebCrypto and marked
// non-extractable, so extension code (and anything that hijacks it) cannot
// export the raw key bytes through the API. It is persisted in the
// extension's own IndexedDB so it survives restarts.
//
// Encrypted cookie values look like:  cl2.<base64url(iv || ciphertext+tag)>
//
// The cookie's name and its *scope* (Secure flag, host-only or Domain=, and
// the domain itself; see cookieScope() in cookies.js) are bound in as AES-GCM
// "additional data". A value therefore only decrypts for the same cookie name
// on the same site it was issued for. Without the scope, someone holding a
// stolen jar could plant a stolen value as a cookie on their own site and the
// extension would decrypt it and send them the plaintext.
//
// "cl1." values (v0.1.0) were bound to the name only. They are still
// recognised as ours but never decrypted, so they are dropped or deleted.

export const PREFIX = "cl2.";
const LEGACY_PREFIXES = ["cl1."];

const DB_NAME = "cookiejar";
const STORE = "keys";
const KEY_ID = "profile-key-v1";

let keyPromise = null;

function openDb() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, 1);
    req.onupgradeneeded = () => req.result.createObjectStore(STORE);
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

function idb(db, mode, fn) {
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE, mode);
    const req = fn(tx.objectStore(STORE));
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function loadOrCreateKey() {
  const db = await openDb();
  let key = await idb(db, "readonly", (s) => s.get(KEY_ID));
  if (!key) {
    key = await crypto.subtle.generateKey(
      { name: "AES-GCM", length: 256 },
      false, // non-extractable
      ["encrypt", "decrypt"]
    );
    await idb(db, "readwrite", (s) => s.put(key, KEY_ID));
  }
  db.close();
  return key;
}

/** Returns the profile key, creating it on first use. */
export function getKey() {
  if (!keyPromise) {
    keyPromise = loadOrCreateKey().catch((e) => {
      keyPromise = null;
      throw e;
    });
  }
  return keyPromise;
}

/** For tests: use a caller-supplied key instead of IndexedDB. */
export function setKeyForTesting(key) {
  keyPromise = Promise.resolve(key);
}

// --- base64url (cookie-safe: only A-Z a-z 0-9 - _) ---
function toB64u(bytes) {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function fromB64u(str) {
  const b64 = str.replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(b64 + "===".slice((b64.length + 3) % 4));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

const enc = new TextEncoder();
const dec = new TextDecoder();

export function isEncrypted(value) {
  return typeof value === "string" &&
    (value.startsWith(PREFIX) || LEGACY_PREFIXES.some((p) => value.startsWith(p)));
}

/** Length of encryptValue()'s output for a value of `bytes` UTF-8 bytes. */
export function encryptedLength(bytes) {
  return PREFIX.length + Math.ceil(((12 + bytes + 16) * 8) / 6);
}

export function isLegacy(value) {
  return typeof value === "string" && LEGACY_PREFIXES.some((p) => value.startsWith(p));
}

function aad(name, scope) {
  if (typeof scope !== "string" || !scope) throw new Error("cookie scope required");
  return enc.encode(`cl2\0${name}\0${scope}`);
}

/**
 * Encrypts a cookie value. `name` and `scope` are authenticated but not
 * encrypted; decryption needs the exact same pair.
 */
export async function encryptValue(name, value, scope) {
  const key = await getKey();
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: aad(name, scope) },
      key,
      enc.encode(value)
    )
  );
  const packed = new Uint8Array(iv.length + ct.length);
  packed.set(iv, 0);
  packed.set(ct, iv.length);
  return PREFIX + toB64u(packed);
}

/**
 * Decrypts a value made by encryptValue. `scopes` is the scope, or a list of
 * scopes, the value is allowed to belong to (the first that verifies wins).
 * Returns null if the value was not made by this browser's key for this
 * cookie name and scope (tampered, stolen, planted on another site, legacy,
 * or corrupt). Plain values are returned unchanged.
 */
export async function decryptValue(name, value, scopes) {
  if (!isEncrypted(value)) return value;
  if (isLegacy(value)) return null;
  const list = Array.isArray(scopes) ? scopes : [scopes];
  let packed;
  try {
    packed = fromB64u(value.slice(PREFIX.length));
  } catch {
    return null;
  }
  if (packed.length < 12 + 16) return null;
  const key = await getKey();
  for (const scope of list) {
    try {
      const pt = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: packed.subarray(0, 12), additionalData: aad(name, scope) },
        key,
        packed.subarray(12)
      );
      return dec.decode(pt);
    } catch {
      // wrong scope / not ours: try the next one
    }
  }
  return null;
}
