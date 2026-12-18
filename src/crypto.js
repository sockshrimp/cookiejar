// CookieLock crypto: one AES-256-GCM key per browser profile.
//
// The key is generated inside the browser with WebCrypto and marked
// non-extractable, so extension code (and anything that hijacks it) cannot
// export the raw key bytes through the API. It is persisted in the
// extension's own IndexedDB so it survives restarts.
//
// Encrypted cookie values look like:  cl1.<base64url(iv || ciphertext+tag)>
// The cookie name is bound in as AES-GCM "additional data", so an encrypted
// value cannot be copied from one cookie name to another.

export const PREFIX = "cl1.";

const DB_NAME = "cookielock";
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
  return typeof value === "string" && value.startsWith(PREFIX);
}

/** Encrypts a cookie value. `name` is authenticated but not encrypted. */
export async function encryptValue(name, value) {
  const key = await getKey();
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: enc.encode(name) },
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
 * Decrypts a value made by encryptValue. Returns null if the value was not
 * made by this browser's key (tampered, stolen from elsewhere, or corrupt).
 */
export async function decryptValue(name, value) {
  if (!isEncrypted(value)) return value;
  try {
    const key = await getKey();
    const packed = fromB64u(value.slice(PREFIX.length));
    if (packed.length < 12 + 16) return null;
    const pt = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: packed.subarray(0, 12), additionalData: enc.encode(name) },
      key,
      packed.subarray(12)
    );
    return dec.decode(pt);
  } catch {
    return null;
  }
}
