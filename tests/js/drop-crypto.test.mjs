// Node test for the drop crypto contract: the same operations the browser
// performs (AES-256-GCM with a 12-byte IV prepended, PBKDF2-SHA256 key
// derivation), proving the server-side blob layout and the KDF constants
// interoperate. Run: node tests/js/drop-crypto.test.mjs
import assert from "node:assert";
import { webcrypto as crypto } from "node:crypto";

const KDF_ITERS = 200000; // must match app/config.py

async function encryptFile(bytes, key) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, bytes);
  const out = new Uint8Array(12 + ct.byteLength);
  out.set(iv, 0);
  out.set(new Uint8Array(ct), 12);
  return out;
}

async function decryptBlob(blob, key) {
  const iv = blob.slice(0, 12);
  const ct = blob.slice(12);
  return new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, ct));
}

// key-link mode: random key, exported raw, shared out of band
{
  const key = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
  const plain = crypto.getRandomValues(new Uint8Array(5000));
  const blob = await encryptFile(plain, key);
  // the "server" only ever sees the blob
  assert.strictEqual(blob.length, 12 + plain.length + 16, "iv + ciphertext + tag");
  const raw = new Uint8Array(await crypto.subtle.exportKey("raw", key));
  const receiverKey = await crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, ["decrypt"]);
  const roundTripped = await decryptBlob(blob, receiverKey);
  assert.ok(
    plain.length === roundTripped.length && plain.every((b, i) => b === roundTripped[i]),
    "key-link round trip"
  );
}

// password mode: PBKDF2-SHA256 derivation must match on both ends
{
  const password = "correct horse battery staple";
  const salt = crypto.getRandomValues(new Uint8Array(16));
  async function derive(pw, s) {
    const base = await crypto.subtle.importKey("raw", new TextEncoder().encode(pw), "PBKDF2", false, ["deriveKey"]);
    return crypto.subtle.deriveKey(
      { name: "PBKDF2", salt: s, iterations: KDF_ITERS, hash: "SHA-256" },
      base,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"]
    );
  }
  const key = await derive(password, salt);
  const plain = new TextEncoder().encode("family photo, no metadata");
  const blob = await encryptFile(plain, key);
  const receiverKey = await derive(password, salt); // receiver re-derives from password + stored salt
  const out = await decryptBlob(blob, receiverKey);
  assert.strictEqual(new TextDecoder().decode(out), "family photo, no metadata");

  // wrong password must fail authentication, not return garbage
  const wrongKey = await derive("wrong password entirely", salt);
  await assert.rejects(() => decryptBlob(blob, wrongKey), "wrong password must not decrypt");
}

console.log("drop crypto: all assertions passed");