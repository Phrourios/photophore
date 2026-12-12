"use strict";
// Photophore drop, receiver side. Decryption happens here, in this browser.

function fromB64url(s) {
  s = s.replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4) s += "=";
  return Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
}

async function deriveKey(password, saltBytes, iters) {
  const base = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt: saltBytes, iterations: iters, hash: "SHA-256" },
    base,
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"]
  );
}

const statusEl = document.getElementById("status");
const status = (msg, err) => {
  statusEl.innerHTML = '<p class="' + (err ? "error" : "muted") + '">' + msg + "</p>";
};

// The receiver needs the KDF salt for password drops. It is not secret, so
// the server exposes it; the encryption key itself is never sent.
async function getSalt() {
  const resp = await fetch("/api/drop/" + TOKEN + "/meta");
  if (!resp.ok) throw new Error("meta failed (HTTP " + resp.status + ")");
  return (await resp.json()).kdf_salt;
}

async function doUnlock() {
  try {
    let key;
    if (MODE === "password") {
      const pw = document.getElementById("pw").value;
      if (!pw) return status("Enter the password.", true);
      const saltHex = await getSalt();
      key = await deriveKey(pw, fromB64url(saltHex), KDF_ITERS);
    } else {
      let keyStr = document.getElementById("key").value.trim();
      if (!keyStr && location.hash.length > 1) keyStr = location.hash.slice(1);
      if (!keyStr) return status("Paste the key you were given, or open the full link with the # fragment.", true);
      const raw = fromB64url(keyStr);
      key = await crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, ["decrypt"]);
    }

    status("Fetching ciphertext...");
    const resp = await fetch("/api/drop/" + TOKEN + "/blob");
    if (!resp.ok) {
      const err = await resp.json().catch(() => ({}));
      throw new Error(err.error === "expired" ? "This link has expired." : err.error === "download limit reached" ? "Download limit reached." : "Fetch failed (HTTP " + resp.status + ")");
    }
    const buf = new Uint8Array(await resp.arrayBuffer());
    const iv = buf.slice(0, 12);
    const ct = buf.slice(12);

    status("Decrypting...");
    const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, ct);

    const blob = new Blob([plain]);
    const url = URL.createObjectURL(blob);
    document.getElementById("download-area").innerHTML =
      '<p>Decrypted in your browser.</p><a class="button" id="save" download>Save file</a>';
    const a = document.getElementById("save");
    a.href = url;
    a.click();
    status("");
  } catch (e) {
    status("Could not decrypt. Wrong password or key, or the file is corrupt. (" + e.message + ")", true);
  }
}

document.getElementById("unlock").addEventListener("click", doUnlock);
// auto-unlock for key links that carry the fragment
if (MODE !== "password" && location.hash.length > 1) {
  document.getElementById("key").value = "";
  doUnlock();
}