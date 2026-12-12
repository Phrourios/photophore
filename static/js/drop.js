"use strict";
// Photophore drop, uploader side. Encryption happens here, in this browser.

function b64url(bytes) {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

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
    ["encrypt", "decrypt"]
  );
}

async function encryptFile(file, key) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, await file.arrayBuffer());
  const out = new Uint8Array(12 + ct.byteLength);
  out.set(iv, 0);
  out.set(new Uint8Array(ct), 12);
  return out;
}

const status = (msg, err) => {
  const el = document.getElementById("drop-result");
  el.innerHTML = '<p class="' + (err ? "error" : "muted") + '">' + msg + "</p>";
};

document.querySelectorAll('input[name="mode"]').forEach((radio) =>
  radio.addEventListener("change", () => {
    document.getElementById("password-label").style.display =
      document.querySelector('input[name="mode"]:checked').value === "password" ? "block" : "none";
  })
);

document.getElementById("drop-file").addEventListener("change", (e) => {
  const f = e.target.files[0];
  const nameEl = document.getElementById("drop-name");
  if (f && !nameEl.value) nameEl.value = f.name;
});

document.getElementById("drop-upload").addEventListener("click", async () => {
  const file = document.getElementById("drop-file").files[0];
  const name = document.getElementById("drop-name").value.trim() || (file ? file.name : "");
  const mode = document.querySelector('input[name="mode"]:checked').value;
  const password = document.getElementById("drop-password").value;
  const expires = document.getElementById("drop-expires").value;
  const maxDl = document.getElementById("drop-max").value;

  if (!file) return status("Choose a file first.", true);
  if (!name) return status("Name it something.", true);
  if (mode === "password" && password.length < 8) return status("Use a password of at least 8 characters.", true);

  status("Encrypting...");
  try {
    let key, saltHex = "", body;
    if (mode === "key") {
      key = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
      body = await encryptFile(file, key);
    } else {
      const salt = crypto.getRandomValues(new Uint8Array(16));
      saltHex = b64url(salt);
      key = await deriveKey(password, salt, KDF_ITERS);
      body = await encryptFile(file, key);
    }

    status("Uploading ciphertext...");
    const params = new URLSearchParams({ name, mode, mime: file.type || "application/octet-stream", expires_in: expires, max_downloads: maxDl });
    if (mode === "password") params.set("kdf_salt", saltHex);
    const resp = await fetch("/api/drop?" + params.toString(), {
      method: "POST",
      headers: { "X-CSRF-Token": CSRF },
      body,
    });
    if (!resp.ok) {
      const err = await resp.json().catch(() => ({}));
      throw new Error(err.error || "upload failed (HTTP " + resp.status + ")");
    }
    const data = await resp.json();
    const origin = location.origin;

    let html = "<h2>Link ready</h2>";
    if (mode === "key") {
      const raw = await crypto.subtle.exportKey("raw", key);
      const link = origin + data.url + "#" + b64url(new Uint8Array(raw));
      html += '<p class="muted">Copy this now. The key is in the link fragment and is not stored anywhere. It cannot be shown again.</p>';
      html += '<textarea id="share-link" rows="3" readonly onclick="this.select()">' + link + "</textarea>";
      html += '<p><button id="copy-link" type="button">Copy link</button></p>';
    } else {
      const link = origin + data.url;
      html += '<p class="muted">Share the link and the password through separate channels. The password is never stored.</p>';
      html += '<textarea id="share-link" rows="2" readonly onclick="this.select()">' + link + "</textarea>";
      html += '<p><button id="copy-link" type="button">Copy link</button></p>';
    }
    document.getElementById("drop-result").innerHTML = html;
    document.getElementById("copy-link").addEventListener("click", () =>
      navigator.clipboard.writeText(document.getElementById("share-link").value)
    );
  } catch (e) {
    status(esc(e.message), true);
  }
});

function esc(s) {
  return String(s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
}

// delete buttons
document.querySelectorAll("[data-delete]").forEach((btn) =>
  btn.addEventListener("click", async () => {
    if (!confirm("Delete this drop? The ciphertext is erased.")) return;
    const resp = await fetch("/api/drop/" + btn.dataset.delete, {
      method: "DELETE",
      headers: { "X-CSRF-Token": CSRF },
    });
    if (resp.ok) location.reload();
    else alert("Delete failed (HTTP " + resp.status + ")");
  })
);