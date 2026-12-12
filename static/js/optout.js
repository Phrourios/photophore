"use strict";
// Photophore opt-out page logic.

const FIELDS = ["full_name", "address", "city", "state", "zip", "email", "phone", "notes"];

document.getElementById("save-profile").addEventListener("click", async () => {
  const body = {};
  for (const f of FIELDS) body[f] = document.getElementById("p-" + f).value;
  const resp = await fetch("/api/optout/profile", {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-CSRF-Token": CSRF },
    body: JSON.stringify(body),
  });
  document.getElementById("profile-status").textContent = resp.ok ? "saved" : "failed (HTTP " + resp.status + ")";
});

async function post(path, body) {
  const resp = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-CSRF-Token": CSRF },
    body: JSON.stringify(body || {}),
  });
  return resp;
}

document.querySelectorAll("[data-status]").forEach((btn) =>
  btn.addEventListener("click", async () => {
    const resp = await post("/api/optout/" + btn.dataset.status + "/status", { status: btn.dataset.value });
    if (resp.ok) {
      const el = document.getElementById("st-" + btn.dataset.status);
      el.textContent = btn.dataset.value;
      el.className = "badge " + btn.dataset.value;
    }
  })
);

document.querySelectorAll("[data-letter]").forEach((btn) =>
  btn.addEventListener("click", async () => {
    const resp = await post("/api/optout/" + btn.dataset.letter + "/letter");
    const area = document.getElementById("letter-area");
    const ta = document.getElementById("letter-text");
    if (resp.ok) {
      ta.value = (await resp.json()).letter;
      area.style.display = "block";
      area.scrollIntoView({ behavior: "smooth" });
    } else {
      const err = await resp.json().catch(() => ({}));
      alert(err.error || "Letter failed (HTTP " + resp.status + ")");
    }
  })
);

document.getElementById("copy-letter").addEventListener("click", () =>
  navigator.clipboard.writeText(document.getElementById("letter-text").value)
);