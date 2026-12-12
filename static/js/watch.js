"use strict";
// Photophore watch page logic.

document.getElementById("w-add").addEventListener("click", async () => {
  const body = {
    kind: document.getElementById("w-kind").value,
    value: document.getElementById("w-value").value.trim(),
    label: document.getElementById("w-label").value.trim(),
  };
  const status = document.getElementById("w-add-status");
  const resp = await fetch("/api/watch/targets", {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-CSRF-Token": CSRF },
    body: JSON.stringify(body),
  });
  if (resp.ok) {
    location.reload();
  } else {
    const err = await resp.json().catch(() => ({}));
    status.textContent = err.error || "failed (HTTP " + resp.status + ")";
  }
});

document.querySelectorAll("[data-del]").forEach((btn) =>
  btn.addEventListener("click", async () => {
    if (!confirm("Stop watching this target? Its history goes with it.")) return;
    const resp = await fetch("/api/watch/targets/" + btn.dataset.del, {
      method: "DELETE",
      headers: { "X-CSRF-Token": CSRF },
    });
    if (resp.ok) location.reload();
  })
);

document.getElementById("w-run").addEventListener("click", async () => {
  const btn = document.getElementById("w-run");
  const status = document.getElementById("w-run-status");
  btn.disabled = true;
  status.textContent = "running...";
  try {
    const resp = await fetch("/api/watch/run", {
      method: "POST",
      headers: { "X-CSRF-Token": CSRF },
    });
    if (!resp.ok) throw new Error("HTTP " + resp.status);
    const data = await resp.json();
    let msg = data.checked + " checked, " + data.events + " new finding(s).";
    for (const s of data.skipped) msg += " Skipped " + s.target + ": " + s.why + ".";
    status.textContent = msg;
    if (data.events > 0) setTimeout(() => location.reload(), 1200);
  } catch (e) {
    status.textContent = "run failed: " + e.message;
  }
  btn.disabled = false;
});