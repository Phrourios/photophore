"use strict";
// Photophore scorecard, browser side.
// Passwords are hashed here. Only a 5-char SHA-1 prefix goes to HIBP.

async function sha1Hex(text) {
  const buf = await crypto.subtle.digest("SHA-1", new TextEncoder().encode(text));
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("")
    .toUpperCase();
}

async function breachCount(password) {
  const hash = await sha1Hex(password);
  const resp = await fetch("https://api.pwnedpasswords.com/range/" + hash.slice(0, 5));
  if (!resp.ok) throw new Error("breach lookup failed (HTTP " + resp.status + ")");
  const text = await resp.text();
  const suffix = hash.slice(5);
  for (const line of text.trim().split("\n")) {
    const parts = line.split(":");
    if (parts[0] === suffix) return parseInt(parts[1], 10) || 1;
  }
  return 0;
}

// Small, honest strength estimator. Not zxcvbn; see docs/DESIGN.md.
function strengthLevel(pw) {
  if (!pw) return "weak";
  let score = 0;
  if (pw.length >= 16) score += 3;
  else if (pw.length >= 12) score += 2;
  else if (pw.length >= 8) score += 1;
  if (/[a-z]/.test(pw)) score++;
  if (/[A-Z]/.test(pw)) score++;
  if (/[0-9]/.test(pw)) score++;
  if (/[^a-zA-Z0-9]/.test(pw)) score++;
  if (/(.)\1\1/.test(pw)) score--;
  const common = ["password", "123456", "qwerty", "letmein", "welcome", "admin", "monkey", "dragon", "iloveyou"];
  const low = pw.toLowerCase();
  if (common.some((c) => low.includes(c))) score -= 2;
  if (score >= 6) return "strong";
  if (score >= 4) return "moderate";
  return "weak";
}

function webrtcCheck() {
  return new Promise((resolve) => {
    const ips = new Set();
    let done = false;
    const finish = () => {
      if (!done) {
        done = true;
        resolve({ exposed: ips.size > 0, ips: ips.size });
      }
    };
    setTimeout(finish, 1200);
    let pc;
    try {
      pc = new RTCPeerConnection({ iceServers: [] });
    } catch (e) {
      resolve({ exposed: false, ips: 0 });
      return;
    }
    pc.onicecandidate = (e) => {
      if (!e.candidate) {
        finish();
        return;
      }
      const m = e.candidate.match(/(\d{1,3}\.){3}\d{1,3}/);
      if (m) ips.add(m[0]);
    };
    pc.createDataChannel("probe");
    pc.createOffer().then((o) => pc.setLocalDescription(o)).catch(finish);
  });
}

async function canvasHash() {
  try {
    const c = document.createElement("canvas");
    c.width = 240;
    c.height = 40;
    const ctx = c.getContext("2d");
    ctx.textBaseline = "top";
    ctx.font = "14px Arial";
    ctx.fillStyle = "#069";
    ctx.fillText("Photophore probe, 0123456789", 2, 2);
    ctx.strokeStyle = "#f23";
    ctx.strokeRect(4, 18, 80, 12);
    const url = c.toDataURL();
    const buf = await crypto.subtle.digest("SHA-1", new TextEncoder().encode(url));
    return Array.from(new Uint8Array(buf))
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("")
      .slice(0, 12);
  } catch (e) {
    return "";
  }
}

// Heuristic, documented as such: the more trackable surface the browser
// exposes, the worse the class.
async function fingerprintCheck() {
  const parts = [];
  let uniqueFlags = 0;
  const ch = await canvasHash();
  if (ch) parts.push("canvas:" + ch);
  const screen = screen.width + "x" + screen.height + "@" + screen.colorDepth;
  parts.push("screen:" + screen);
  const commonScreens = ["1920x1080", "1366x768", "2560x1440", "1536x864", "1280x720", "390x844", "430x932"];
  if (!commonScreens.includes(screen.split("@")[0])) uniqueFlags++;
  if (navigator.hardwareConcurrency && ![2, 4, 8, 12, 16].includes(navigator.hardwareConcurrency)) uniqueFlags++;
  parts.push("tz:" + Intl.DateTimeFormat().resolvedOptions().timeZone);
  parts.push("lang:" + (navigator.languages || []).join(","));
  let cls = "common";
  if (ch && uniqueFlags >= 2) cls = "unique";
  else if (ch || uniqueFlags >= 1) cls = "moderate";
  return { class: cls, components: parts };
}

function esc(s) {
  return String(s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
}

function render(data) {
  const out = document.getElementById("results");
  let html = '<h2>Score: ' + data.score + "/100</h2>";
  html += '<p class="muted">Skipped checks earn zero and lower the ceiling. Fill the fields above to raise it.</p>';
  html += "<table><thead><tr><th>Check</th><th>Status</th><th>Detail</th><th>Points</th></tr></thead><tbody>";
  for (const c of data.checks) {
    html +=
      "<tr><td>" + esc(c.name) + '</td><td><span class="badge ' + esc(c.status) + '">' + esc(c.status) +
      "</span></td><td>" + esc(c.detail) + "</td><td class='num'>" + c.points + "</td></tr>";
  }
  html += "</tbody></table>";
  out.innerHTML = html;
}

async function runAudit() {
  const btn = document.getElementById("run");
  const out = document.getElementById("results");
  btn.disabled = true;
  out.innerHTML = "<p>Running checks...</p>";
  try {
    const passwords = document.getElementById("passwords").value
      .split("\n")
      .map((s) => s.trim())
      .filter(Boolean)
      .slice(0, 10);
    let breached = 0;
    let lookupFailed = false;
    for (const pw of passwords) {
      try {
        if ((await breachCount(pw)) > 0) breached++;
      } catch (e) {
        lookupFailed = true;
      }
    }
    const rank = { weak: 0, moderate: 1, strong: 2 };
    const best = passwords.reduce((acc, pw) => {
      const lvl = strengthLevel(pw);
      return rank[lvl] > rank[acc] ? lvl : acc;
    }, "weak");
    const browser = {
      breach: { checked: passwords.length, breached, lookup_failed: lookupFailed },
      strength: { level: passwords.length ? best : "" },
      webrtc: await webrtcCheck(),
      fingerprint: await fingerprintCheck(),
    };
    const resp = await fetch("/api/scorecard/run", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": CSRF },
      body: JSON.stringify({
        browser,
        email: document.getElementById("email").value.trim(),
        domain: document.getElementById("domain").value.trim(),
      }),
    });
    if (!resp.ok) throw new Error("audit failed (HTTP " + resp.status + ")");
    render(await resp.json());
  } catch (e) {
    out.innerHTML = '<p class="error">' + esc(e.message) + "</p>";
  }
  btn.disabled = false;
}

async function saveKey(remove) {
  const status = document.getElementById("key-status");
  const key = remove ? "" : document.getElementById("hibp-key").value.trim();
  const resp = await fetch("/api/scorecard/hibp-key", {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-CSRF-Token": CSRF },
    body: JSON.stringify({ key }),
  });
  status.textContent = resp.ok ? (remove ? "removed" : "saved") : "failed (HTTP " + resp.status + ")";
}

document.getElementById("run").addEventListener("click", runAudit);
document.getElementById("save-key").addEventListener("click", () => saveKey(false));
document.getElementById("clear-key").addEventListener("click", () => saveKey(true));