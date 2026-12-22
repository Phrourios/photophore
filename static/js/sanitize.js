"use strict";
// Photophore sanitize page logic. Everything here runs on this device.
import { stripJpeg, stripPng, sniff } from "/static/js/sanitize-core.js";

function fmtSize(n) {
  if (n < 1024) return n + " B";
  if (n < 1024 * 1024) return (n / 1024).toFixed(1) + " KB";
  return (n / (1024 * 1024)).toFixed(2) + " MB";
}

function esc(s) {
  return String(s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
}

async function canvasFallback(file) {
  // Re-encode through a canvas: drops every metadata container, but lossy
  // and animation is lost. Only for formats we do not strip natively.
  const bmp = await createImageBitmap(file);
  const c = document.createElement("canvas");
  c.width = bmp.width;
  c.height = bmp.height;
  c.getContext("2d").drawImage(bmp, 0, 0);
  const blob = await new Promise((r) => c.toBlob(r, "image/png"));
  return blob;
}

async function processFile(file) {
  const buf = new Uint8Array(await file.arrayBuffer());
  const kind = sniff(buf);
  let outBlob = null;
  let method = "";
  if (kind === "jpeg") {
    const stripped = stripJpeg(buf);
    if (stripped) {
      outBlob = new Blob([stripped], { type: "image/jpeg" });
      method = "native strip (image data identical)";
    }
  } else if (kind === "png") {
    const stripped = stripPng(buf);
    if (stripped) {
      outBlob = new Blob([stripped], { type: "image/png" });
      method = "native strip (image data identical)";
    }
  }
  if (!outBlob) {
    outBlob = await canvasFallback(file);
    method = "re-encoded in browser (lossy, no animation)";
  }
  return { outBlob, method };
}

async function handleFiles(files) {
  const list = document.getElementById("filelist");
  for (const file of files) {
    const row = document.createElement("div");
    row.className = "filerow";
    row.textContent = file.name + " (" + fmtSize(file.size) + ")...";
    list.appendChild(row);
    try {
      const { outBlob, method } = await processFile(file);
      const url = URL.createObjectURL(outBlob);
      const base = file.name.replace(/\.[^.]+$/, "");
      const ext = outBlob.type === "image/png" ? "png" : "jpg";
      row.innerHTML =
        "<strong>" + esc(file.name) + "</strong> " + fmtSize(file.size) + " &rarr; " + fmtSize(outBlob.size) +
        ' <span class="muted">' + esc(method) + '</span> ' +
        '<a class="button" download="' + esc(base) + "-clean." + ext + '" href="' + esc(url) + '">Download clean</a>';
    } catch (e) {
      row.innerHTML = "<strong>" + esc(file.name) + "</strong> <span class=\"error\">failed: " + esc(e.message) + "</span>";
    }
  }
}

document.getElementById("files").addEventListener("change", (e) => handleFiles(e.target.files));

// --- redaction ---
const canvas = document.getElementById("redact-canvas");
const ctx = canvas.getContext("2d");
let img = null;
let rects = []; // in image coordinates
let drag = null;

function drawAll() {
  if (!img) return;
  const scale = canvas.width / img.width;
  ctx.clearRect(0, 0, canvas.width, canvas.height);
  ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
  ctx.fillStyle = "rgba(0,0,0,0.85)";
  for (const r of rects.concat(drag && drag.live ? [drag.live] : [])) {
    ctx.fillRect(r.x * scale, r.y * scale, r.w * scale, r.h * scale);
  }
  document.getElementById("rect-count").textContent = rects.length;
}

function pos(e) {
  const rect = canvas.getBoundingClientRect();
  const scale = img.width / canvas.width;
  return {
    x: Math.max(0, Math.min(img.width, (e.clientX - rect.left) * scale)),
    y: Math.max(0, Math.min(img.height, (e.clientY - rect.top) * scale)),
  };
}

canvas.addEventListener("pointerdown", (e) => {
  if (!img) return;
  canvas.setPointerCapture(e.pointerId);
  const p = pos(e);
  drag = { start: p, live: { x: p.x, y: p.y, w: 0, h: 0 } };
  e.preventDefault();
});
canvas.addEventListener("pointermove", (e) => {
  if (!drag) return;
  const p = pos(e);
  drag.live = {
    x: Math.min(drag.start.x, p.x),
    y: Math.min(drag.start.y, p.y),
    w: Math.abs(p.x - drag.start.x),
    h: Math.abs(p.y - drag.start.y),
  };
  drawAll();
});
canvas.addEventListener("pointerup", () => {
  if (!drag) return;
  if (drag.live.w > 2 && drag.live.h > 2) rects.push(drag.live);
  drag = null;
  drawAll();
});

document.getElementById("redact-file").addEventListener("change", async (e) => {
  const file = e.target.files[0];
  if (!file) return;
  const url = URL.createObjectURL(file);
  img = await createImageBitmap(file);
  const maxW = Math.min(900, img.width);
  canvas.width = maxW;
  canvas.height = Math.round((img.height * maxW) / img.width);
  rects = [];
  document.getElementById("redact-area").style.display = "block";
  drawAll();
  URL.revokeObjectURL(url);
});

document.getElementById("redact-clear").addEventListener("click", () => {
  rects = [];
  drawAll();
});

document.getElementById("redact-apply").addEventListener("click", () => {
  if (!img || rects.length === 0) return;
  const c = document.createElement("canvas");
  c.width = img.width;
  c.height = img.height;
  const cx = c.getContext("2d");
  cx.drawImage(img, 0, 0);
  cx.fillStyle = "#000";
  for (const r of rects) cx.fillRect(r.x, r.y, r.w, r.h);
  c.toBlob((blob) => {
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "redacted.png";
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 5000);
  }, "image/png");
});