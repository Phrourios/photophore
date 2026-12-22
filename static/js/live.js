"use strict";
// Photophore live center: the SSE stream, the 10 s poll fallback and the pulse strip.

(function () {
  const feed = document.querySelector("[data-live-feed]");
  const pulse = document.querySelector("[data-pulse-strip]");
  if (!feed && !pulse) return;

  const connEl = document.querySelector("[data-live-connection]");
  const POLL_MS = 10000;

  let lastId = 0;
  if (feed) lastId = Number(feed.dataset.cursor || 0);
  else if (pulse) lastId = Number(pulse.dataset.cursor || 0);

  let mode = "stream";
  let interval = null;
  let es = null;

  document.querySelectorAll("[data-live-filter]").forEach((sel) => {
    sel.addEventListener("change", () => {
      if (sel.form) sel.form.submit();
    });
  });

  function filterParams() {
    const params = new URLSearchParams();
    if (feed) {
      if (feed.dataset.site) params.set("site", feed.dataset.site);
      if (feed.dataset.severity) params.set("severity", feed.dataset.severity);
      if (feed.dataset.topic) params.set("topic", feed.dataset.topic);
    } else {
      params.set("topic", "event");
    }
    return params;
  }

  function setStatus(text, state) {
    if (!connEl) return;
    const label = connEl.querySelector("span:not(.lure)");
    if (label) label.textContent = text;
    const lure = connEl.querySelector(".lure");
    if (lure) {
      lure.classList.toggle("lure-up", state === "up");
      lure.classList.toggle("lure-stale", state !== "up");
    }
  }

  function shortAge(seen) {
    const delta = Math.max(0, Date.now() / 1000 - seen);
    if (delta < 60) return "now";
    if (delta < 3600) return Math.floor(delta / 60) + "m";
    if (delta < 86400) return Math.floor(delta / 3600) + "h";
    return Math.floor(delta / 86400) + "d";
  }

  function isoOf(seen) {
    return new Date(seen * 1000).toISOString().slice(0, 19).replace("T", " ") + " UTC";
  }

  function cleanTs(value) {
    if (!value) return "";
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return String(value);
    return date.toISOString().slice(0, 19).replace("T", " ");
  }

  function isUp(seen, span) {
    return seen > 0 && (Date.now() / 1000 - seen) <= 2 * span;
  }

  function refreshPulse() {
    document.querySelectorAll("[data-sensor]").forEach((el) => {
      const matrix = document.querySelector('[data-matrix-sensor="' + el.dataset.sensor + '"]');
      if (matrix) matrix.dataset.lastSeen = el.dataset.lastSeen || "";
      const raw = el.dataset.lastSeen;
      const ageEl = el.querySelector("[data-pulse-age]");
      if (!raw) {
        el.classList.remove("is-up", "is-stale");
        el.classList.add("is-never");
        const lure = el.querySelector(".lure");
        if (lure) lure.classList.remove("lure-up", "lure-stale");
        if (ageEl) ageEl.textContent = "never";
        return;
      }
      const seen = Number(raw);
      const span = Number(el.dataset.interval || 900);
      const up = isUp(seen, span);
      el.classList.toggle("is-up", up);
      el.classList.toggle("is-stale", !up);
      el.classList.remove("is-never");
      const lure = el.querySelector(".lure");
      if (lure) {
        lure.classList.toggle("lure-up", up);
        lure.classList.toggle("lure-stale", !up);
      }
      if (ageEl) ageEl.textContent = shortAge(seen);
    });
    let total = 0;
    let upCount = 0;
    document.querySelectorAll("[data-matrix-sensor]").forEach((row) => {
      total += 1;
      const raw = row.dataset.lastSeen;
      const age = row.querySelector("[data-matrix-age]");
      const stateEl = row.querySelector("[data-matrix-state]");
      const seen = raw ? Number(raw) : null;
      const span = Number(row.dataset.interval || 900);
      const up = seen != null && isUp(seen, span);
      row.dataset.up = up ? "1" : "0";
      if (up) upCount += 1;
      if (age) age.textContent = seen == null ? "never" : isoOf(seen);
      if (stateEl) {
        stateEl.classList.toggle("is-up", up);
        stateEl.classList.toggle("is-stale", seen != null && !up);
        stateEl.classList.toggle("is-never", seen == null);
        const scheduled = row.dataset.scheduled === "1";
        if (seen == null) stateEl.textContent = "never";
        else if (up) stateEl.textContent = scheduled ? "scheduled" : "online";
        else stateEl.textContent = "stale";
      }
    });
    if (!total) {
      const chips = Array.from(document.querySelectorAll("[data-sensor]"));
      total = chips.length;
      upCount = chips.filter((el) => el.classList.contains("is-up")).length;
    }
    const summary = document.querySelector("[data-pulse-strip] [data-pulse-toggle]");
    if (!summary) return;
    const allUp = total > 0 && upCount === total;
    summary.classList.toggle("is-up", allUp);
    summary.classList.toggle("is-stale", total > 0 && !allUp);
    const lure = summary.querySelector(".lure");
    if (lure) {
      lure.classList.toggle("lure-up", allUp);
      lure.classList.toggle("lure-stale", total > 0 && !allUp);
    }
    const count = summary.querySelector("[data-pulse-count]");
    if (count) count.textContent = total ? upCount + "/" + total + " on time" : "No sensors";
  }

  function updatePulse(payload) {
    if (!payload || !payload.sensor) return;
    const seen = Number(payload.last_seen);
    if (!Number.isFinite(seen) || seen <= 0) return;
    document.querySelectorAll("[data-sensor]").forEach((el) => {
      if (el.dataset.sensor === payload.sensor) el.dataset.lastSeen = String(seen);
    });
    document.querySelectorAll("[data-matrix-sensor]").forEach((row) => {
      if (row.dataset.matrixSensor === payload.sensor) row.dataset.lastSeen = String(seen);
    });
    refreshPulse();
  }

  function span(cls, text) {
    const el = document.createElement("span");
    if (cls) el.className = cls;
    el.textContent = text == null ? "" : String(text);
    return el;
  }

  function messageFor(row) {
    const p = row.payload || {};
    if (row.topic === "event") {
      return (p.sensor || "") + " " + (p.kind || "") + ": " + (p.target || "") + " " + (p.summary || "");
    }
    if (row.topic === "finding") {
      return "Finding " + (p.action || "") + " (" + (p.state || "") + "): " + (p.title || "") + " at " + (p.target || "");
    }
    return "Alert: " + (p.title || "") + " at " + (p.target || "");
  }

  function addRow(row) {
    if (!feed) return;
    if (feed.querySelector('[data-outbox-id="' + row.id + '"]')) return;
    const li = document.createElement("li");
    li.className = "feed-row";
    li.dataset.outboxId = String(row.id);
    li.dataset.topic = row.topic || "";
    const ts = span("mono feed-ts", cleanTs(row.ts || ""));
    ts.title = row.ts || "";
    li.appendChild(ts);
    li.appendChild(span("badge feed-topic", row.topic || ""));
    const sev = row.payload && row.payload.severity;
    if (sev) li.appendChild(span("badge sev-" + sev, sev));
    li.appendChild(span("mono feed-entity", row.entity || ""));
    li.appendChild(span("feed-text", messageFor(row)));
    feed.insertBefore(li, feed.firstChild);
    const empty = document.getElementById("live-empty");
    if (empty) empty.hidden = true;
    while (feed.children.length > 200) feed.removeChild(feed.lastChild);
  }

  function handleRow(row) {
    if (!row || typeof row !== "object") return;
    const id = Number(row.id || 0);
    if (id > lastId) lastId = id;
    addRow(row);
    if (row.topic === "event") updatePulse(row.payload);
  }

  function streamUrl() {
    const params = filterParams();
    if (lastId > 0) params.set("after", String(lastId));
    return "/live/stream?" + params.toString();
  }

  function pollUrl() {
    const params = filterParams();
    params.set("after", String(lastId));
    return "/live/poll?" + params.toString();
  }

  function startPolling() {
    if (interval) return;
    mode = "poll";
    setStatus("Polling", "stale");
    async function pollOnce() {
      try {
        const resp = await fetch(pollUrl(), { headers: { Accept: "application/json" } });
        if (!resp.ok) throw new Error("HTTP " + resp.status);
        const data = await resp.json();
        for (const row of data.rows || []) handleRow(row);
        if (Number(data.next || 0) > lastId) lastId = Number(data.next);
        setStatus("Polling", "stale");
      } catch (err) {
        setStatus("Offline", "stale");
      }
    }
    pollOnce();
    interval = window.setInterval(pollOnce, POLL_MS);
  }

  function startStream() {
    if (!("EventSource" in window)) {
      startPolling();
      return;
    }
    setStatus("Connecting", "stale");
    es = new EventSource(streamUrl());
    es.onopen = () => {
      mode = "stream";
      setStatus("Live stream", "up");
    };
    es.onmessage = (ev) => {
      let row = null;
      try {
        row = JSON.parse(ev.data);
      } catch (err) {
        return;
      }
      handleRow(row);
    };
    es.onerror = () => {
      if (es) {
        es.close();
        es = null;
      }
      if (mode === "stream") startPolling();
    };
  }

  refreshPulse();
  window.setInterval(refreshPulse, 15000);
  startStream();
})();
