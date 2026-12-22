"use strict";
// Console chrome and triage helpers: UTC clock, pulse drawer, copy to
// clipboard, keyboard row movement, shortcut sheet, and the Alerts burst view.

(function () {
  function ready(fn) {
    if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", fn);
    else fn();
  }

  let toastEl = null;
  let toastTimer = null;
  function toast(message) {
    if (!toastEl) {
      toastEl = document.createElement("div");
      toastEl.className = "console-toast";
      toastEl.setAttribute("role", "status");
      toastEl.setAttribute("aria-live", "polite");
      toastEl.hidden = true;
      document.body.appendChild(toastEl);
    }
    toastEl.textContent = message;
    toastEl.hidden = false;
    window.clearTimeout(toastTimer);
    toastTimer = window.setTimeout(() => { toastEl.hidden = true; }, 1300);
  }

  function csrfToken() {
    const field = document.querySelector('input[name="csrf"]');
    return field ? field.value : "";
  }

  function pad(value) {
    return String(value).padStart(2, "0");
  }

  function initClock() {
    function tick() {
      const now = new Date();
      const text = pad(now.getUTCHours()) + ":" + pad(now.getUTCMinutes()) + " UTC";
      const full = "UTC " + now.getUTCFullYear() + "-" + pad(now.getUTCMonth() + 1) + "-" + pad(now.getUTCDate())
        + " " + pad(now.getUTCHours()) + ":" + pad(now.getUTCMinutes()) + ":" + pad(now.getUTCSeconds());
      document.querySelectorAll("[data-utc-clock]").forEach((el) => {
        el.textContent = text;
        el.title = full;
      });
    }
    tick();
    window.setInterval(tick, 1000);
  }

  function initPulse() {
    const strip = document.querySelector("[data-pulse-strip]");
    if (!strip) return;
    const buttons = Array.from(strip.querySelectorAll("[data-pulse-toggle]"));
    const drawer = strip.querySelector("[data-pulse-drawer]");
    if (!buttons.length || !drawer) return;
    let pinned = false;
    function setOpen(open) {
      drawer.hidden = !open;
      buttons.forEach((button) => button.setAttribute("aria-expanded", String(open)));
      strip.classList.toggle("is-open", open);
    }
    buttons.forEach((button) => {
      button.addEventListener("click", (event) => {
        event.preventDefault();
        const open = drawer.hidden;
        pinned = open;
        setOpen(open);
      });
    });
    strip.querySelectorAll(".pulse-sensor").forEach((el) => {
      el.addEventListener("mouseenter", () => { if (drawer.hidden) setOpen(true); });
      el.addEventListener("focus", () => { if (drawer.hidden) setOpen(true); });
    });
    strip.addEventListener("mouseleave", () => { if (!pinned) setOpen(false); });
    document.addEventListener("click", (event) => {
      if (!strip.contains(event.target)) {
        pinned = false;
        setOpen(false);
      }
    });
    document.addEventListener("keydown", (event) => {
      if (event.key === "Escape" && !drawer.hidden) {
        pinned = false;
        setOpen(false);
      }
    });
  }

  function fallbackCopy(text) {
    const area = document.createElement("textarea");
    area.value = text;
    area.setAttribute("readonly", "");
    area.style.position = "fixed";
    area.style.opacity = "0";
    document.body.appendChild(area);
    area.select();
    try { document.execCommand("copy"); } catch (err) { /* old browser */ }
    area.remove();
  }

  function copyText(text) {
    if (navigator.clipboard && window.isSecureContext) {
      return navigator.clipboard.writeText(text).catch(() => fallbackCopy(text));
    }
    fallbackCopy(text);
    return Promise.resolve();
  }

  function initCopy() {
    document.addEventListener("click", (event) => {
      const el = event.target.closest ? event.target.closest("[data-copy]") : null;
      if (!el) return;
      if (el.matches("button, a")) event.preventDefault();
      copyText(el.dataset.copy || "").then(() => {
        toast("Copied");
        el.classList.add("is-copied");
        window.setTimeout(() => el.classList.remove("is-copied"), 1200);
      });
    });
    document.addEventListener("keydown", (event) => {
      if (event.key !== "Enter" && event.key !== " ") return;
      const el = event.target.closest ? event.target.closest("[data-copy]") : null;
      if (!el || el.matches("button, a")) return;
      event.preventDefault();
      copyText(el.dataset.copy || "").then(() => toast("Copied"));
    });
  }

  function isTyping(event) {
    const el = event.target;
    if (!el) return false;
    return el.tagName === "INPUT" || el.tagName === "TEXTAREA" || el.tagName === "SELECT" || el.isContentEditable;
  }

  let focusedRow = null;
  function visibleRows() {
    return Array.from(document.querySelectorAll("[data-triage-row]")).filter((row) => !row.hidden && row.offsetParent !== null);
  }

  function focusRow(row) {
    if (focusedRow) focusedRow.classList.remove("is-focused");
    focusedRow = row || null;
    if (!focusedRow) return;
    focusedRow.classList.add("is-focused");
    if (typeof focusedRow.scrollIntoView === "function") focusedRow.scrollIntoView({ block: "nearest" });
    if (typeof focusedRow.focus === "function") focusedRow.focus({ preventScroll: true });
  }

  function focusFilter(event) {
    const input = document.querySelector("[data-filter-input]")
      || document.querySelector("main form.filters input:not([type='hidden']):not([type='submit']):not([type='button']), main form.filters select");
    if (!input) return false;
    if (event) event.preventDefault();
    input.focus();
    if (typeof input.select === "function") input.select();
    return true;
  }

  let shortcutSheet = null;
  function shortcutSheetEl() {
    if (shortcutSheet) return shortcutSheet;
    shortcutSheet = document.createElement("div");
    shortcutSheet.id = "shortcut-sheet";
    shortcutSheet.className = "shortcut-sheet";
    shortcutSheet.hidden = true;
    shortcutSheet.setAttribute("role", "dialog");
    shortcutSheet.setAttribute("aria-modal", "true");
    shortcutSheet.setAttribute("aria-label", "Keyboard shortcuts");
    shortcutSheet.innerHTML =
      '<div class="shortcut-card">' +
      '<h2>Keyboard shortcuts</h2>' +
      '<dl class="shortcut-list">' +
      '<dt>j / k</dt><dd>Move down / up the row list</dd>' +
      '<dt>e</dt><dd>Mark the focused alert read</dd>' +
      '<dt>c</dt><dd>Open Tag to case on the focused row</dd>' +
      '<dt>/</dt><dd>Focus the filter field</dd>' +
      '<dt>?</dt><dd>Show or hide this sheet</dd>' +
      '<dt>Esc</dt><dd>Close a drawer or this sheet</dd>' +
      '</dl>' +
      '</div>';
    shortcutSheet.addEventListener("click", (event) => {
      if (event.target === shortcutSheet) shortcutSheet.hidden = true;
    });
    document.body.appendChild(shortcutSheet);
    return shortcutSheet;
  }

  function toggleShortcuts() {
    const sheet = shortcutSheetEl();
    sheet.hidden = !sheet.hidden;
    if (!sheet.hidden) {
      const first = sheet.querySelector("h2");
      if (first) first.setAttribute("tabindex", "-1");
    }
  }

  function initKeyboard() {
    document.addEventListener("keydown", (event) => {
      if (event.defaultPrevented || event.ctrlKey || event.metaKey || event.altKey) return;
      if (event.key === "Escape") {
        if (shortcutSheet && !shortcutSheet.hidden) shortcutSheet.hidden = true;
        return;
      }
      if (event.key === "?" && !isTyping(event)) {
        event.preventDefault();
        toggleShortcuts();
        return;
      }
      if (isTyping(event)) return;
      if (event.key === "/") {
        focusFilter(event);
        return;
      }
      if (event.key === "j" || event.key === "k") {
        const rows = visibleRows();
        if (!rows.length) return;
        event.preventDefault();
        let index = focusedRow ? rows.indexOf(focusedRow) : -1;
        if (event.key === "j") index = Math.min(rows.length - 1, index + 1);
        else index = Math.max(0, index <= 0 ? 0 : index - 1);
        focusRow(rows[index]);
        return;
      }
      if (event.key === "e") {
        if (!focusedRow) return;
        event.preventDefault();
        const button = focusedRow.querySelector("[data-mark-read], [data-group-read]");
        if (button) button.click();
        else {
          const form = focusedRow.querySelector('form[action="/alerts/read"]');
          if (form && typeof form.requestSubmit === "function") form.requestSubmit();
          else if (form) form.submit();
        }
        return;
      }
      if (event.key === "c") {
        if (!focusedRow) return;
        event.preventDefault();
        const details = focusedRow.querySelector(".tag-form");
        if (!details) return;
        details.open = true;
        const field = details.querySelector("select, input:not([type='hidden'])");
        if (field) field.focus();
      }
    });
    document.addEventListener("click", (event) => {
      const row = event.target.closest ? event.target.closest("[data-triage-row]") : null;
      if (!row || (event.target.closest && event.target.closest("a, button, input, select, textarea, summary, label"))) return;
      focusRow(row);
    });
  }

  function initAlerts() {
    const table = document.querySelector("[data-alerts-table]");
    if (!table) return;
    const tbody = table.querySelector("tbody");
    const rows = Array.from(tbody.querySelectorAll("tr[data-alert-row]"));
    const toggle = document.querySelector("[data-group-toggle]");
    const selectAll = document.querySelector("[data-alert-select-all]");
    const bulk = document.querySelector("[data-alert-bulk]");
    let groupOn = true;
    try { groupOn = window.localStorage.getItem("photophore.alerts.group") !== "off"; } catch (err) { /* private mode */ }

    function groupKeyOf(row) {
      return [row.dataset.alertTs || "", row.dataset.alertHost || "", row.dataset.alertKind || "", row.dataset.alertRule || ""].join("|");
    }

    function markRowsRead(ids) {
      const csrf = csrfToken();
      if (!csrf || !ids.length) return;
      let chain = Promise.resolve();
      ids.forEach((id) => {
        chain = chain.then(() => fetch("/alerts/read", {
          method: "POST",
          headers: { "Content-Type": "application/x-www-form-urlencoded" },
          body: new URLSearchParams({ csrf: csrf, alert_pk: id }),
          credentials: "same-origin",
          redirect: "manual",
        }));
      });
      chain.then(() => window.location.reload()).catch(() => toast("Could not mark read"));
    }

    function updateToggle() {
      if (toggle) toggle.setAttribute("aria-pressed", String(groupOn));
    }

    function updateBulk() {
      const selected = rows.filter((row) => {
        const box = row.querySelector("[data-alert-check]");
        return box && box.checked;
      });
      rows.forEach((row) => {
        const box = row.querySelector("[data-alert-check]");
        row.classList.toggle("is-selected", !!(box && box.checked));
      });
      if (selectAll) {
        const visible = rows.filter((row) => !row.hidden);
        const checked = visible.filter((row) => {
          const box = row.querySelector("[data-alert-check]");
          return box && box.checked;
        });
        selectAll.checked = visible.length > 0 && checked.length === visible.length;
        selectAll.indeterminate = checked.length > 0 && !selectAll.checked;
      }
      if (bulk) {
        bulk.hidden = selected.length === 0;
        const count = bulk.querySelector("[data-bulk-count]");
        if (count) count.textContent = String(selected.length);
      }
    }

    function buildGroups() {
      tbody.querySelectorAll("tr.alert-group-row").forEach((row) => row.remove());
      rows.forEach((row) => { row.hidden = false; });
      updateToggle();
      if (!groupOn) {
        updateBulk();
        return;
      }
      const buckets = new Map();
      rows.forEach((row) => {
        const key = groupKeyOf(row);
        if (!buckets.has(key)) buckets.set(key, []);
        buckets.get(key).push(row);
      });
      buckets.forEach((group, key) => {
        if (group.length < 2) return;
        const first = group[0];
        const hasUnread = group.some((row) => row.dataset.alertState === "new");
        const parent = document.createElement("tr");
        parent.className = "alert-group-row";
        parent.dataset.triageRow = "";
        parent.dataset.groupKey = key;
        parent.tabIndex = -1;
        const cell = document.createElement("td");
        cell.colSpan = 7;
        const line = document.createElement("div");
        line.className = "group-line";
        const expand = document.createElement("button");
        expand.type = "button";
        expand.className = "group-expand";
        expand.textContent = "▸";
        expand.setAttribute("aria-expanded", "false");
        expand.setAttribute("aria-label", "Expand burst");
        const severity = document.createElement("span");
        severity.className = "badge sev-" + (first.dataset.alertSeverity || "medium");
        severity.textContent = first.dataset.alertSeverity || "medium";
        const rule = document.createElement("span");
        rule.className = "group-rule";
        rule.textContent = first.dataset.alertRule || "Alert";
        const count = document.createElement("span");
        count.className = "group-count";
        count.textContent = "[" + group.length + (first.dataset.alertKind === "host.exposure" ? " skill paths]" : " alerts]");
        const age = document.createElement("span");
        age.className = "group-age";
        const time = first.querySelector(".alert-time time");
        age.textContent = time ? time.textContent : "";
        const actions = document.createElement("span");
        actions.className = "group-actions";
        if (hasUnread) {
          const mark = document.createElement("button");
          mark.type = "button";
          mark.className = "ghost-btn";
          mark.dataset.groupRead = "1";
          mark.textContent = "Mark batch read";
          mark.addEventListener("click", () => {
            markRowsRead(group.filter((row) => row.dataset.alertState === "new").map((row) => row.dataset.alertId));
          });
          actions.appendChild(mark);
        }
        expand.addEventListener("click", () => {
          const open = parent.classList.toggle("is-expanded");
          expand.setAttribute("aria-expanded", String(open));
          expand.textContent = open ? "▾" : "▸";
          group.forEach((row) => { row.hidden = !open; });
          updateBulk();
        });
        line.append(expand, severity, rule, count, age, actions);
        cell.appendChild(line);
        parent.appendChild(cell);
        group.forEach((row) => { row.hidden = true; });
        tbody.insertBefore(parent, first);
      });
      updateBulk();
    }

    rows.forEach((row) => {
      const box = row.querySelector("[data-alert-check]");
      if (box) box.addEventListener("change", updateBulk);
    });
    if (selectAll) {
      selectAll.addEventListener("change", () => {
        const on = selectAll.checked;
        rows.filter((row) => !row.hidden).forEach((row) => {
          const box = row.querySelector("[data-alert-check]");
          if (box) box.checked = on;
        });
        updateBulk();
      });
    }
    if (bulk) {
      const readButton = bulk.querySelector("[data-bulk-read]");
      if (readButton) readButton.addEventListener("click", () => {
        const ids = rows.filter((row) => {
          const box = row.querySelector("[data-alert-check]");
          return box && box.checked && row.dataset.alertState === "new";
        }).map((row) => row.dataset.alertId);
        if (ids.length) markRowsRead(ids);
      });
      const clearButton = bulk.querySelector("[data-bulk-clear]");
      if (clearButton) clearButton.addEventListener("click", () => {
        rows.forEach((row) => {
          const box = row.querySelector("[data-alert-check]");
          if (box) box.checked = false;
        });
        updateBulk();
      });
    }
    if (toggle) {
      toggle.addEventListener("click", () => {
        groupOn = !groupOn;
        try { window.localStorage.setItem("photophore.alerts.group", groupOn ? "on" : "off"); } catch (err) { /* ignore */ }
        buildGroups();
      });
    }
    buildGroups();
  }

  ready(() => {
    initClock();
    initPulse();
    initCopy();
    initKeyboard();
    initAlerts();
  });
})();

// Ask before an action that cannot be undone.
document.addEventListener("submit", (event) => {
  const text = event.target.dataset ? event.target.dataset.confirm : "";
  if (text && !window.confirm(text)) event.preventDefault();
});

// On a phone the navigation is one scrolling row: show the current page in it.
(() => {
  const nav = document.querySelector(".sidebar-nav");
  const active = nav && nav.querySelector("a.active");
  if (active && nav.scrollWidth > nav.clientWidth) {
    nav.scrollLeft = active.offsetLeft - (nav.clientWidth - active.offsetWidth) / 2;
  }
})();
