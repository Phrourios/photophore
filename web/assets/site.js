(() => {
  const motion = window.matchMedia("(prefers-reduced-motion: reduce)");

  // Copy buttons: every install block has one.
  document.querySelectorAll("[data-copy]").forEach((button) => {
    button.addEventListener("click", async () => {
      const target = document.querySelector(button.getAttribute("data-copy"));
      if (!target) return;
      const text = target.textContent.trim();
      const restore = button.dataset.label || button.textContent;
      button.dataset.label = restore;
      try {
        await navigator.clipboard.writeText(text);
        button.textContent = "Copied";
        setTimeout(() => { button.textContent = restore; }, 1600);
      } catch {
        const range = document.createRange();
        range.selectNodeContents(target);
        const selection = window.getSelection();
        if (selection) {
          selection.removeAllRanges();
          selection.addRange(range);
        }
        button.textContent = "Selected";
        setTimeout(() => { button.textContent = restore; }, 1600);
      }
    });
  });

  // Hero install tabs.
  const tabButtons = Array.from(document.querySelectorAll("[data-tab]"));
  const tabPanels = Array.from(document.querySelectorAll("[data-tab-panel]"));
  if (tabButtons.length && tabPanels.length) {
    const activateTab = (id) => {
      tabButtons.forEach((button) => {
        const on = button.getAttribute("data-tab") === id;
        button.setAttribute("aria-selected", on ? "true" : "false");
        button.setAttribute("tabindex", on ? "0" : "-1");
      });
      tabPanels.forEach((panel) => {
        panel.hidden = panel.getAttribute("data-tab-panel") !== id;
      });
    };
    tabButtons.forEach((button, index) => {
      button.addEventListener("click", () => activateTab(button.getAttribute("data-tab")));
      button.addEventListener("keydown", (event) => {
        let next = null;
        if (event.key === "ArrowRight") next = (index + 1) % tabButtons.length;
        if (event.key === "ArrowLeft") next = (index - 1 + tabButtons.length) % tabButtons.length;
        if (event.key === "Home") next = 0;
        if (event.key === "End") next = tabButtons.length - 1;
        if (next === null) return;
        event.preventDefault();
        tabButtons[next].focus();
        activateTab(tabButtons[next].getAttribute("data-tab"));
      });
    });
  }

  // Interactive hero hub and signed event preview.
  const heroVisual = document.querySelector(".hero-visual");
  const sensorLines = Array.from(document.querySelectorAll(".sensor-line"));
  const sensorPanels = Array.from(document.querySelectorAll("[data-panel]"));
  const payloads = Array.from(document.querySelectorAll("[data-payload]"));
  const payloadNotes = Array.from(document.querySelectorAll("[data-payload-note]"));
  const sensorButtons = Array.from(document.querySelectorAll("[data-sensor-button]"));
  const inspectorTitle = document.querySelector("[data-inspector-title]");
  const inspectorState = document.querySelector("[data-inspector-state]");
  const payloadLabel = document.querySelector("[data-payload-label]");
  const hubLabel = document.querySelector("[data-hub-label]");
  const hubPulse = document.querySelector("[data-hub-pulse]");

  const SENSOR_META = {
    scanner: {
      head: "scanner · ai.exposure · high",
      state: "anomaly · unauthenticated MCP exposure",
      label: "scanner",
      hub: "ai.exposure · mcp-no-auth",
    },
    host: {
      head: "host sensor · host.exposure · medium",
      state: "anomaly · agent config hash drift",
      label: "host sensor",
      hub: "host.exposure · drift",
    },
    decoy: {
      head: "decoy · pot.hit · high",
      state: "anomaly · canary MCP tool call",
      label: "decoy",
      hub: "pot.hit · decoy tool call",
    },
  };

  const firePulse = (name) => {
    if (motion.matches) return;
    const line = sensorLines.find((item) => item.getAttribute("data-sensor") === name);
    const dot = line ? line.querySelector(".sensor-pulse-dot") : null;
    const animation = document.querySelector("#pulse-" + name);
    if (dot) dot.style.opacity = "1";
    if (animation && typeof animation.beginElement === "function") {
      animation.beginElement();
    }
    if (hubPulse) {
      hubPulse.classList.remove("is-firing");
      void hubPulse.getBoundingClientRect();
      hubPulse.classList.add("is-firing");
    }
    window.setTimeout(() => {
      if (dot) dot.style.opacity = "0";
      if (hubPulse) hubPulse.classList.remove("is-firing");
    }, 700);
  };

  const selectSensor = (name, pulse) => {
    const meta = SENSOR_META[name];
    if (!meta) return;
    sensorLines.forEach((line) => {
      const on = line.getAttribute("data-sensor") === name;
      line.classList.toggle("is-selected", on);
      line.classList.toggle("is-anomaly", on);
      line.setAttribute("aria-pressed", on ? "true" : "false");
    });
    sensorButtons.forEach((button) => {
      const on = button.getAttribute("data-sensor-button") === name;
      button.setAttribute("aria-pressed", on ? "true" : "false");
    });
    sensorPanels.forEach((panel) => {
      panel.hidden = panel.getAttribute("data-panel") !== name;
    });
    payloads.forEach((payload) => {
      payload.hidden = payload.getAttribute("data-payload") !== name;
    });
    payloadNotes.forEach((note) => {
      note.hidden = note.getAttribute("data-payload-note") !== name;
    });
    if (inspectorTitle) inspectorTitle.textContent = meta.head;
    if (inspectorState) {
      inspectorState.textContent = meta.state;
      inspectorState.className = "anomaly";
    }
    if (payloadLabel) payloadLabel.textContent = meta.label;
    if (hubLabel) hubLabel.textContent = meta.hub;
    if (heroVisual) heroVisual.setAttribute("data-hub-state", "anomaly");
    if (pulse) firePulse(name);
  };

  sensorButtons.forEach((button) => {
    const name = button.getAttribute("data-sensor-button");
    button.addEventListener("click", () => selectSensor(name, true));
  });

  // Delegate SVG clicks to the containing sensor row so decorative paths and
  // labels cannot swallow a click in any browser.
  if (heroVisual) {
    heroVisual.addEventListener("click", (event) => {
      const target = event.target;
      const line = target && typeof target.closest === "function" ? target.closest(".sensor-line") : null;
      if (line) selectSensor(line.getAttribute("data-sensor"), true);
    });
  }
  sensorLines.forEach((line) => {
    line.addEventListener("keydown", (event) => {
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        selectSensor(line.getAttribute("data-sensor"), true);
      }
    });
  });

  // Integration switches and architecture diagram.
  const integration = document.querySelector("[data-integration]");
  if (integration) {
    const toggles = Array.from(integration.querySelectorAll("[data-tool-toggle]"));
    const title = integration.querySelector("[data-capability-title]");
    const text = integration.querySelector("[data-capability-text]");
    const contractEls = Array.from(integration.querySelectorAll("[data-contract], [data-contract-edge]"));
    const contractRows = Array.from(integration.querySelectorAll("[data-contract-state]"));

    const CAPABILITIES = {
      "000": ["No tool selected", "Turn on Photophore, Repograph or ExploitGraph to see its contracts."],
      "100": ["Photophore alone", "Finds exposed AI services, agent configuration drift and MCP tool drift on the network. Full scanner, host sensor, decoy and console."],
      "010": ["Repograph alone", "Builds a code and infrastructure graph, maps changes to tests and records observations. Full code graph and reach document."],
      "001": ["ExploitGraph alone", "Answers, per advisory, whether a vulnerable package is installed or reachable. Full assess run from an SBOM, OSV file and optional services file."],
      "110": ["Observed inventory and asset drift", "Turns on Observed inventory and asset drift. Photophore writes observed-inventory.json and Repograph imports it. The graph and ping map raise asset.down and asset.unlisted events."],
      "101": ["Network advisory matching", "Turns on Network advisory matching. Photophore writes packages and services, ExploitGraph matches observed versions against the OSV feed, and the hub records vuln.match events and the SEF record."],
      "011": ["Code evidence on advisories", "Turns on Code evidence on advisories. Repograph writes a reach document, ExploitGraph reads it and adds a code evidence level to each finding. No hub is needed for the assess run itself."],
      "111": ["Evidence chain", "Turns on Evidence chain. A vuln.match event carries the network classification, a code evidence level and the record_sha256, so one finding ties the network to the code."],
    };

    const renderIntegration = () => {
      const state = { photophore: false, repograph: false, exploitgraph: false };
      toggles.forEach((toggle) => {
        state[toggle.getAttribute("data-tool")] = toggle.checked;
      });
      const key = (state.photophore ? "1" : "0") + (state.repograph ? "1" : "0") + (state.exploitgraph ? "1" : "0");
      const capability = CAPABILITIES[key] || CAPABILITIES["000"];
      if (title) title.textContent = capability[0];
      if (text) text.textContent = capability[1];

      const contracts = {
        "observed-inventory": state.photophore && state.repograph,
        "reach": state.repograph && state.exploitgraph,
        "osv": state.exploitgraph,
        "sef": state.exploitgraph,
      };
      contractEls.forEach((el) => {
        const keyName = el.getAttribute("data-contract") || el.getAttribute("data-contract-edge");
        el.classList.toggle("is-active", Boolean(contracts[keyName]));
      });
      contractRows.forEach((row) => {
        const on = Boolean(contracts[row.getAttribute("data-contract-state")]);
        row.classList.toggle("is-active", on);
        const badge = row.querySelector(".state");
        if (badge) badge.textContent = on ? "active" : "inactive";
      });
    };

    toggles.forEach((toggle) => toggle.addEventListener("change", renderIntegration));
    renderIntegration();
  }

  // Section navigation: active state and rail progress.
  const links = Array.from(document.querySelectorAll("[data-section]"));
  const ids = new Set(links.map((link) => link.getAttribute("data-section")));
  const sections = Array.from(document.querySelectorAll("main section[id]"))
    .filter((section) => ids.has(section.id));
  const fill = document.querySelector("[data-rail-fill]");

  if (sections.length && links.length) {
    const setActive = (id) => {
      links.forEach((link) => {
        if (link.getAttribute("data-section") === id) {
          link.setAttribute("aria-current", "true");
        } else {
          link.removeAttribute("aria-current");
        }
      });
    };

    if ("IntersectionObserver" in window) {
      const observer = new IntersectionObserver(
        (entries) => {
          const visible = entries
            .filter((entry) => entry.isIntersecting)
            .sort((a, b) => b.intersectionRatio - a.intersectionRatio);
          if (visible.length) setActive(visible[0].target.id);
        },
        { rootMargin: "-40% 0px -55% 0px", threshold: [0, 0.25, 0.5, 1] }
      );
      sections.forEach((section) => observer.observe(section));
    }

    if (fill) {
      let queued = false;
      const update = () => {
        queued = false;
        const max = document.documentElement.scrollHeight - window.innerHeight;
        const ratio = max > 0 ? Math.min(1, Math.max(0, window.scrollY / max)) : 0;
        fill.style.height = (ratio * 100).toFixed(2) + "%";
      };
      const request = () => {
        if (!queued) {
          queued = true;
          window.requestAnimationFrame(update);
        }
      };
      update();
      window.addEventListener("scroll", request, { passive: true });
      window.addEventListener("resize", request, { passive: true });
    }
  }
})();
