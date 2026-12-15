(() => {
  const copyButton = document.querySelector("[data-copy]");
  if (copyButton) {
    copyButton.addEventListener("click", async () => {
      const target = document.querySelector(copyButton.getAttribute("data-copy"));
      if (!target) return;
      const text = target.textContent.trim();
      try {
        await navigator.clipboard.writeText(text);
        copyButton.textContent = "Copied";
        setTimeout(() => { copyButton.textContent = "Copy"; }, 1600);
      } catch {
        const range = document.createRange();
        range.selectNodeContents(target);
        const selection = window.getSelection();
        selection.removeAllRanges();
        selection.addRange(range);
        copyButton.textContent = "Selected";
      }
    });
  }

  const themeButton = document.querySelector("[data-theme-toggle]");
  const metaTheme = document.querySelector('meta[name="theme-color"]');
  const setTheme = (theme) => {
    if (theme === "light") {
      document.documentElement.setAttribute("data-theme", "light");
      if (metaTheme) metaTheme.setAttribute("content", "#f2f6f6");
    } else {
      document.documentElement.removeAttribute("data-theme");
      if (metaTheme) metaTheme.setAttribute("content", "#0a0f11");
    }
    if (themeButton) {
      themeButton.textContent = theme === "light" ? "Dark" : "Light";
      themeButton.setAttribute(
        "aria-label",
        theme === "light" ? "Switch to dark theme" : "Switch to light theme"
      );
    }
  };
  let saved = null;
  try {
    saved = window.localStorage.getItem("photophore-theme");
  } catch {
    saved = null;
  }
  if (saved === "light") setTheme("light");
  if (themeButton) {
    themeButton.addEventListener("click", () => {
      const light = document.documentElement.getAttribute("data-theme") === "light";
      const next = light ? "dark" : "light";
      setTheme(next);
      try {
        window.localStorage.setItem("photophore-theme", next);
      } catch {
        // Storage can be blocked; the toggle still works for this page.
      }
    });
  }

  const svg = document.querySelector(".hero-visual svg");
  const motion = window.matchMedia("(prefers-reduced-motion: reduce)");
  const applyMotion = () => {
    if (!svg) return;
    if (motion.matches && typeof svg.pauseAnimations === "function") {
      svg.pauseAnimations();
    } else if (typeof svg.unpauseAnimations === "function") {
      svg.unpauseAnimations();
    }
  };
  applyMotion();
  if (typeof motion.addEventListener === "function") {
    motion.addEventListener("change", applyMotion);
  }

  // Section navigation. The links work without this script; it only adds the
  // active state and the scroll progress on the desktop rail.
  const sections = Array.from(document.querySelectorAll("main section[id]"));
  const links = Array.from(document.querySelectorAll("[data-section]"));
  const fill = document.querySelector("[data-rail-fill]");
  if (!sections.length || !links.length) return;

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
})();
