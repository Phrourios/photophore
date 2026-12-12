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
})();
