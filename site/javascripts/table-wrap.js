// Wrap wide tables so they scroll on narrow screens instead of clipping.
(function () {
  function wrapTables() {
    document.querySelectorAll(".md-typeset table").forEach(function (table) {
      var parent = table.parentElement;
      if (parent && parent.classList.contains("ph-table-scroll")) return;
      var wrap = document.createElement("div");
      wrap.className = "ph-table-scroll";
      wrap.tabIndex = 0;
      table.parentNode.insertBefore(wrap, table);
      wrap.appendChild(table);
    });
  }
  if (typeof document$ !== "undefined" && document$.subscribe) {
    document$.subscribe(wrapTables);
  } else {
    document.addEventListener("DOMContentLoaded", wrapTables);
  }
})();
