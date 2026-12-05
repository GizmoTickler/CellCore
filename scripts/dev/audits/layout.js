// Layout audit for scripts/dev/shots.mjs --eval. Reports, for the page on screen:
//   gap   px from the page-head rule (or the top of the content on a phone) to the first eyebrow
//   small interactive elements whose tap area is under 44 px (coarse pointers only)
(() => {
  const r = (e) => e.getBoundingClientRect();
  const head = document.querySelector(".qm-page-head");
  const main = document.querySelector("main") || document.body;
  const eyebrow = [...main.querySelectorAll(".qm-eyebrow, .qm-tabs")].find((e) => !head || !head.contains(e));
  const out = {};
  if (head && eyebrow) out.gap = Math.round(r(eyebrow).top - r(head).bottom);
  if (matchMedia("(pointer: coarse)").matches) {
    const small = [];
    for (const e of main.querySelectorAll("button, a[href], input, select, textarea, [role=switch], [role=radio], [role=tab], summary, label.qm-chip")) {
      const b = r(e);
      if (!b.width || !b.height || e.closest("[aria-hidden=true]")) continue;
      if (e.matches("input[type=checkbox], input[type=radio]") && e.closest("label")) continue;
      let w = b.width, h = b.height;
      const before = getComputedStyle(e, "::before");
      if (before.content !== "none" && before.position === "absolute") {
        w = Math.max(w, parseFloat(before.width) || 0);
        h = Math.max(h, parseFloat(before.height) || 0);
      }
      if (Math.min(w, h) < 43.5) small.push(`${e.tagName.toLowerCase()}${e.className && typeof e.className === "string" ? "." + e.className.split(" ")[0] : ""} "${(e.getAttribute("aria-label") || e.textContent || "").trim().slice(0, 24)}" ${Math.round(w)}x${Math.round(h)}`);
    }
    out.small = [...new Set(small)].slice(0, 12);
  }
  return out;
})()
