/* Applies the saved look before first paint. Runs as a classic script from <head>, so it must stay
   dependency-free and never throw. Keys and rules mirror src/lib/appearance.ts and
   src/stores/theme-store.ts. */
(function () {
  var root = document.documentElement;
  function get(key) {
    try {
      return localStorage.getItem(key);
    } catch (e) {
      return null;
    }
  }
  function mq(query) {
    try {
      return window.matchMedia(query).matches;
    } catch (e) {
      return false;
    }
  }
  // Two skins exist: the default and "black". Earlier true-black looks become black, and every
  // other retired skin becomes the default.
  var saved = get("qm-skin");
  var skin = saved === "black" || saved === "obsidian" || saved === "phosphor" ? "black" : "default";
  root.setAttribute("data-skin", skin);

  var mode = get("qm-theme-mode");
  // Builds before v3 stored an explicit light/dark choice under this key; keep honouring it.
  if (mode == null) {
    var legacy = get("qm-theme-v32");
    if (legacy === "dark" || legacy === "light") mode = legacy;
  }
  var dark = skin === "black" || mode === "dark" || (mode !== "light" && mq("(prefers-color-scheme: dark)"));
  if (dark) root.classList.add("dark");
  else root.classList.remove("dark");

  var motion = get("qm-motion");
  if (motion === "full") motion = "balanced";
  if (motion !== "balanced" && motion !== "reduced") {
    motion = mq("(prefers-reduced-motion: reduce)") ? "reduced" : "balanced";
  }
  root.setAttribute("data-motion", motion);
})();
