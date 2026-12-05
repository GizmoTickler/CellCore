/* Applies the saved look before first paint. Runs as a classic script from <head>, so it must stay
   dependency-free and never throw. Keys and defaults mirror src/stores/theme-store.ts. */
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
  var kept = { prism: 1, midnight: 1, swiss: 1, ember: 1, obsidian: 1, phosphor: 1 };
  var retired = {
    aurora: "prism", synthwave: "midnight", blueprint: "midnight", tokyo: "midnight", nord: "midnight",
    catppuccin: "midnight", forest: "ember", brutal: "swiss", radar: "phosphor"
  };
  var darkOnly = { obsidian: 1, phosphor: 1 };

  var skin = get("qm-skin") || "prism";
  if (!kept[skin]) skin = retired[skin] || "prism";
  root.setAttribute("data-skin", skin);

  var mode = get("qm-theme-mode");
  // Builds before v3 stored an explicit light/dark choice under this key; keep honouring it.
  if (mode == null) {
    var legacy = get("qm-theme-v32");
    if (legacy === "dark" || legacy === "light") mode = legacy;
  }
  var dark = darkOnly[skin] || mode === "dark" || (mode !== "light" && mq("(prefers-color-scheme: dark)"));
  if (dark) root.classList.add("dark");
  else root.classList.remove("dark");

  var motion = get("qm-motion");
  if (motion !== "full" && motion !== "balanced" && motion !== "reduced") {
    motion = mq("(prefers-reduced-motion: reduce)") ? "reduced" : mq("(pointer: coarse)") ? "balanced" : "full";
  }
  root.setAttribute("data-motion", motion);

  // Alternate skins ship in their own stylesheet (the build writes its URL into a <meta>).
  if (skin !== "prism") {
    var meta = document.querySelector('meta[name="qm-skins-css"]');
    var href = meta && meta.getAttribute("content");
    if (href && !document.getElementById("qm-skins")) {
      var link = document.createElement("link");
      link.id = "qm-skins";
      link.rel = "stylesheet";
      link.href = href;
      link.setAttribute("blocking", "render");
      document.head.appendChild(link);
    }
  }
})();
