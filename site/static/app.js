(function () {
  "use strict";
  var root = document.documentElement;
  var store = {
    get: function (k) { try { return localStorage.getItem(k); } catch (e) { return null; } },
    set: function (k, v) { try { localStorage.setItem(k, v); } catch (e) { /* ignore */ } }
  };

  // Theme: saved choice, else the OS preference.
  function applyTheme(t) {
    root.setAttribute("data-theme", t);
    var b = document.getElementById("theme-toggle");
    if (b) { b.textContent = t === "dark" ? "Light mode" : "Dark mode"; }
  }
  var saved = store.get("theme");
  applyTheme(saved || (window.matchMedia && matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light"));
  var tt = document.getElementById("theme-toggle");
  if (tt) {
    tt.addEventListener("click", function () {
      var next = root.getAttribute("data-theme") === "dark" ? "light" : "dark";
      store.set("theme", next);
      applyTheme(next);
    });
  }

  // Text size: -1 / 0 / +1
  function applyFont(n) {
    root.classList.remove("font-s", "font-l");
    if (n < 0) { root.classList.add("font-s"); }
    if (n > 0) { root.classList.add("font-l"); }
  }
  applyFont(parseInt(store.get("font") || "0", 10));
  document.querySelectorAll("[data-font]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var n = parseInt(btn.getAttribute("data-font"), 10);
      store.set("font", String(n));
      applyFont(n);
    });
  });

  // Filter on list pages.
  var q = document.getElementById("filter-q");
  var sev = document.getElementById("filter-sev");
  var rows = Array.prototype.slice.call(document.querySelectorAll("table.data tbody tr"));
  var count = document.getElementById("filter-count");
  var empty = document.getElementById("filter-empty");
  function run() {
    var text = q ? q.value.trim().toLowerCase() : "";
    var s = sev ? sev.value : "";
    var shown = 0;
    rows.forEach(function (r) {
      var ok = (!text || r.textContent.toLowerCase().indexOf(text) !== -1) &&
               (!s || r.getAttribute("data-sev") === s);
      r.hidden = !ok;
      if (ok) { shown++; }
    });
    if (count) { count.textContent = shown + " of " + rows.length + " shown"; }
    if (empty) { empty.hidden = shown !== 0; }
  }
  if (q) { q.addEventListener("input", run); }
  if (sev) { sev.addEventListener("change", run); }
  if (rows.length) { run(); }
})();
