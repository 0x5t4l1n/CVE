(function () {
  "use strict";
  var root = document.documentElement;

  function get(k) { try { return localStorage.getItem(k); } catch (e) { return null; } }
  function set(k, v) { try { localStorage.setItem(k, v); } catch (e) { /* storage blocked: size still changes for this page */ } }

  // Text size: -1 small, 0 normal, 1 large. The pressed button shows the current size.
  var buttons = Array.prototype.slice.call(document.querySelectorAll("button[data-font]"));
  function applyFont(n) {
    root.classList.remove("font-s", "font-l");
    if (n < 0) { root.classList.add("font-s"); }
    if (n > 0) { root.classList.add("font-l"); }
    buttons.forEach(function (b) {
      b.setAttribute("aria-pressed", String(parseInt(b.getAttribute("data-font"), 10) === n));
    });
  }
  var saved = parseInt(get("font") || "0", 10);
  applyFont(isNaN(saved) ? 0 : saved);
  buttons.forEach(function (b) {
    b.addEventListener("click", function () {
      var n = parseInt(b.getAttribute("data-font"), 10);
      set("font", String(n));
      applyFont(n);
    });
  });

  // List filter: text search, severity select, reset button.
  var q = document.getElementById("filter-q");
  var sev = document.getElementById("filter-sev");
  var reset = document.getElementById("filter-reset");
  var rows = Array.prototype.slice.call(document.querySelectorAll("table.data tbody tr[data-sev]"));
  var count = document.getElementById("filter-count");
  var empty = document.getElementById("filter-empty");
  function run() {
    var text = q ? q.value.trim().toLowerCase() : "";
    var s = sev ? sev.value : "";
    var shown = 0;
    rows.forEach(function (r) {
      var ok = (!text || r.textContent.toLowerCase().indexOf(text) !== -1) && (!s || r.getAttribute("data-sev") === s);
      r.hidden = !ok;
      if (ok) { shown++; }
    });
    if (count) { count.textContent = "Showing " + shown + " of " + rows.length; }
    if (empty) { empty.hidden = shown !== 0; }
  }
  if (q) { q.addEventListener("input", run); }
  if (sev) { sev.addEventListener("change", run); }
  if (reset) {
    reset.addEventListener("click", function () {
      if (q) { q.value = ""; }
      if (sev) { sev.value = ""; }
      run();
      if (q) { q.focus(); }
    });
  }
  if (rows.length) { run(); }
})();
