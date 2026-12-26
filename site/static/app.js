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

  // Phone menu. Without JavaScript the links simply stay visible.
  var menu = document.querySelector(".menu");
  if (menu) {
    root.classList.add("js");
    menu.hidden = false;
    var open = function (on) { menu.setAttribute("aria-expanded", String(on)); };
    menu.addEventListener("click", function () { open(menu.getAttribute("aria-expanded") !== "true"); });
    document.addEventListener("keydown", function (e) {
      if (e.key === "Escape" && menu.getAttribute("aria-expanded") === "true") { open(false); menu.focus(); }
    });
  }

  // The logo slips every 4 seconds. This button stops it, and the choice is remembered.
  var motion = document.querySelector(".motion");
  if (motion) {
    var still = function (on) {
      root.toggleAttribute("data-still", on);
      motion.textContent = on ? "Play motion" : "Pause motion";
    };
    motion.hidden = false;
    still(get("logo-still") === "1");
    motion.addEventListener("click", function () {
      var on = !root.hasAttribute("data-still");
      still(on);
      set("logo-still", on ? "1" : "0");
    });
  }

  // List filter: text search, severity, type, reset button.
  var bar = document.querySelector(".filterbar");
  if (bar) {
    var q = document.getElementById("filter-q");
    var sev = document.getElementById("filter-sev");
    var kind = document.getElementById("filter-kind");
    var rows = Array.prototype.slice.call(document.querySelectorAll(".rows > li"));
    var run = function () {
      var text = q.value.trim().toLowerCase();
      var shown = 0;
      rows.forEach(function (r) {
        var ok = (!text || r.textContent.toLowerCase().indexOf(text) !== -1) &&
          (!sev.value || r.getAttribute("data-sev") === sev.value) &&
          (!kind || !kind.value || r.getAttribute("data-kind") === kind.value);
        r.hidden = !ok;
        if (ok) { shown++; }
      });
      document.getElementById("filter-count").textContent = "Showing " + shown + " of " + rows.length;
      document.getElementById("filter-empty").hidden = shown !== 0;
    };
    q.addEventListener("input", run);
    sev.addEventListener("change", run);
    if (kind) { kind.addEventListener("change", run); }
    document.getElementById("filter-reset").addEventListener("click", function () {
      q.value = "";
      sev.value = "";
      if (kind) { kind.value = ""; }
      run();
      q.focus();
    });
    bar.hidden = false;
    run();
  }

  if (!matchMedia("(prefers-reduced-motion: no-preference)").matches) { return; }

  // Headings spin into place like combination wheels, then go back to plain text.
  var GLYPHS = "ACEHKNRSTX0123456789";
  function dial(el) {
    var text = el.textContent;
    var last;
    el.textContent = "";
    var spoken = document.createElement("span");
    spoken.className = "sr-only";
    spoken.textContent = text;
    var show = document.createElement("span");
    show.setAttribute("aria-hidden", "true");
    var n = 0;
    text.split(" ").forEach(function (word, w) {
      if (w) { show.append(" "); }
      var box = document.createElement("span");
      box.className = "wheel-word";
      Array.from(word).forEach(function (letter) {
        var wheel = document.createElement("span");
        var strip = document.createElement("span");
        var turns = 3 + (n % 3);
        wheel.className = "wheel";
        strip.className = "wheel-strip";
        for (var k = 1; k <= turns; k++) {
          var ghost = document.createElement("i");
          ghost.style.top = -k * 100 + "%";
          ghost.textContent = GLYPHS[(n * 7 + k * 5) % GLYPHS.length];
          strip.append(ghost);
        }
        strip.append(letter);
        wheel.append(strip);
        box.append(wheel);
        last = strip.animate(
          [{ transform: "translateY(" + turns * 100 + "%)" }, { transform: "none" }],
          { duration: 1000, delay: n * 28, easing: "cubic-bezier(0.7, 0, 0.2, 1)", fill: "backwards" }
        );
        n++;
      });
      show.append(box);
    });
    el.append(spoken, show);
    if (last) { last.onfinish = function () { el.textContent = text; }; }
  }
  document.fonts.ready.then(function () { document.querySelectorAll("[data-dial]").forEach(dial); });

  var turn = document.querySelector(".dial-turn");
  if (turn) {
    addEventListener("scroll", function () { turn.style.transform = "rotate(" + scrollY * 0.3 + "deg)"; }, { passive: true });
  }
})();
