/* ScamHunt CTF — progressive enhancement only. Every page works without JS;
   this adds live countdowns, a password checklist and small conveniences.
   Loaded as an external file (the CSP forbids inline scripts). */
(function () {
  "use strict";

  // ---- Countdowns ---------------------------------------------------------
  // <span data-countdown="2026-10-01T18:00:00Z" [data-countdown-reload]>fallback</span>
  function formatRemaining(ms) {
    var total = Math.max(0, Math.floor(ms / 1000));
    var d = Math.floor(total / 86400);
    var h = Math.floor((total % 86400) / 3600);
    var m = Math.floor((total % 3600) / 60);
    var s = total % 60;
    var pad = function (n) { return String(n).padStart(2, "0"); };
    return (d > 0 ? d + "d " : "") + pad(h) + ":" + pad(m) + ":" + pad(s);
  }

  function tickCountdowns() {
    var now = Date.now();
    document.querySelectorAll("[data-countdown]").forEach(function (el) {
      var target = Date.parse(el.getAttribute("data-countdown"));
      if (isNaN(target)) return;
      var remaining = target - now;
      if (el.dataset.startedPositive === undefined) {
        el.dataset.startedPositive = remaining > 0 ? "1" : "0";
      }
      if (remaining > 0) {
        el.textContent = formatRemaining(remaining);
        return;
      }
      el.textContent = "00:00:00";
      // Reload once when a phase boundary passes while the page is open, so the
      // server-rendered state (open/closed) catches up. Never loops.
      if (el.hasAttribute("data-countdown-reload") && el.dataset.startedPositive === "1" && !window.__shReloading) {
        window.__shReloading = true;
        setTimeout(function () { window.location.reload(); }, 1500);
      }
    });
  }

  // ---- Password checklist (guidance; the server enforces the real policy) --
  function initPasswordChecklist(input) {
    var minLength = parseInt(input.getAttribute("data-min-length") || "12", 10);
    var usernameInput = document.getElementById(input.getAttribute("data-username-input") || "");
    var fixedUsername = input.getAttribute("data-username") || "";
    var confirmInput = document.getElementById(input.getAttribute("data-confirm-input") || "");

    var list = document.createElement("ul");
    list.className = "pw-checklist";
    list.setAttribute("aria-live", "polite");
    var items = {
      length: "At least " + minLength + " characters",
      variety: "3 of: lowercase, uppercase, digit, symbol — or 16+ characters",
      username: "Doesn't contain your username",
      match: "Passwords match"
    };
    var nodes = {};
    Object.keys(items).forEach(function (key) {
      if (key === "match" && !confirmInput) return;
      var li = document.createElement("li");
      li.textContent = items[key];
      list.appendChild(li);
      nodes[key] = li;
    });
    input.closest(".field").appendChild(list);

    function set(key, state) {
      var li = nodes[key];
      if (!li) return;
      li.classList.toggle("ok", state === true);
      li.classList.toggle("bad", state === false);
    }

    function update() {
      var pw = input.value;
      var classes = [/[a-z]/, /[A-Z]/, /[0-9]/, /[^A-Za-z0-9]/].filter(function (re) { return re.test(pw); }).length;
      var uname = (usernameInput ? usernameInput.value : fixedUsername).trim().toLowerCase();
      var empty = pw.length === 0;
      set("length", empty ? null : pw.length >= minLength);
      set("variety", empty ? null : (classes >= 3 || pw.length >= 16));
      set("username", empty || uname.length < 3 ? null : pw.toLowerCase().indexOf(uname) === -1);
      if (confirmInput) {
        set("match", confirmInput.value.length === 0 ? null : confirmInput.value === pw);
      }
    }

    input.addEventListener("input", update);
    if (usernameInput) usernameInput.addEventListener("input", update);
    if (confirmInput) confirmInput.addEventListener("input", update);
    update();
  }

  // ---- Dismissible flashes & confirm prompts -------------------------------
  document.addEventListener("click", function (event) {
    var closer = event.target.closest("[data-dismiss]");
    if (closer) closer.parentElement.remove();
  });
  document.addEventListener("submit", function (event) {
    var message = event.target.getAttribute("data-confirm");
    if (message && !window.confirm(message)) event.preventDefault();
  });

  // ---- Small conveniences ------------------------------------------------------
  // <select data-autosubmit> submits its GET filter form on change.
  document.addEventListener("change", function (event) {
    if (event.target.matches("select[data-autosubmit]") && event.target.form) event.target.form.submit();
  });

  // [data-auto-refresh="N"]: reload every N seconds while something is still
  // processing (enrichment), unless the user is typing.
  function initAutoRefresh() {
    var el = document.querySelector("[data-auto-refresh]");
    if (!el) return;
    var seconds = Math.max(3, parseInt(el.getAttribute("data-auto-refresh"), 10) || 10);
    setInterval(function () {
      var active = document.activeElement;
      var typing = active && (active.tagName === "INPUT" || active.tagName === "TEXTAREA" || active.tagName === "SELECT");
      if (!document.hidden && !typing) window.location.reload();
    }, seconds * 1000);
  }

  document.addEventListener("DOMContentLoaded", function () {
    initAutoRefresh();
    document.querySelectorAll("input[data-password-policy]").forEach(initPasswordChecklist);
    if (document.querySelector("[data-countdown]")) {
      tickCountdowns();
      setInterval(tickCountdowns, 1000);
    }
  });
})();
