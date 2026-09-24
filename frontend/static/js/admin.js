/* Admin: live submission feed, inline moderation actions, tier editor,
   CTF window helpers. Every action is a normal CSRF-protected form POST;
   this script upgrades them to in-place updates. */
(function () {
  "use strict";

  function toast(message, isError) {
    var node = document.createElement("div");
    node.className = "toast" + (isError ? " is-error" : "");
    node.setAttribute("role", "status");
    node.textContent = message;
    document.body.appendChild(node);
    setTimeout(function () { node.remove(); }, 4000);
  }

  function replaceRow(html) {
    if (!html) return null;
    var tpl = document.createElement("template");
    tpl.innerHTML = html.trim();
    var row = tpl.content.firstElementChild;
    var existing = row && document.getElementById(row.id);
    if (existing) existing.replaceWith(row);
    return row;
  }

  // ---- Live feed ---------------------------------------------------------------
  function initFeed(body) {
    var src = body.getAttribute("data-src");
    if (!src) return;
    var cursor = body.getAttribute("data-cursor");
    var seconds = parseInt(body.getAttribute("data-refresh") || "5", 10);
    var indicator = document.querySelector("[data-live-indicator]");
    function poll() {
      if (document.hidden) return;
      var url = src + (src.indexOf("?") === -1 ? "?" : "&") + "since=" + encodeURIComponent(cursor);
      fetch(url, { credentials: "same-origin", headers: { Accept: "application/json" } })
        .then(function (r) { if (!r.ok) throw new Error(r.status); return r.json(); })
        .then(function (data) {
          cursor = data.cursor;
          if (indicator) indicator.classList.remove("is-stale");
          var fresh = [];
          data.rows.forEach(function (item) {
            if (document.getElementById("sub-" + item.id)) {
              replaceRow(item.html);
            } else {
              fresh.push(item);
            }
          });
          // New submissions go on top, newest first.
          fresh.sort(function (a, b) { return a.created_at < b.created_at ? -1 : 1; }).forEach(function (item) {
            var tpl = document.createElement("template");
            tpl.innerHTML = item.html.trim();
            var row = tpl.content.firstElementChild;
            row.classList.add("is-new");
            var empty = body.querySelector("[data-empty]");
            if (empty) empty.remove();
            body.insertBefore(row, body.firstElementChild);
          });
        })
        .catch(function () { if (indicator) indicator.classList.add("is-stale"); });
    }
    setInterval(poll, Math.max(seconds, 2) * 1000);
  }

  // ---- Inline actions (feed rows) ---------------------------------------------------
  document.addEventListener("submit", function (event) {
    var form = event.target;
    if (!form.matches("[data-inline-action]") || !window.fetch) return;
    event.preventDefault();
    var totalPrompt = form.getAttribute("data-prompt-total");
    if (totalPrompt) {
      var total = window.prompt(totalPrompt);
      if (total === null) return;
      if (!/^-?\d+$/.test(total.trim())) { toast("Enter a whole number.", true); return; }
      form.querySelector("input[name=total]").value = total.trim();
    }
    var reasonPrompt = form.getAttribute("data-prompt");
    if (reasonPrompt) {
      var reason = window.prompt(reasonPrompt);
      if (reason === null) return;
      if (!reason.trim()) { toast("A reason is required.", true); return; }
      form.querySelector("input[name=reason]").value = reason.trim();
    }
    var button = form.querySelector("button");
    if (button) button.disabled = true;
    fetch(form.action, {
      method: "POST",
      body: new FormData(form),
      credentials: "same-origin",
      headers: { "X-Requested-With": "fetch", Accept: "application/json" }
    }).then(function (r) { return r.json(); }).then(function (data) {
      toast(data.message, !data.ok);
      if (data.row_html) replaceRow(data.row_html);
    }).catch(function () {
      toast("Action failed — reload the page and try again.", true);
    }).finally(function () { if (button) button.disabled = false; });
  });

  // ---- Scoring tiers editor ------------------------------------------------------------
  function initTiers(table) {
    var rows = table.querySelector("[data-tier-rows]");
    var add = document.querySelector("[data-add-tier]");
    function removeHandler(event) {
      var row = event.target.closest("[data-tier-row]");
      if (rows.querySelectorAll("[data-tier-row]").length > 1) row.remove();
      else row.querySelectorAll("input").forEach(function (i) { i.value = ""; });
    }
    rows.addEventListener("click", function (event) { if (event.target.closest("[data-remove-tier]")) removeHandler(event); });
    if (add) {
      add.addEventListener("click", function () {
        if (rows.querySelectorAll("[data-tier-row]").length >= 10) return;
        var last = rows.querySelector("[data-tier-row]:last-child");
        var clone = last.cloneNode(true);
        clone.querySelectorAll("input").forEach(function (i) { i.value = ""; });
        rows.appendChild(clone);
        clone.querySelector("input").focus();
      });
    }
  }

  // ---- CTF window: "Not scheduled" clears the dropdowns; picking a date unchecks it ----
  function initWindow() {
    var box = document.querySelector("input[name=unscheduled]");
    if (!box) return;
    var selects = document.querySelectorAll(".dt-select select");
    box.addEventListener("change", function () {
      if (box.checked) selects.forEach(function (s) { s.value = ""; });
    });
    selects.forEach(function (s) { s.addEventListener("change", function () { if (s.value) box.checked = false; }); });
  }

  document.addEventListener("DOMContentLoaded", function () {
    var feed = document.querySelector("[data-feed]");
    if (feed) initFeed(feed);
    var tiers = document.querySelector("[data-tiers]");
    if (tiers) initTiers(tiers);
    initWindow();
  });
})();
