/* Admin: live submission feed, inline moderation actions, tier editor,
   CTF window helpers. Every action is a normal CSRF-protected form POST;
   this script upgrades them to in-place updates. */
(function () {
  "use strict";

  var toastRegion;
  // action: optional {label, run} rendered as a button; such toasts stay ~8s instead of 4s.
  function toast(message, isError, action) {
    if (!toastRegion) {
      toastRegion = document.createElement("div");
      toastRegion.className = "toast-region";
      toastRegion.setAttribute("aria-live", "polite");
      document.body.appendChild(toastRegion);
    }
    var node = document.createElement("div");
    node.className = "toast" + (isError ? " is-error" : "");
    if (isError) node.setAttribute("role", "alert");
    node.appendChild(document.createElement("span")).textContent = message;
    if (action) {
      var button = node.appendChild(document.createElement("button"));
      button.type = "button";
      button.className = "btn btn-ghost btn-xs";
      button.textContent = action.label;
      button.addEventListener("click", function () { node.remove(); action.run(); });
    }
    toastRegion.appendChild(node);
    setTimeout(function () { node.remove(); }, action ? 8000 : 4000);
    return node;
  }

  function parseHtml(html) {
    var tpl = document.createElement("template");
    tpl.innerHTML = (html || "").trim();
    return tpl.content.firstElementChild;
  }

  function replaceRow(html) {
    if (!html) return null;
    var row = parseHtml(html);
    var existing = row && document.getElementById(row.id);
    if (existing) existing.replaceWith(row);
    return row;
  }

  // POST a CSRF-protected form as fetch(); resolves to the JSON from admin done().
  function postForm(form, body) {
    return fetch(form.action, {
      method: "POST",
      body: body || new FormData(form),
      credentials: "same-origin",
      headers: { "X-Requested-With": "fetch", Accept: "application/json" }
    }).then(function (r) { return r.json(); });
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
            var row = parseHtml(item.html);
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
    postForm(form).then(function (data) {
      toast(data.message, !data.ok);
      if (data.row_html) replaceRow(data.row_html);
    }).catch(function () {
      toast("Action failed — reload the page and try again.", true);
    }).finally(function () { if (button) button.disabled = false; });
  });

  // ---- URLScan review queue -------------------------------------------------------------
  // The first card in the stack is the one on screen (CSS hides the rest). Decisions are
  // optimistic: the card leaves at once and comes back to the front if the POST fails.
  function initReview(stack) {
    var src = stack.getAttribute("data-src");
    var after = parseInt(stack.getAttribute("data-after") || "0", 10);
    var remainingEl = document.querySelector("[data-remaining]");
    var badge = document.querySelector("[data-review-badge]");
    var upNext = document.querySelector("[data-up-next]");
    var empty = document.querySelector("[data-review-empty]");
    var remaining = parseInt(remainingEl.textContent, 10) || 0;
    var inflight = 0, loading = false, exhausted = false, failedAt = 0;
    var seen = {}, history = [];
    var BATCH = 10;  // matches REVIEW_BATCH on the server

    function cards() {
      return Array.prototype.filter.call(stack.children, function (c) { return !c.classList.contains("is-leaving"); });
    }
    cards().forEach(function (c) { seen[c.dataset.id] = true; });
    exhausted = cards().length < BATCH;

    function serverError(data) {
      var err = new Error(data && data.message);
      err.fromServer = Boolean(data && data.message);
      return err;
    }

    function setRemaining(n) {
      remaining = Math.max(0, n);
      remainingEl.textContent = remaining;
      if (badge) badge.textContent = remaining;
    }

    function markMissing(img) { img.closest("[data-shot-wrap]").classList.add("is-missing"); }

    function render() {
      var list = cards();
      empty.hidden = list.length > 0 || loading;
      upNext.textContent = list[1] ? "· up next: " + list[1].dataset.domain : "";
      var img = list[0] && list[0].querySelector("[data-shot-wrap] img");
      if (img && img.complete && !img.naturalWidth) markMissing(img);  // failed before this script ran
      list.slice(1, 4).forEach(function (c) {  // warm the cache so the next card shows instantly
        if (c.dataset.shot && !c.dataset.preloaded) {
          c.dataset.preloaded = "1";
          var pre = new Image();
          pre.referrerPolicy = "no-referrer";
          pre.src = c.dataset.shot;
        }
      });
      if (list.length < 4) loadMore();
    }

    function loadMore() {
      if (loading || exhausted || !src || Date.now() - failedAt < 5000) return;
      loading = true;
      var url = src + (src.indexOf("?") === -1 ? "?" : "&") + "after=" + after + "&limit=" + BATCH;
      fetch(url, { credentials: "same-origin", headers: { Accept: "application/json" } })
        .then(function (r) { if (!r.ok) throw new Error(r.status); return r.json(); })
        .then(function (data) {
          exhausted = data.items.length < BATCH;
          data.items.forEach(function (item) {
            after = Math.max(after, item.id);
            if (seen[item.id]) return;  // already shown, or decided and still in flight
            seen[item.id] = true;
            stack.appendChild(parseHtml(item.html));
          });
          setRemaining(data.remaining - inflight);
        })
        .catch(function () { failedAt = Date.now(); })
        .finally(function () { loading = false; render(); });
    }

    function restore(card) {
      card.classList.remove("is-leaving", "is-approve", "is-deny");
      delete card.dataset.busy;
      stack.insertBefore(card, stack.firstElementChild);
      render();
    }

    function focusFirst(hadFocus) {
      var first = cards()[0];
      if (stack.getBoundingClientRect().top < 0) stack.scrollIntoView({ block: "start" });
      if (first && hadFocus) first.focus({ preventScroll: true });
    }

    function decide(decision, card) {
      card = card || cards()[0];
      if (!card || card.dataset.busy) return;
      var form = card.querySelector('[data-review="' + decision + '"]');
      var body = new FormData(form);
      var custom = card.querySelector("[data-custom-reason]");
      if (decision === "deny" && custom && custom.value.trim()) body.set("reason", custom.value.trim());
      var hadFocus = stack.contains(document.activeElement);
      card.dataset.busy = "1";
      card.classList.add("is-leaving", decision === "approve" ? "is-approve" : "is-deny");
      stack.appendChild(card);  // out of the "first card" slot; it animates out on top of the next one
      setTimeout(function () { if (card.classList.contains("is-leaving")) card.remove(); }, 300);
      inflight++;
      setRemaining(remaining - 1);
      var entry = { card: card };
      entry.done = postForm(form, body).then(function (data) {
        inflight--;
        if (data.skipped) {  // another admin got there first; the card is already gone
          if (entry.toast) entry.toast.remove();
          toast(data.message);
          return false;
        }
        if (!data.ok) throw serverError(data);
        setRemaining(data.remaining - inflight);
        return true;
      }).catch(function (err) {
        inflight--;
        setRemaining(remaining + 1);
        if (entry.toast) entry.toast.remove();
        restore(card);
        toast(err.fromServer ? err.message : "Couldn't save #" + card.dataset.id + " — it's back at the front.", true);
        return false;
      });
      history.push(entry);
      entry.toast = toast((decision === "approve" ? "Valid: " : "Invalid: ") + card.dataset.domain, false,
                          { label: "Undo", run: function () { undo(entry); } });
      render();
      focusFirst(hadFocus);
    }

    function undo(entry) {
      if (!entry || entry.undone) return;
      entry.undone = true;
      history.splice(history.indexOf(entry), 1);
      if (entry.toast) entry.toast.remove();
      entry.done.then(function (saved) {
        if (!saved) return null;  // it failed or was skipped: nothing to undo
        return postForm(entry.card.querySelector('[data-review="undo"]')).then(function (data) {
          if (!data.ok) throw serverError(data);
          var fresh = parseHtml(data.card_html) || entry.card;
          var stale = stack.querySelector('[data-id="' + fresh.dataset.id + '"]');
          if (stale) stale.remove();
          stack.insertBefore(fresh, stack.firstElementChild);
          setRemaining(data.remaining - inflight);
          toast(data.message);
          render();
          focusFirst(true);
        });
      }).catch(function (err) {
        toast(err.fromServer ? err.message : "Undo failed — check the submission page.", true);
      });
    }

    stack.addEventListener("submit", function (event) {
      var form = event.target.closest("[data-review]");
      if (!form || !window.fetch) return;
      event.preventDefault();
      decide(form.getAttribute("data-review"), form.closest("[data-review-card]"));
    });
    stack.addEventListener("click", function (event) {
      var copy = event.target.closest("[data-copy]");
      if (copy) {
        navigator.clipboard.writeText(copy.getAttribute("data-copy")).then(
          function () { toast("Address copied."); },
          function () { toast("Couldn't copy — select the address instead.", true); });
      }
      var zoom = event.target.closest("[data-zoom]");
      if (zoom) zoom.setAttribute("aria-pressed", zoom.classList.toggle("is-zoomed") ? "true" : "false");
    });
    stack.addEventListener("error", function (event) {  // error doesn't bubble; capture it
      if (event.target.tagName === "IMG") markMissing(event.target);
    }, true);
    document.addEventListener("keydown", function (event) {
      if (event.ctrlKey || event.metaKey || event.altKey || event.repeat || event.defaultPrevented) return;
      if (event.target.closest && event.target.closest("input, textarea, select, [contenteditable]")) return;
      var zoomed = stack.querySelector(".is-zoomed");
      var key = event.key;
      if (key === "Escape" && zoomed) {
        zoomed.classList.remove("is-zoomed");
        zoomed.setAttribute("aria-pressed", "false");
      } else if (key === "a" || key === "A" || key === "ArrowRight") {
        decide("approve");
      } else if (key === "d" || key === "D" || key === "ArrowLeft") {
        decide("deny");
      } else if (key === "z" || key === "Z") {
        undo(history[history.length - 1]);
      } else {
        return;
      }
      event.preventDefault();
    });
    render();
  }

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
    var review = document.querySelector("[data-review-queue]");
    if (review) initReview(review);
    var tiers = document.querySelector("[data-tiers]");
    if (tiers) initTiers(tiers);
    initWindow();
  });
})();
