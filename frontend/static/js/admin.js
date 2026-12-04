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
  // Four fixed slots show four held submissions; more wait in a hidden buffer. Deciding a pane
  // is optimistic: its card animates out and the next buffered card takes that same slot.
  // If the POST fails the card goes back into its slot (the newcomer returns to the buffer).
  function initReview(board) {
    var src = board.getAttribute("data-src");
    var after = parseInt(board.getAttribute("data-after") || "0", 10);
    var slots = Array.prototype.slice.call(board.querySelectorAll("[data-review-slot]"));
    var buffer = board.querySelector("[data-review-buffer]");
    var remainingEl = document.querySelector("[data-remaining]");
    var badge = document.querySelector("[data-review-badge]");
    var upNext = document.querySelector("[data-up-next]");
    var empty = document.querySelector("[data-review-empty]");
    var remaining = parseInt(remainingEl.textContent, 10) || 0;
    var inflight = 0, loading = false, failedAt = 0, selected = 0;
    var seen = {}, history = [];
    var BATCH = 10;  // matches REVIEW_BATCH on the server

    board.querySelectorAll("[data-review-card]").forEach(function (c) { seen[c.dataset.id] = true; });
    var exhausted = Object.keys(seen).length < slots.length;  // the server already sent everything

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

    function occupant(slot) { return slot.querySelector("[data-review-card]:not(.is-leaving)"); }

    // Put a card into a slot; whatever was there goes back to the front of the buffer.
    function place(slot, card) {
      var current = occupant(slot);
      if (current && current !== card) buffer.insertBefore(current, buffer.firstElementChild);
      card.classList.remove("is-leaving", "is-approve", "is-deny");
      delete card.dataset.busy;
      slot.appendChild(card);
    }

    function markMissing(img) { img.closest("[data-shot-wrap]").classList.add("is-missing"); }

    function preload(card) {  // warm the cache so a buffered card's screenshot shows instantly
      if (!card.dataset.shot || card.dataset.preloaded) return;
      card.dataset.preloaded = "1";
      var pre = new Image();
      pre.referrerPolicy = "no-referrer";
      pre.src = card.dataset.shot;
    }

    function render() {
      var shown = 0;
      slots.forEach(function (slot, i) {
        var card = occupant(slot);
        if (!card && buffer.firstElementChild) card = slot.appendChild(buffer.firstElementChild);
        if (card) shown++;
        slot.classList.toggle("is-empty", !card);
        slot.classList.toggle("is-selected", i === selected);
        var img = card && card.querySelector("[data-shot-wrap] img");
        if (img && img.complete && !img.naturalWidth) markMissing(img);  // failed before this script ran
      });
      board.hidden = shown === 0;
      empty.hidden = shown > 0 || loading;
      var next = Array.prototype.slice.call(buffer.children, 0, 2).map(function (c) { return c.dataset.domain; });
      upNext.textContent = next.length ? "· up next: " + next.join(", ") : "";
      Array.prototype.slice.call(buffer.children, 0, 4).forEach(preload);
      if (buffer.children.length < 4) loadMore();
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
            buffer.appendChild(parseHtml(item.html));
          });
          setRemaining(data.remaining - inflight);
        })
        .catch(function () { failedAt = Date.now(); })
        .finally(function () { loading = false; render(); });
    }

    function target() {  // the selected pane's card, else the first visible one
      var card = occupant(slots[selected]);
      for (var i = 0; !card && i < slots.length; i++) card = occupant(slots[i]);
      return card;
    }

    function select(index, focus) {
      selected = index;
      render();
      var card = occupant(slots[index]);
      if (focus && card) card.focus({ preventScroll: true });
    }

    function decide(decision, card) {
      card = card || target();
      var slot = card && card.closest("[data-review-slot]");
      if (!slot || card.dataset.busy) return;
      var form = card.querySelector('[data-review="' + decision + '"]');
      var body = new FormData(form);
      var custom = card.querySelector("[data-custom-reason]");
      if (decision === "deny" && custom && custom.value.trim()) body.set("reason", custom.value.trim());
      var hadFocus = card.contains(document.activeElement);
      card.dataset.busy = "1";
      card.classList.add("is-leaving", decision === "approve" ? "is-approve" : "is-deny");
      setTimeout(function () { if (card.classList.contains("is-leaving")) card.remove(); }, 300);
      inflight++;
      setRemaining(remaining - 1);
      var entry = { card: card, slot: slot };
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
        place(slot, card);
        render();
        toast(err.fromServer ? err.message : "Couldn't save #" + card.dataset.id + " — it's back in its pane.", true);
        return false;
      });
      history.push(entry);
      entry.toast = toast((decision === "approve" ? "Valid: " : "Invalid: ") + card.dataset.domain, false,
                          { label: "Undo", run: function () { undo(entry); } });
      render();
      var next = occupant(slot);
      if (hadFocus && next) next.focus({ preventScroll: true });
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
          var stale = board.querySelector('[data-review-card][data-id="' + fresh.dataset.id + '"]:not(.is-leaving)');
          if (stale) stale.remove();
          place(entry.slot, fresh);
          setRemaining(data.remaining - inflight);
          toast(data.message);
          select(slots.indexOf(entry.slot), true);
        });
      }).catch(function (err) {
        toast(err.fromServer ? err.message : "Undo failed — check the submission page.", true);
      });
    }

    board.addEventListener("submit", function (event) {
      var form = event.target.closest("[data-review]");
      if (!form || !window.fetch) return;
      event.preventDefault();
      decide(form.getAttribute("data-review"), form.closest("[data-review-card]"));
    });
    board.addEventListener("focusin", function (event) {
      var slot = event.target.closest("[data-review-slot]");
      if (slot && slots.indexOf(slot) !== selected) select(slots.indexOf(slot), false);
    });
    board.addEventListener("click", function (event) {
      var copy = event.target.closest("[data-copy]");
      if (copy) {
        navigator.clipboard.writeText(copy.getAttribute("data-copy")).then(
          function () { toast("Address copied."); },
          function () { toast("Couldn't copy — select the address instead.", true); });
      }
      var zoom = event.target.closest("[data-zoom]");
      if (zoom) zoom.setAttribute("aria-pressed", zoom.classList.toggle("is-zoomed") ? "true" : "false");
    });
    board.addEventListener("error", function (event) {  // error doesn't bubble; capture it
      if (event.target.tagName === "IMG") markMissing(event.target);
    }, true);
    document.addEventListener("keydown", function (event) {
      if (event.ctrlKey || event.metaKey || event.altKey || event.repeat || event.defaultPrevented) return;
      if (event.target.closest && event.target.closest("input, textarea, select, [contenteditable]")) return;
      var zoomed = board.querySelector(".is-zoomed");
      var key = event.key;
      if (key === "Escape" && zoomed) {
        zoomed.classList.remove("is-zoomed");
        zoomed.setAttribute("aria-pressed", "false");
      } else if (/^[1-9]$/.test(key) && key <= slots.length) {
        select(parseInt(key, 10) - 1, true);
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
