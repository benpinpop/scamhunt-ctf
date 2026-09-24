/* Live leaderboard: polls the JSON endpoint and re-renders the table body.
   Names are inserted with textContent (they're user-chosen). */
(function () {
  "use strict";

  function render(table, data) {
    var body = table.querySelector("[data-leaderboard-body]");
    var profileBase = table.getAttribute("data-profile-base");
    var ctf = data.ctf ? data.ctf.id : "";
    body.innerHTML = "";
    if (!data.rows.length) {
      var empty = body.insertRow();
      var cell = empty.insertCell();
      cell.colSpan = 4; cell.className = "muted"; cell.textContent = "No hunters yet.";
      return;
    }
    data.rows.forEach(function (r) {
      var tr = body.insertRow();
      if (r.user_id === data.me) tr.className = "is-me";
      var rank = tr.insertCell(); rank.className = "num"; rank.textContent = r.rank;
      var who = tr.insertCell();
      var link = document.createElement("a");
      link.href = profileBase.replace("__u__", encodeURIComponent(r.username)) + (ctf ? "?ctf=" + ctf : "");
      link.textContent = r.username;
      who.appendChild(link);
      var subs = tr.insertCell(); subs.className = "num"; subs.textContent = r.submissions;
      var score = tr.insertCell(); score.className = "num strong"; score.textContent = r.score;
    });
  }

  document.addEventListener("DOMContentLoaded", function () {
    var table = document.querySelector("[data-leaderboard]");
    if (!table) return;
    var seconds = parseInt(table.getAttribute("data-refresh") || "0", 10);
    if (!seconds) return;
    var updated = document.querySelector("[data-leaderboard-updated]");
    var indicator = document.querySelector("[data-live-indicator]");
    function poll() {
      if (document.hidden) return;
      fetch(table.getAttribute("data-src"), { credentials: "same-origin", headers: { Accept: "application/json" } })
        .then(function (r) { if (!r.ok) throw new Error(r.status); return r.json(); })
        .then(function (data) {
          render(table, data);
          if (indicator) indicator.classList.remove("is-stale");
          if (updated) updated.textContent = "Updated " + new Date().toLocaleTimeString() + " · refreshes every " + seconds + " s";
        })
        .catch(function () { if (indicator) indicator.classList.add("is-stale"); });
    }
    setInterval(poll, seconds * 1000);
  });
})();
