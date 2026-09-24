/* Score-over-time chart: dependency-free SVG step chart (no build step, CSP-safe).

   Data: GET data-src -> {series: [{user_id, username, points: [[iso, total]…], total}],
                           window: {start, end}, me}
   Design (see the data-viz notes in README):
     * step lines, 2px; end dot r=4 with a 2px surface ring
     * at most 8 series; colours come from the validated --series-1..8 slots and
       stay attached to each person across live refreshes (never re-ranked)
     * crosshair snaps to the nearest score change; one tooltip lists every series
     * legend always shown for 2+ series; table view in <details>
*/
(function () {
  "use strict";

  var SVG = "http://www.w3.org/2000/svg";
  var MAX_SERIES = 8;
  var MARGIN = { top: 14, right: 18, bottom: 28, left: 44 };

  function el(name, attrs, parent) {
    var node = document.createElementNS(SVG, name);
    Object.keys(attrs || {}).forEach(function (k) { node.setAttribute(k, attrs[k]); });
    if (parent) parent.appendChild(node);
    return node;
  }

  function niceStep(span, target) {
    var raw = span / Math.max(target, 1);
    var mag = Math.pow(10, Math.floor(Math.log10(raw || 1)));
    var norm = raw / mag;
    var step = norm <= 1 ? 1 : norm <= 2 ? 2 : norm <= 5 ? 5 : 10;
    return Math.max(1, step * mag);
  }

  var TIME_STEPS = [60e3, 5 * 60e3, 15 * 60e3, 30 * 60e3, 3600e3, 3 * 3600e3, 6 * 3600e3, 12 * 3600e3, 86400e3,
    2 * 86400e3, 7 * 86400e3];

  function ScoreChart(root) {
    this.root = root;
    this.plot = root.querySelector("[data-chart-plot]");
    this.legend = root.querySelector("[data-chart-legend]");
    this.tableHost = root.querySelector("[data-chart-table]");
    this.src = root.getAttribute("data-src");
    this.tz = root.getAttribute("data-tz") || undefined;
    this.me = parseInt(root.getAttribute("data-me") || "0", 10);
    this.single = root.hasAttribute("data-single");
    this.slots = new Map();   // user_id -> slot (stable for the life of the page)
    this.data = null;
    var self = this;
    this.load();
    var refresh = parseInt(root.getAttribute("data-refresh") || "0", 10);
    if (refresh > 0) {
      setInterval(function () { if (!document.hidden) self.load(); }, refresh * 1000);
    }
    var resizeTimer;
    window.addEventListener("resize", function () {
      clearTimeout(resizeTimer);
      resizeTimer = setTimeout(function () { if (self.data) self.render(self.data); }, 150);
    });
  }

  ScoreChart.prototype.load = function () {
    var self = this;
    this.root.classList.add("is-loading");
    return fetch(this.src, { credentials: "same-origin", headers: { Accept: "application/json" } })
      .then(function (r) { return r.json(); })
      .then(function (data) { self.data = data; self.render(data); })
      .catch(function () { if (!self.data) self.plot.innerHTML = '<p class="muted small chart-empty">Couldn’t load the chart.</p>'; })
      .finally(function () { self.root.classList.remove("is-loading"); });
  };

  ScoreChart.prototype.assignSlots = function (series) {
    var present = new Set(series.map(function (s) { return s.user_id; }));
    var self = this;
    this.slots.forEach(function (slot, uid) { if (!present.has(uid)) self.slots.delete(uid); });
    var used = new Set(this.slots.values());
    // The viewer gets slot 1 when it's free, so "you" is consistently the same colour.
    var ordered = series.slice().sort(function (a, b) { return (b.user_id === self.me) - (a.user_id === self.me); });
    ordered.forEach(function (s) {
      if (self.slots.has(s.user_id)) return;
      for (var slot = 1; slot <= MAX_SERIES; slot++) {
        if (!used.has(slot)) { self.slots.set(s.user_id, slot); used.add(slot); return; }
      }
    });
  };

  ScoreChart.prototype.fmt = function (ms, withDate) {
    var opts = withDate ? { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" }
      : { hour: "2-digit", minute: "2-digit" };
    try { return new Intl.DateTimeFormat(undefined, Object.assign({ timeZone: this.tz, hourCycle: "h23" }, opts)).format(new Date(ms)); }
    catch (e) { return new Date(ms).toLocaleString(); }
  };

  ScoreChart.prototype.render = function (data) {
    var self = this;
    var series = (data.series || []).slice(0, MAX_SERIES).map(function (s) {
      return {
        id: s.user_id, name: s.username, total: s.total,
        pts: s.points.map(function (p) { return { t: Date.parse(p[0]), v: p[1] }; })
      };
    });
    this.assignSlots(series.map(function (s) { return { user_id: s.id }; }));
    this.plot.innerHTML = "";
    this.legend.innerHTML = "";

    var hasPoints = series.some(function (s) { return s.pts.length; });
    if (!series.length || !hasPoints) {
      var p = document.createElement("p");
      p.className = "muted small chart-empty";
      p.textContent = "No points scored yet — the graph appears once submissions are scored.";
      this.plot.appendChild(p);
      this.renderTable([]);
      return;
    }

    var allTimes = [];
    series.forEach(function (s) { s.pts.forEach(function (p) { allTimes.push(p.t); }); });
    var win = data.window || {};
    var start = win.start ? Date.parse(win.start) : Math.min.apply(null, allTimes);
    var end = win.end ? Date.parse(win.end) : Date.now();
    start = Math.min(start, Math.min.apply(null, allTimes));
    end = Math.max(end, Math.max.apply(null, allTimes));
    if (end - start < 60e3) { start -= 30 * 60e3; end += 30 * 60e3; }

    var values = [0];
    series.forEach(function (s) { s.pts.forEach(function (p) { values.push(p.v); }); });
    var vMin = Math.min.apply(null, values), vMax = Math.max.apply(null, values);
    var yStep = niceStep(Math.max(vMax - vMin, 1), 4);
    var yLo = Math.floor(vMin / yStep) * yStep, yHi = Math.max(Math.ceil(vMax / yStep) * yStep, yLo + yStep);

    var width = Math.max(this.plot.clientWidth || 600, 280);
    var height = width < 520 ? 220 : 280;
    var iw = width - MARGIN.left - MARGIN.right, ih = height - MARGIN.top - MARGIN.bottom;
    function x(t) { return MARGIN.left + (t - start) / (end - start) * iw; }
    function y(v) { return MARGIN.top + (1 - (v - yLo) / (yHi - yLo)) * ih; }

    var svg = el("svg", { viewBox: "0 0 " + width + " " + height, height: height, tabindex: "0",
      "aria-label": this.plot.getAttribute("aria-label") || "Score over time" }, this.plot);

    // Grid + y axis
    var grid = el("g", { "class": "chart-grid" }, svg);
    var axis = el("g", { "class": "chart-axis" }, svg);
    for (var v = yLo; v <= yHi + 1e-9; v += yStep) {
      el("line", { x1: MARGIN.left, x2: width - MARGIN.right, y1: y(v), y2: y(v), "class": v === 0 ? "baseline" : "" }, grid);
      var label = el("text", { x: MARGIN.left - 8, y: y(v) + 4, "text-anchor": "end" }, axis);
      label.textContent = v.toLocaleString();
    }
    // X axis ticks
    var span = end - start;
    var tStep = TIME_STEPS.find(function (s) { return span / s <= (width < 520 ? 4 : 7); }) || TIME_STEPS[TIME_STEPS.length - 1];
    var withDate = span > 20 * 3600e3;
    for (var t = Math.ceil(start / tStep) * tStep; t <= end; t += tStep) {
      var tx = el("text", { x: x(t), y: height - 8, "text-anchor": "middle" }, axis);
      tx.textContent = this.fmt(t, withDate && tStep >= 3600e3);
    }

    // Series: step paths
    var lines = el("g", {}, svg);
    series.forEach(function (s) {
      var slot = self.slots.get(s.id) || 1;
      var d = "M" + x(start) + "," + y(0);
      var last = 0;
      s.pts.forEach(function (p) { d += "H" + x(p.t) + "V" + y(p.v); last = p.v; });
      d += "H" + x(end);
      if (self.single) {
        el("path", { d: d + "V" + y(0) + "Z", "class": "chart-area fill-" + slot }, lines);
      }
      s.path = el("path", { d: d, "class": "chart-line slot-" + slot, "data-user": s.id }, lines);
      s.last = last;
      el("circle", { cx: x(end), cy: y(last), r: 4, "class": "chart-dot fill-" + slot }, lines);
    });
    if (this.single) {
      var only = series[0];
      var endLabel = el("text", { x: x(end) - 8, y: y(only.last) - 10, "text-anchor": "end", "class": "chart-endlabel" }, svg);
      endLabel.textContent = only.last.toLocaleString() + " pts";
    }

    // Legend (2+ series): line key + name + total, text in ink colours.
    if (series.length > 1) {
      series.slice().sort(function (a, b) { return b.last - a.last; }).forEach(function (s) {
        var li = document.createElement("li");
        var key = document.createElement("span");
        key.className = "line-key key-" + (self.slots.get(s.id) || 1);
        var name = document.createElement("span");
        name.textContent = s.name + (s.id === self.me ? " (you)" : "");
        var total = document.createElement("span");
        total.className = "muted";
        total.textContent = s.last.toLocaleString();
        li.appendChild(key); li.appendChild(name); li.appendChild(total);
        li.addEventListener("mouseenter", function () { self.focusSeries(series, s.id); });
        li.addEventListener("mouseleave", function () { self.focusSeries(series, null); });
        self.legend.appendChild(li);
      });
    }

    // Hover layer: crosshair snaps to the nearest score change (or the end).
    var snaps = Array.from(new Set(allTimes.concat([end]))).sort(function (a, b) { return a - b; });
    var cross = el("line", { y1: MARGIN.top, y2: MARGIN.top + ih, "class": "chart-crosshair", visibility: "hidden" }, svg);
    var hit = el("rect", { x: MARGIN.left, y: MARGIN.top, width: iw, height: ih, "class": "chart-hit" }, svg);
    var tip = document.createElement("div");
    tip.className = "chart-tooltip";
    tip.hidden = true;
    this.plot.appendChild(tip);
    var current = snaps.length - 1;

    function valueAt(s, t) {
      var v = 0;
      for (var i = 0; i < s.pts.length && s.pts[i].t <= t; i++) v = s.pts[i].v;
      return v;
    }
    function show(index) {
      current = Math.max(0, Math.min(snaps.length - 1, index));
      var t = snaps[current], cx = x(t);
      cross.setAttribute("x1", cx); cross.setAttribute("x2", cx); cross.setAttribute("visibility", "visible");
      tip.innerHTML = "";
      var head = document.createElement("div");
      head.className = "tt-time";
      head.textContent = self.fmt(t, true);
      tip.appendChild(head);
      series.map(function (s) { return { s: s, v: valueAt(s, t) }; })
        .sort(function (a, b) { return b.v - a.v; })
        .forEach(function (row) {
          var line = document.createElement("div");
          line.className = "tt-row";
          var key = document.createElement("span");
          key.className = "line-key key-" + (self.slots.get(row.s.id) || 1);
          var val = document.createElement("strong");
          val.textContent = row.v.toLocaleString();
          var nm = document.createElement("span");
          nm.textContent = row.s.name;
          line.appendChild(key); line.appendChild(val); line.appendChild(nm);
          tip.appendChild(line);
        });
      tip.hidden = false;
      var box = self.plot.getBoundingClientRect(), svgBox = svg.getBoundingClientRect();
      var px = svgBox.left - box.left + cx * (svgBox.width / width);
      var left = px + 12;
      if (left + tip.offsetWidth > box.width) left = px - tip.offsetWidth - 12;
      tip.style.left = Math.max(0, left) + "px";
      tip.style.top = (MARGIN.top) + "px";
    }
    function hide() { cross.setAttribute("visibility", "hidden"); tip.hidden = true; }
    function nearest(clientX) {
      var r = svg.getBoundingClientRect();
      var t = start + ((clientX - r.left) * (width / r.width) - MARGIN.left) / iw * (end - start);
      var best = 0;
      snaps.forEach(function (s, i) { if (Math.abs(s - t) < Math.abs(snaps[best] - t)) best = i; });
      return best;
    }
    hit.addEventListener("pointermove", function (e) { show(nearest(e.clientX)); });
    hit.addEventListener("pointerleave", hide);
    svg.addEventListener("focus", function () { show(current); });
    svg.addEventListener("blur", hide);
    svg.addEventListener("keydown", function (e) {
      if (e.key === "ArrowLeft") { show(current - 1); e.preventDefault(); }
      else if (e.key === "ArrowRight") { show(current + 1); e.preventDefault(); }
      else if (e.key === "Escape") { hide(); }
    });

    this.renderTable(series);
  };

  ScoreChart.prototype.focusSeries = function (series, userId) {
    series.forEach(function (s) {
      if (!s.path) return;
      s.path.classList.toggle("is-dim", userId !== null && s.id !== userId);
      s.path.classList.toggle("is-focus", s.id === userId);
    });
  };

  ScoreChart.prototype.renderTable = function (series) {
    if (!this.tableHost) return;
    var self = this;
    this.tableHost.innerHTML = "";
    var rows = [];
    series.forEach(function (s) { s.pts.forEach(function (p) { rows.push({ t: p.t, name: s.name, v: p.v }); }); });
    if (!rows.length) { this.tableHost.textContent = "No score changes yet."; return; }
    rows.sort(function (a, b) { return a.t - b.t; });
    var table = document.createElement("table");
    table.className = "table table-compact";
    var head = table.createTHead().insertRow();
    ["Time", "Hunter", "Score"].forEach(function (h, i) {
      var th = document.createElement("th"); th.textContent = h; if (i === 2) th.className = "num"; head.appendChild(th);
    });
    var body = table.createTBody();
    rows.forEach(function (r) {
      var tr = body.insertRow();
      tr.insertCell().textContent = self.fmt(r.t, true);
      tr.insertCell().textContent = r.name;
      var c = tr.insertCell(); c.textContent = r.v.toLocaleString(); c.className = "num";
    });
    this.tableHost.appendChild(table);
  };

  document.addEventListener("DOMContentLoaded", function () {
    document.querySelectorAll("[data-score-chart]").forEach(function (root) { root.scoreChart = new ScoreChart(root); });
  });
})();
