/* Submit form: wallet rows with chain auto-detection and live validation.
   Detection here is a quick format guess so the dropdown pre-selects
   instantly; checksum validation comes from the server (/api/wallets/check),
   and the server validates everything again on submit. */
(function () {
  "use strict";

  var EVM = ["eth", "bsc", "matic", "arb", "avax", "op"];
  var B58 = /^[1-9A-HJ-NP-Za-km-z]+$/;

  function guessChain(address) {
    var a = address.trim();
    if (!a) return "";
    if (/^0x[0-9a-fA-F]{40}$/.test(a)) return "eth";
    var low = a.toLowerCase();
    if (low.indexOf("x-avax1") === 0) return "avax";
    if (low.indexOf("bc1") === 0) return "btc";
    if (low.indexOf("ltc1") === 0) return "ltc";
    if (low.indexOf("addr1") === 0) return "ada";
    if (low.indexOf("bitcoincash:") === 0 || /^[qp][qpzry9x8gf2tvdw0s3jn54khce6mua7l]{41}$/.test(low)) return "bch";
    if (B58.test(a)) {
      var first = a.charAt(0);
      if (first === "T" && a.length === 34) return "trx";
      if (first === "1" || first === "3") return "btc";
      if (first === "L" || first === "M") return "ltc";
      if (first === "D") return "doge";
      if (first === "X") return "dash";
    }
    return "";
  }

  function init(form) {
    var rowsEl = form.querySelector("[data-wallet-rows]");
    var template = document.getElementById("wallet-row-template");
    var checkUrl = form.getAttribute("data-check-url");
    var maxRows = parseInt(form.getAttribute("data-max-wallets"), 10) || 25;
    var message = form.querySelector("[data-form-message]");
    var csrf = form.querySelector("input[name=csrf_token]").value;

    function setStatus(row, state, text) {
      var status = row.querySelector("[data-wallet-status]");
      row.setAttribute("data-state", state);
      row.classList.toggle("has-error", state === "invalid");
      status.className = "wallet-status" + (state === "valid" ? " is-valid" : state === "invalid" ? " is-invalid" :
        state === "note" ? " is-note" : "");
      status.textContent = text || "";
    }

    function check(row) {
      var input = row.querySelector("input[name=wallet_address]");
      var select = row.querySelector("select[name=wallet_chain]");
      var address = input.value.trim();
      var token = String(Date.now()) + Math.random();
      row.setAttribute("data-token", token);
      if (!address) { setStatus(row, "empty", ""); return Promise.resolve(); }

      // Instant pre-selection unless the user picked a chain for this row themselves.
      var guess = guessChain(address);
      if (!row.hasAttribute("data-user-chose") && guess && select.value !== guess &&
          !(guess === "eth" && EVM.indexOf(select.value) !== -1)) {
        select.value = guess;
      }
      setStatus(row, "pending", "Checking…");
      return fetch(checkUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json", Accept: "application/json", "X-CSRFToken": csrf,
          "X-Requested-With": "fetch" },
        body: JSON.stringify({ address: address, chain: select.value }),
        credentials: "same-origin"
      }).then(function (r) { if (!r.ok) throw new Error(r.status); return r.json(); }).then(function (data) {
        if (row.getAttribute("data-token") !== token) return; // a newer check superseded this one
        if (!row.hasAttribute("data-user-chose") && data.chain && select.value !== data.chain && !select.value) {
          select.value = data.chain;
        }
        if (data.valid) {
          var text = "✓ Valid " + data.chain_label + " address" + (data.format ? " · " + data.format : "");
          if (EVM.indexOf(data.chain) !== -1 && !row.hasAttribute("data-user-chose")) {
            setStatus(row, "valid", text + " — 0x addresses look the same on every EVM chain; change the network if the site uses another.");
          } else {
            setStatus(row, "valid", text);
          }
        } else {
          setStatus(row, "invalid", "✗ " + (data.error || "Not a valid address"));
        }
      }).catch(function () {
        if (row.getAttribute("data-token") === token) setStatus(row, "note", "Couldn't check right now — it will be validated when you submit.");
      });
    }

    function debounce(fn, ms) {
      var timer;
      return function () { var args = arguments; clearTimeout(timer); timer = setTimeout(function () { fn.apply(null, args); }, ms); };
    }

    function wire(row) {
      var input = row.querySelector("input[name=wallet_address]");
      var select = row.querySelector("select[name=wallet_chain]");
      var debounced = debounce(function () { check(row); }, 300);
      input.addEventListener("input", function () {
        if (!input.value.trim()) row.removeAttribute("data-user-chose");
        debounced();
      });
      input.addEventListener("paste", function () { setTimeout(function () { check(row); }, 0); });
      select.addEventListener("change", function () {
        if (select.value) row.setAttribute("data-user-chose", ""); else row.removeAttribute("data-user-chose");
        check(row);
      });
      row.querySelector("[data-remove-wallet]").addEventListener("click", function () {
        if (rowsEl.querySelectorAll("[data-wallet-row]").length > 1) {
          row.remove();
        } else {
          input.value = "";
          select.value = "";
          row.removeAttribute("data-user-chose");
          setStatus(row, "empty", "");
        }
        updateAddButton();
      });
      if (!row.hasAttribute("data-state") && input.value.trim()) {
        // Re-displayed after a failed submit: keep the server's message; treat the chain as the
        // user's own choice only if it differs from what the format suggests.
        if (select.value && select.value !== guessChain(input.value)) row.setAttribute("data-user-chose", "");
        if (!row.classList.contains("has-error")) check(row);
        else row.setAttribute("data-state", "invalid");
      }
    }

    var addButton = form.querySelector("[data-add-wallet]");
    function updateAddButton() {
      if (addButton) addButton.disabled = rowsEl.querySelectorAll("[data-wallet-row]").length >= maxRows;
    }
    if (addButton) {
      addButton.addEventListener("click", function () {
        var fragment = template.content.cloneNode(true);
        var row = fragment.querySelector("[data-wallet-row]");
        rowsEl.appendChild(fragment);
        wire(row);
        row.querySelector("input").focus();
        updateAddButton();
      });
    }

    rowsEl.querySelectorAll("[data-wallet-row]").forEach(wire);
    updateAddButton();

    form.addEventListener("submit", function (event) {
      var rows = Array.prototype.slice.call(rowsEl.querySelectorAll("[data-wallet-row]"));
      var pending = rows.filter(function (r) { return r.getAttribute("data-state") === "pending"; });
      var invalid = rows.filter(function (r) { return r.getAttribute("data-state") === "invalid"; });
      if (invalid.length) {
        event.preventDefault();
        message.textContent = "Fix or remove the invalid wallet" + (invalid.length > 1 ? "s" : "") + " first — every address must pass its checksum.";
        invalid[0].querySelector("input").focus();
      } else if (pending.length) {
        event.preventDefault();
        message.textContent = "Still checking wallets…";
        Promise.all(pending.map(check)).then(function () {
          var stillBad = rows.some(function (r) { return r.getAttribute("data-state") === "invalid"; });
          if (!stillBad) form.submit();
          else message.textContent = "Fix the invalid wallets first.";
        });
      }
    });
  }

  document.addEventListener("DOMContentLoaded", function () {
    var form = document.getElementById("submission-form");
    if (form) init(form);
  });
})();
