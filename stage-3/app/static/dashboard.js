(function () {
  "use strict";
  var $ = function (id) { return document.getElementById(id); };
  var tokenInput = $("token"), openBtn = $("open"), refreshBtn = $("refresh"), errorEl = $("dashboard-error");
  var statusEl = $("status"), welcome = $("welcome"), fleetView = $("fleet-view"), rowsEl = $("exposures");
  var emptyEl = $("empty"), emptyEco = $("empty-eco"), moreEl = $("more"), ecoSel = $("ecosystem");
  var LIMIT = 50;
  var token = null;      // the token of the last successful open
  var seq = 0;           // guards against out-of-order responses

  function setBusy(busy) {
    openBtn.disabled = busy;
    refreshBtn.disabled = busy || token === null;
    ecoSel.disabled = busy;
  }
  function showStatus(text, kind) {
    statusEl.textContent = text;
    statusEl.className = "status" + (kind ? " " + kind : "");
    statusEl.hidden = false;
  }
  function clearStatus() { statusEl.hidden = true; statusEl.textContent = ""; }
  function showError(text) { errorEl.textContent = text; errorEl.hidden = false; }
  function clearError() { errorEl.hidden = true; errorEl.textContent = ""; }
  function hideFleet() { fleetView.hidden = true; welcome.hidden = false; rowsEl.textContent = ""; }

  function api(path, tok) {
    return fetch(path, { headers: { "Authorization": "Bearer " + tok, "Accept": "application/json" }, cache: "no-store" })
      .then(function (r) {
        return r.text().then(function (t) {
          var body = null;
          try { body = t ? JSON.parse(t) : null; } catch (e) { body = null; }
          return { status: r.status, body: body };
        });
      });
  }

  function text(el, v) { el.textContent = String(v); }

  function renderSummary(s) {
    text($("s-day"), s.day); text($("s-open"), s.open_exposures); text($("s-overdue"), s.overdue);
    text($("s-exploited"), s.exploited_open); text($("s-risk"), s.risk);
  }

  function cell(tag, cls, label, value, testid) {
    var el = document.createElement(tag);
    if (cls) el.className = cls;
    if (label) el.setAttribute("data-label", label);
    if (testid) el.setAttribute("data-testid", testid);
    el.textContent = value;
    return el;
  }

  function renderExposures(list, hasMore, eco) {
    rowsEl.textContent = "";
    list.forEach(function (e) {
      var id = e.deployment_id + "/" + e.advisory_id;
      var state = e.exploited ? "exploited" : (e.overdue ? "overdue" : "open");
      var row = document.createElement("div");
      row.className = "row";
      row.setAttribute("role", "listitem");
      row.setAttribute("data-testid", "exposure-" + id);
      row.appendChild(cell("span", "dep", "", e.deployment_id));
      row.appendChild(cell("span", "adv", "Advisory", e.advisory_id));
      row.appendChild(cell("span", "pkg", "Package", (e.ecosystem || "plain") + " " + e.package, "exposure-" + id + "-package"));
      row.appendChild(cell("span", "ver", "Running", e.version, "exposure-" + id + "-version"));
      row.appendChild(cell("span", "due", "Fix by", String(e.fix_by), "exposure-" + id + "-due"));
      row.appendChild(cell("span", "badge " + state, "", state, "exposure-" + id + "-state"));
      rowsEl.appendChild(row);
    });
    emptyEl.hidden = list.length > 0;
    emptyEco.textContent = eco ? " in " + eco : "";
    moreEl.hidden = !hasMore;
  }

  // Reads the fleet with `tok`. Resolves true when it was shown.
  function load(tok, keepView) {
    var mine = ++seq;
    var eco = ecoSel.value;
    clearError(); setBusy(true);
    showStatus("Loading the fleet…", "busy");
    var q = "/exposures?limit=" + LIMIT + (eco ? "&ecosystem=" + encodeURIComponent(eco) : "");
    return api("/summary", tok).then(function (s) {
      if (mine !== seq) return false;
      if (s.status === 401 || s.status === 403) {
        token = null; hideFleet(); clearStatus();
        showError("That token is not the ops token. The fleet is shown only to operations.");
        return false;
      }
      if (s.status !== 200 || !s.body) throw new Error("The service answered " + s.status + " for the summary.");
      return api(q, tok).then(function (x) {
        if (mine !== seq) return false;
        if (x.status === 401 || x.status === 403) {
          token = null; hideFleet(); clearStatus();
          showError("That token is not the ops token. The fleet is shown only to operations.");
          return false;
        }
        if (x.status !== 200 || !x.body) throw new Error("The service answered " + x.status + " for the exposures.");
        token = tok;
        renderSummary(s.body);
        renderExposures(x.body.exposures || [], !!x.body.has_more, eco);
        welcome.hidden = true; fleetView.hidden = false;
        clearStatus();
        return true;
      });
    }).catch(function (err) {
      if (mine !== seq) return false;
      if (!keepView) { hideFleet(); token = null; }
      showStatus("Could not read the fleet: " + (err && err.message ? err.message : "network error") + ". Try again.", "bad");
      return false;
    }).then(function (ok) {
      if (mine === seq) setBusy(false);
      return ok;
    });
  }

  $("auth-form").addEventListener("submit", function (ev) {
    ev.preventDefault();
    var tok = tokenInput.value.trim();
    if (!tok) {
      token = null; hideFleet(); clearStatus();
      showError("Enter the ops token first.");
      setBusy(false);
      tokenInput.focus();
      return;
    }
    load(tok, false);
  });
  // Refresh reads the fleet again with the token that is in the field now, keeping the ecosystem filter.
  refreshBtn.addEventListener("click", function () {
    var tok = tokenInput.value.trim();
    if (!tok) {
      token = null; hideFleet(); clearStatus();
      showError("Enter the ops token first.");
      return;
    }
    load(tok, true);
  });
  ecoSel.addEventListener("change", function () {
    if (token !== null) load(token, true);
  });
  setBusy(false);
})();
