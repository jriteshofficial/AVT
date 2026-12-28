/* ============ AVT Scan Explorer — a CASCADE-style view of the REAL Security Self-Scan ============
   Honest by design. This visualises the 11 real checks returned by GET /api/x/selfscan. There are
   no fabricated "agent" counts and no invented scan durations: the numbers shown are AVT's own
   (checks run, findings found, score, real round-trip time). The reveal animation simply replays the
   completed scan's real results so the page feels alive, like a scanner printing its output. */
(function () {
  "use strict";
  /* group the 11 real checks into four readable phases for the node graph */
  const SX_PHASES = [
    { id: "iam", name: "Identity & Access", checks: ["accounts", "admin_mfa", "ratelimit"] },
    { id: "exp", name: "Network Exposure", checks: ["binding", "cookie_secure", "http_targets"] },
    { id: "sec", name: "Secrets at Rest", checks: ["vault", "master_key"] },
    { id: "int", name: "Integrity & Audit", checks: ["audit", "self_integrity", "setup_code"] }
  ];
  const SX_SEV = {
    high: { c: "var(--bad)", t: "high", g: "✕" },
    warn: { c: "var(--warn)", t: "warning", g: "⚠" },
    info: { c: "#6fb4ff", t: "info", g: "•" },
    ok: { c: "var(--ok)", t: "passed", g: "✓" }
  };
  const sevc = s => (SX_SEV[s] || SX_SEV.info).c;
  const sevt = s => (SX_SEV[s] || SX_SEV.info).t;
  const sevg = s => (SX_SEV[s] || SX_SEV.info).g;
  const phaseOf = id => { const p = SX_PHASES.find(p => p.checks.indexOf(id) >= 0); return p ? p.name : "Other"; };
  const SX_SHORT = { accounts: "Accounts", admin_mfa: "Admin MFA", ratelimit: "Rate limit", binding: "Binding", cookie_secure: "Cookie", http_targets: "HTTP targets", vault: "Vault", master_key: "Master key", audit: "Audit chain", self_integrity: "Code integrity", setup_code: "Setup code" };
  const shortTitle = id => SX_SHORT[id] || id;

  let SXD = null, SXTAB = "findings", SXMS = null, SXSEL = null;

  /* ---- build the page section once ---- */
  const sec = document.createElement("section");
  sec.className = "v"; sec.id = "v-scan";
  sec.innerHTML =
    '<div class="scanx">' +
      '<div class="sx-head">' +
        '<div class="sx-ti">' +
          '<span class="sx-brand">AVT &middot; <b>Scan Explorer</b></span>' +
          '<h1>Security Self-Scan</h1>' +
          '<p id="sxSub" class="mu">A read-only posture scan of AVT’s own configuration. It reports issues and suggested fixes &mdash; it never changes anything on its own.</p>' +
        '</div>' +
        '<div class="sx-stats" id="sxStats"></div>' +
      '</div>' +
      '<div class="sx-grid">' +
        '<div class="sx-graph p">' +
          '<div class="sx-gtop">' +
            '<div class="sx-run"><button class="go" data-act="sxRun">Run scan</button><span id="sxProg" class="mu"></span></div>' +
            '<div class="sx-leg"><span><i style="background:var(--bad)"></i>High</span><span><i style="background:var(--warn)"></i>Warning</span><span><i style="background:#6fb4ff"></i>Info</span><span><i style="background:var(--ok)"></i>Passed</span></div>' +
          '</div>' +
          '<div class="sx-bar"><i id="sxBar"></i></div>' +
          '<div class="sx-canvas" id="sxCanvas"></div>' +
          '<div class="sx-log" id="sxLog"></div>' +
        '</div>' +
        '<div class="sx-side p">' +
          '<div class="sx-tabs"><button class="cur" data-act="sxTab" data-t="findings">Findings <em id="sxFN">0</em></button><button data-act="sxTab" data-t="checks">Checks <em>11</em></button></div>' +
          '<div id="sxList" class="sx-list"></div>' +
        '</div>' +
      '</div>' +
    '</div>';
  document.querySelector("main").appendChild(sec);

  /* ---- top-right: score ring + stat chips (all real) ---- */
  function drawStats() {
    const d = SXD; if (!d) { $("sxStats").innerHTML = ""; return; }
    const sc = d.score, col = sc >= 85 ? "var(--ok)" : sc >= 60 ? "var(--warn)" : "var(--bad)";
    const r = 46, c = 2 * Math.PI * r, f = Math.max(0, Math.min(1, sc / 100));
    const ring = '<div class="sx-ring"><svg viewBox="0 0 120 120" role="img" aria-label="Security score ' + sc + ' of 100">' +
      '<circle cx="60" cy="60" r="' + r + '" fill="none" stroke="var(--s2)" stroke-width="9"/>' +
      '<circle cx="60" cy="60" r="' + r + '" fill="none" stroke="' + col + '" stroke-width="9" stroke-linecap="round" stroke-dasharray="' + (c * f).toFixed(1) + ' ' + c.toFixed(1) + '" transform="rotate(-90 60 60)" style="filter:drop-shadow(0 0 6px ' + col + ')"/>' +
      '<text x="60" y="59" text-anchor="middle" class="sx-score" fill="' + col + '">' + sc + '</text>' +
      '<text x="60" y="77" text-anchor="middle" class="sx-score-l">SCORE</text></svg></div>';
    const cc = d.counts || {};
    const chips = [["Checks", 11, "var(--calm)"], ["High", cc.high || 0, "var(--bad)"], ["Warnings", cc.warn || 0, "var(--warn)"], ["Passed", cc.ok || 0, "var(--ok)"]]
      .map(x => '<div class="sx-chip"><b style="color:' + x[2] + '">' + x[1] + '</b><span>' + x[0] + '</span></div>').join("");
    const when = SXMS != null ? ("Completed in " + (SXMS < 1000 ? Math.round(SXMS) + " ms" : (SXMS / 1000).toFixed(1) + " s")) : "";
    $("sxStats").innerHTML = ring + '<div class="sx-chips">' + chips + '</div>' + (when ? '<div class="sx-when mu">' + e(when) + '</div>' : "");
  }

  /* ---- the node graph (SVG): a spine feeds four phase LANES; each check is a node on its lane,
          findings are glowing diamonds that throw an arc to the right. A sweep reveals it. ---- */
  function drawGraph(animate) {
    const d = SXD; if (!d) return;
    const byId = {}; (d.findings || []).forEach(f => { byId[f.id] = f; });
    const W = 800, H = 470, x0 = 190, x1 = 752, laneY = [78, 188, 298, 408];
    const SWEEP = 2.0, spineX = 168, topY = laneY[0] - 44, botY = laneY[laneY.length - 1];
    const delayAt = x => animate ? (((x - x0) / (x1 - x0)) * SWEEP).toFixed(2) : "0";
    let bg = "", lanes = "", nodes = "", arcs = "", parts = "";
    lanes += '<line class="sx-spine" x1="' + spineX + '" y1="' + topY + '" x2="' + spineX + '" y2="' + botY + '"/>';
    nodes += '<g class="sx-nd sx-root' + (animate ? " sx-pop" : "") + '" style="--d:0s"><circle cx="' + spineX + '" cy="' + topY + '" r="13" fill="var(--s1)" stroke="var(--calm)" stroke-width="2.5"/>' +
      '<circle cx="' + spineX + '" cy="' + topY + '" r="5" fill="var(--calm)"/><text x="' + spineX + '" y="' + (topY - 18) + '" text-anchor="middle" class="sx-plab">Self-Scan</text></g>';
    SX_PHASES.forEach((p, pi) => {
      const y = laneY[pi];
      const findCt = p.checks.filter(id => byId[id] && (byId[id].severity === "high" || byId[id].severity === "warn")).length;
      const pc = findCt ? "var(--warn)" : "var(--calm)";
      lanes += '<path class="sx-conn" d="M' + spineX + ' ' + Math.max(topY, y - 60) + ' C ' + spineX + ' ' + y + ' ' + spineX + ' ' + y + ' ' + x0 + ' ' + y + '" stroke="' + pc + '"/>';
      lanes += '<line class="sx-track" x1="' + x0 + '" y1="' + y + '" x2="' + x1 + '" y2="' + y + '"/>';
      for (let tx = x0 + 18; tx < x1; tx += 36) bg += '<circle class="sx-tick" cx="' + tx + '" cy="' + y + '" r="1.1"/>';
      nodes += '<text x="10" y="' + (y - 7) + '" class="sx-lane-i">' + ("0" + (pi + 1)) + '</text>' +
        '<text x="34" y="' + (y - 7) + '" class="sx-lane-n">' + e(p.name) + '</text>' +
        '<text x="34" y="' + (y + 10) + '" class="sx-lane-c" fill="' + pc + '">' + (findCt ? findCt + " finding" + (findCt > 1 ? "s" : "") : p.checks.length + " passed") + '</text>';
      parts += '<circle class="sx-part" r="2.2" fill="' + pc + '"><animateMotion dur="' + (3.6 + pi * 0.4) + 's" repeatCount="indefinite" path="M' + x0 + ' ' + y + ' L' + x1 + ' ' + y + '"/></circle>';
      const n = p.checks.length;
      p.checks.forEach((id, ci) => {
        const f = byId[id] || { severity: "info", title: id };
        const fx = x0 + 46 + (n === 1 ? (x1 - x0 - 92) / 2 : ci * ((x1 - x0 - 92) / (n - 1)));
        const col = sevc(f.severity), big = f.severity === "high" || f.severity === "warn";
        const sh = big
          ? '<rect x="' + (fx - 7) + '" y="' + (y - 7) + '" width="14" height="14" rx="2" transform="rotate(45 ' + fx + ' ' + y + ')" fill="var(--s1)" stroke="' + col + '" stroke-width="2"/>'
          : '<circle cx="' + fx + '" cy="' + y + '" r="5.5" fill="var(--s1)" stroke="' + col + '" stroke-width="2"/>';
        nodes += '<g class="sx-nd sx-check' + (big ? " sx-find" : "") + (animate ? " sx-pop" : "") + '" style="--d:' + delayAt(fx) + 's;--cc:' + col + '" data-act="sxPick" data-id="' + e(id) + '" tabindex="0" role="button" aria-label="' + e(f.title + ": " + sevt(f.severity)) + '">' + sh +
          '<text x="' + fx + '" y="' + (y + 22) + '" text-anchor="middle" class="sx-ndl">' + e(shortTitle(id)) + '</text>' +
          '<title>' + e(f.title + " — " + sevt(f.severity)) + '</title></g>';
        if (big) arcs += '<path class="sx-arc' + (animate ? " sx-arc-draw" : "") + '" style="--d:' + delayAt(fx) + 's" d="M' + fx + ' ' + y + ' C ' + (fx + 70) + ' ' + y + ' ' + (x1 + 10) + ' ' + (y + (pi < 2 ? -34 : 34)) + ' ' + (W - 4) + ' ' + (y + (pi < 2 ? -38 : 38)) + '" stroke="' + col + '"/>';
      });
    });
    $("sxCanvas").innerHTML = '<svg viewBox="0 0 ' + W + ' ' + H + '" class="sx-svg" role="group" aria-label="Scan result graph: four phase lanes with per-check findings">' +
      '<g class="sx-bgdots">' + bg + '</g>' + lanes + arcs + parts + nodes + '</svg>' +
      '<span class="sx-sweep" aria-hidden="true"></span>';
    const g = document.querySelector("#v-scan .sx-graph");
    if (g) { g.classList.remove("run"); if (animate) { void g.offsetWidth; g.classList.add("run"); } }
  }

  /* ---- right panel: findings / all checks ---- */
  function drawList() {
    const d = SXD; if (!d) { $("sxList").innerHTML = ""; return; }
    const all = d.findings || [];
    const openCt = all.filter(f => f.severity !== "ok").length;
    $("sxFN").textContent = openCt;
    const items = SXTAB === "findings" ? all.filter(f => f.severity !== "ok") : all;
    if (!items.length) {
      $("sxList").innerHTML = '<p class="mu sx-empty">' + (SXTAB === "findings" ? "No issues found — every check passed." : "No checks ran.") + '</p>';
      return;
    }
    $("sxList").innerHTML = items.map(f => {
      const col = sevc(f.severity);
      return '<div class="sx-card' + (SXSEL === f.id ? " cur" : "") + '" data-act="sxPick" data-id="' + e(f.id) + '" style="--cc:' + col + '" tabindex="0">' +
        '<div class="sx-ch"><span class="sx-badge" style="background:' + col + '">' + e(sevt(f.severity)) + '</span>' +
        '<b>' + e(f.title) + '</b><span class="sx-ph">' + e(phaseOf(f.id)) + '</span></div>' +
        '<p class="sx-de">' + e(f.detail || "") + '</p>' +
        (f.fix ? '<p class="sx-fix"><span>Fix</span> ' + e(f.fix) + '</p>' : "") +
        '</div>';
    }).join("");
  }

  /* ---- scanner-style log: replays the real check results line by line ---- */
  function logStream() {
    const d = SXD; if (!d) return;
    const L = $("sxLog"); L.innerHTML = "";
    const items = (d.findings || []).slice();
    let i = 0;
    (function next() {
      if (i >= items.length) {
        const open = items.filter(f => f.severity !== "ok").length;
        L.insertAdjacentHTML("beforeend", '<div class="sx-ll sx-done"><span class="sx-g">✓</span> scan complete · ' + items.length + ' checks · ' + open + ' finding' + (open === 1 ? "" : "s") + '</div>');
        L.scrollTop = L.scrollHeight; return;
      }
      const f = items[i++];
      L.insertAdjacentHTML("beforeend", '<div class="sx-ll" style="color:' + sevc(f.severity) + '"><span class="sx-g">' + sevg(f.severity) + '</span> ' + e(f.title) + ' <span class="mu">— ' + e(sevt(f.severity)) + '</span></div>');
      L.scrollTop = L.scrollHeight;
      setTimeout(next, 120);
    })();
  }

  /* ---- run / load ---- */
  function run() {
    const b = document.querySelector('#v-scan [data-act="sxRun"]');
    if (b) b.disabled = true;
    $("sxProg").textContent = "Scanning…";
    const t0 = (window.performance && performance.now) ? performance.now() : Date.now();
    api("x/selfscan").then(d => {
      SXMS = ((window.performance && performance.now) ? performance.now() : Date.now()) - t0;
      SXD = d; SXSEL = null;
      drawStats(); drawGraph(true); drawList(); logStream();
      $("sxProg").textContent = "Scan complete · " + (d.counts.ok || 0) + "/11 passed";
    }).catch(er => {
      $("sxProg").textContent = "Scan could not run: " + er.message;
      $("sxCanvas").innerHTML = '<p class="mu sx-empty">' + e(er.message) + '</p>';
    }).finally(() => { if (b) b.disabled = false; });
  }
  function load() {
    if (!SXD) { run(); return; }
    drawStats(); drawGraph(false); drawList();
  }
  window.scanLoad = load;

  /* ---- actions ---- */
  ACT.sxRun = () => run();
  ACT.sxTab = (d) => {
    SXTAB = d.t;
    document.querySelectorAll("#v-scan .sx-tabs button").forEach(b => b.classList.toggle("cur", b.dataset.t === d.t));
    drawList();
  };
  ACT.sxPick = (d) => {
    SXSEL = d.id;
    const f = (SXD && SXD.findings || []).find(x => x.id === d.id);
    SXTAB = (f && f.severity === "ok") ? "checks" : "findings";
    document.querySelectorAll("#v-scan .sx-tabs button").forEach(b => b.classList.toggle("cur", b.dataset.t === SXTAB));
    drawList();
    document.querySelectorAll("#v-scan .sx-check").forEach(g => g.classList.toggle("sel", g.dataset.id === d.id));
    const card = document.querySelector("#v-scan .sx-card.cur");
    if (card) card.scrollIntoView({ block: "nearest", behavior: "smooth" });
  };

  /* ---- hook into navigation: load (and auto-run) when the page is shown ---- */
  if (typeof show === "function") {
    const _prev = show;
    show = function (v) { _prev(v); if (v === "scan") load(); };
  }
})();
