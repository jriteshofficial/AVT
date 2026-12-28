/* nexus-flatmap.js — interactive upgrade for the FLAT threat map (23-nx52-map.js).
   Real located incidents always render from real data (gDraw in 23-nx52-map.js already draws an
   animated arc from every real source to the AVT node). This file adds, in DEMO mode only and
   clearly labelled (AVT has no global sensor network), a sample layer that mirrors that look:
   severity-coloured source nodes with city/country labels AND an animated attack line from each
   source to the AVT node — a flowing signal dash plus a comet that travels source -> AVT, so you can
   see where each (simulated) attack comes from. Click a node for the scenario; wheel-zoom + drag-pan. */
(function () {
  "use strict";
  if (typeof window.gDraw !== "function") return;

  const GW = 1000, GH = 470, gx = lon => (lon + 180) / 360 * GW, gy = lat => (84 - lat) / 142 * GH;
  const COL = { critical: "var(--bad)", high: "var(--orange,#ff8a3d)", medium: "var(--warn)", low: "var(--signal,#35e1ff)" };
  const CITIES = [
    ["New York", "United States", 40.71, -74.0], ["Los Angeles", "United States", 34.05, -118.24], ["Chicago", "United States", 41.88, -87.63],
    ["Toronto", "Canada", 43.65, -79.38], ["Mexico City", "Mexico", 19.43, -99.13], ["São Paulo", "Brazil", -23.55, -46.63],
    ["Buenos Aires", "Argentina", -34.6, -58.38], ["London", "United Kingdom", 51.51, -0.13], ["Paris", "France", 48.85, 2.35],
    ["Amsterdam", "Netherlands", 52.37, 4.9], ["Frankfurt", "Germany", 50.11, 8.68], ["Berlin", "Germany", 52.52, 13.4],
    ["Madrid", "Spain", 40.42, -3.7], ["Rome", "Italy", 41.9, 12.5], ["Stockholm", "Sweden", 59.33, 18.07],
    ["Moscow", "Russia", 55.75, 37.62], ["Istanbul", "Turkey", 41.01, 28.98], ["Dubai", "UAE", 25.2, 55.27],
    ["Riyadh", "Saudi Arabia", 24.71, 46.68], ["Tel Aviv", "Israel", 32.08, 34.78], ["Lagos", "Nigeria", 6.52, 3.38],
    ["Nairobi", "Kenya", -1.29, 36.82], ["Johannesburg", "South Africa", -26.2, 28.04], ["Cairo", "Egypt", 30.04, 31.24],
    ["Mumbai", "India", 19.08, 72.88], ["New Delhi", "India", 28.61, 77.21], ["Karachi", "Pakistan", 24.86, 67.0],
    ["Singapore", "Singapore", 1.35, 103.82], ["Jakarta", "Indonesia", -6.21, 106.85], ["Bangkok", "Thailand", 13.75, 100.5],
    ["Hong Kong", "China", 22.32, 114.17], ["Shanghai", "China", 31.23, 121.47], ["Beijing", "China", 39.9, 116.4],
    ["Seoul", "South Korea", 37.57, 126.98], ["Tokyo", "Japan", 35.68, 139.69], ["Sydney", "Australia", -33.87, 151.21]
  ];
  const SCEN = ["Brute-force login attempts", "Port scan sweep", "Malware beacon / C2 callback", "DDoS traffic source", "Phishing campaign sender", "SQL injection probing", "Credential stuffing", "RDP exploit attempt", "Botnet command & control", "Suspicious data exfiltration", "Web shell upload attempt", "DNS tunnelling"];
  const MITRE = ["T1110 Brute Force", "T1046 Network Service Discovery", "T1071 Application Layer Protocol", "T1498 Network DoS", "T1566 Phishing", "T1190 Exploit Public-Facing App", "T1110.004 Credential Stuffing", "T1021.001 Remote Desktop Protocol", "T1071.001 Web Protocols", "T1041 Exfiltration Over C2", "T1505.003 Web Shell", "T1572 Protocol Tunnelling"];
  const SEVS = ["critical", "high", "high", "medium", "critical", "high", "medium", "high", "critical", "medium"];
  const TARGETS = ["Finance subnet", "Mail server", "VPN gateway", "Web front-end", "Domain controller", "File server", "Badge/IoT VLAN", "Database cluster"];
  const PORTS = [22, 3389, 443, 445, 80, 1433, 53, 25, 8080, 23];

  const hsh = s => { let h = 0; for (let i = 0; i < s.length; i++) h = (h * 31 + s.charCodeAt(i)) | 0; return Math.abs(h); };
  const ago = m => m < 1 ? "just now" : m < 60 ? m + " min ago" : Math.floor(m / 60) + " h " + (m % 60) + " min ago";
  let NODES = null;
  function build() {
    if (NODES) return NODES;
    NODES = CITIES.map(([city, country, lat, lon]) => {
      const h = hsh(city);
      return {
        city, country, lat, lon,
        sev: SEVS[h % SEVS.length], scen: SCEN[h % SCEN.length], mitre: MITRE[h % MITRE.length],
        target: TARGETS[h % TARGETS.length], port: PORTS[h % PORTS.length], hits: 3 + h % 180, seen: h % 48,
        ip: (11 + h % 200) + "." + (h % 255) + "." + ((h >> 4) % 255) + "." + ((h >> 8) % 255)
      };
    });
    return NODES;
  }

  /* Animated attack lines: one arc per source, bending toward the AVT node, with a flowing signal
     dash and a comet that travels from the source to AVT. Mirrors the real-data arcs in gDraw. */
  function arcLayer(home) {
    if (!home) return "";
    const Hx = gx(home.lon), Hy = gy(home.lat), nodes = build(), red = (window.OX && OX.reduced && OX.reduced());
    return '<g class="flat-arcs">' + nodes.map((n, i) => {
      const x = gx(n.lon), y = gy(n.lat), col = COL[n.sev] || COL.high;
      const mx = (x + Hx) / 2, my = Math.min(y, Hy) - Math.abs(x - Hx) * 0.22 - 26;
      const path = "M" + x.toFixed(1) + " " + y.toFixed(1) + " Q" + mx.toFixed(1) + " " + my.toFixed(1) + " " + Hx.toFixed(1) + " " + Hy.toFixed(1);
      return '<path class="g-arc" d="' + path + '" stroke="' + col + '"/>' + (red ? "" :
        '<path class="g-sig" d="' + path + '" stroke="' + col + '" style="animation-delay:-' + (i * 0.31).toFixed(2) + 's"/>' +
        '<circle r="2.4" class="g-comet" fill="' + col + '"><animateMotion dur="' + (2.3 + i % 5 * 0.4).toFixed(2) + 's" begin="-' + (i * 0.33).toFixed(2) + 's" repeatCount="indefinite" path="' + path + '"/></circle>');
    }).join("") + "</g>";
  }

  function nodeLayer() {
    const nodes = build();
    return '<g class="flat-demo">' + nodes.map((n, i) => {
      const x = gx(n.lon).toFixed(1), y = gy(n.lat).toFixed(1), c = COL[n.sev] || COL.high;
      return '<g class="fn" data-i="' + i + '" tabindex="0" role="button" aria-label="' + n.city + ', ' + n.country + ': ' + n.scen + ' (demo)">' +
        '<circle cx="' + x + '" cy="' + y + '" r="4" fill="' + c + '" opacity=".22"><animate attributeName="r" values="4;13;4" dur="2.6s" begin="' + (i % 10 * 0.2).toFixed(1) + 's" repeatCount="indefinite"/><animate attributeName="opacity" values=".35;0;.35" dur="2.6s" begin="' + (i % 10 * 0.2).toFixed(1) + 's" repeatCount="indefinite"/></circle>' +
        '<circle cx="' + x + '" cy="' + y + '" r="3" fill="' + c + '" class="fn-core"/>' +
        '<text x="' + x + '" y="' + (gy(n.lat) - 7).toFixed(1) + '" class="fn-l" text-anchor="middle">' + n.city + '</text>' +
        '<title>' + n.city + ", " + n.country + " — " + n.scen + " (demo)</title></g>";
    }).join("") + "</g>";
  }

  function showNode(i) {
    const n = build()[i], host = document.getElementById("nxGlobeP"); if (!n || !host) return;
    const d = window.__flatD, homeLabel = (d && d.map && d.map.home && d.map.home.label) || "AVT";
    const old = host.querySelector(".fn-pop"); if (old) old.remove();
    const c = COL[n.sev] || COL.high;
    const pop = document.createElement("div");
    pop.className = "fn-pop";
    pop.innerHTML =
      '<button class="fn-x" aria-label="Close">×</button>' +
      '<span class="fn-badge" style="background:' + c + '">' + n.sev + ' &middot; demo</span>' +
      '<h3>' + n.city + ', ' + n.country + '</h3>' +
      '<p class="fn-scen">' + n.scen + ' &rarr; AVT (' + homeLabel + ')</p>' +
      '<dl class="fn-dl">' +
      '<div><dt>Technique</dt><dd>' + n.mitre + '</dd></div>' +
      '<div><dt>Target</dt><dd>' + n.target + '</dd></div>' +
      '<div><dt>Source IP</dt><dd>' + n.ip + ' :' + n.port + '</dd></div>' +
      '<div><dt>Attempts</dt><dd>' + n.hits + '</dd></div>' +
      '<div><dt>Last seen</dt><dd>' + ago(n.seen) + '</dd></div>' +
      '<div><dt>Coordinates</dt><dd>' + n.lat.toFixed(2) + ', ' + n.lon.toFixed(2) + '</dd></div>' +
      '</dl>' +
      '<p class="fn-note">Simulated attack scenario (demo data). A real deployment plots only located incidents from your own telemetry, each with its own line to this node.</p>';
    host.appendChild(pop);
    pop.querySelector(".fn-x").onclick = () => pop.remove();
  }

  function attachZoom(svg) {
    if (svg.__zoom) return; svg.__zoom = true;
    let vb = [0, 0, GW, GH];
    const apply = () => svg.setAttribute("viewBox", vb.map(v => v.toFixed(1)).join(" "));
    svg.addEventListener("wheel", ev => {
      ev.preventDefault();
      const r = svg.getBoundingClientRect();
      const mx = vb[0] + (ev.clientX - r.left) / r.width * vb[2];
      const my = vb[1] + (ev.clientY - r.top) / r.height * vb[3];
      const f = ev.deltaY < 0 ? 0.85 : 1.18;
      let nw = Math.min(GW, Math.max(GW * 0.12, vb[2] * f)), nh = nw * (GH / GW);
      vb[0] = Math.min(Math.max(0, mx - (mx - vb[0]) * (nw / vb[2])), GW - nw);
      vb[1] = Math.min(Math.max(0, my - (my - vb[1]) * (nh / vb[3])), GH - nh);
      vb[2] = nw; vb[3] = nh; apply();
    }, { passive: false });
    let down = null, moved = false;
    svg.addEventListener("pointerdown", ev => { down = { x: ev.clientX, y: ev.clientY, vx: vb[0], vy: vb[1] }; moved = false; svg.setPointerCapture(ev.pointerId); });
    svg.addEventListener("pointermove", ev => {
      if (!down) return;
      const r = svg.getBoundingClientRect(), dx = (ev.clientX - down.x) / r.width * vb[2], dy = (ev.clientY - down.y) / r.height * vb[3];
      if (Math.abs(ev.clientX - down.x) + Math.abs(ev.clientY - down.y) > 4) { moved = true; svg.classList.add("grab"); }
      vb[0] = Math.min(Math.max(0, down.vx - dx), GW - vb[2]); vb[1] = Math.min(Math.max(0, down.vy - dy), GH - vb[3]); apply();
    });
    svg.addEventListener("pointerup", ev => {
      svg.classList.remove("grab");
      if (down && !moved) {
        const t = document.elementFromPoint(ev.clientX, ev.clientY);
        const g = t && t.closest && t.closest(".fn");
        if (g) showNode(+g.dataset.i);
      }
      down = null;
    });
    svg.addEventListener("keydown", ev => { if (ev.key === "Enter") { const g = document.activeElement && document.activeElement.closest && document.activeElement.closest(".fn"); if (g) showNode(+g.dataset.i); } });
  }

  const _gd = window.gDraw;
  window.gDraw = function (d) {
    const r = _gd.apply(this, arguments);
    try {
      window.__flatD = d;
      const box = document.getElementById("nxGlobe"); if (!box) return r;
      const svg = box.querySelector("svg"); if (!svg) return r;       // flat mode only (globe uses canvas)
      if (d && d.demo) {
        const home = d.map && d.map.home;
        // arcs first (behind the node cores), then the pulsing source nodes
        if (!svg.querySelector(".flat-arcs")) svg.insertAdjacentHTML("beforeend", arcLayer(home));
        if (!svg.querySelector(".flat-demo")) svg.insertAdjacentHTML("beforeend", nodeLayer());
        const emp = box.querySelector(".g-empty"); if (emp) emp.remove();
        const st = document.getElementById("nxGlobeSt");
        if (st) { try { st.innerHTML = OX.chip("warn", "Demo attack feed · " + build().length + " sources (sample) · live paths to AVT · click a node"); } catch (e) {} }
      }
      attachZoom(svg);
    } catch (e) {}
    return r;
  };
})();
