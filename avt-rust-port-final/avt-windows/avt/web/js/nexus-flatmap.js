/* Flat-map controls. Map marks and routes come only from AVT's overview response. */
(function () {
  "use strict";
  const GW = 1000, GH = 470;
  let view = null;

  function currentSvg() { return document.querySelector("#nxGlobe svg"); }
  function clampView(v) {
    const ratio = GH / GW;
    v[2] = Math.max(GW * .16, Math.min(GW, v[2]));
    v[3] = v[2] * ratio;
    v[0] = Math.max(0, Math.min(GW - v[2], v[0]));
    v[1] = Math.max(0, Math.min(GH - v[3], v[1]));
    return v;
  }
  function apply() {
    const svg = currentSvg();
    if (svg && view) svg.setAttribute("viewBox", view.map(n => n.toFixed(1)).join(" "));
  }
  function attach(svg) {
    if (svg.__avtFlatControls) return;
    svg.__avtFlatControls = true;
    if (!view) view = [0, 0, GW, GH];
    let drag = null;
    svg.addEventListener("wheel", ev => {
      ev.preventDefault();
      const r = svg.getBoundingClientRect();
      const x = view[0] + (ev.clientX - r.left) / r.width * view[2];
      const y = view[1] + (ev.clientY - r.top) / r.height * view[3];
      const next = view[2] * (ev.deltaY < 0 ? .82 : 1.22);
      const scale = next / view[2];
      view = clampView([x - (x - view[0]) * scale, y - (y - view[1]) * scale, next, 0]);
      apply();
    }, { passive: false });
    svg.addEventListener("pointerdown", ev => {
      if (ev.target.closest(".g-src")) return;
      drag = { x: ev.clientX, y: ev.clientY, view: view.slice() };
      svg.setPointerCapture(ev.pointerId);
      svg.classList.add("grab");
    });
    svg.addEventListener("pointermove", ev => {
      if (!drag) return;
      const r = svg.getBoundingClientRect();
      view = clampView([drag.view[0] - (ev.clientX - drag.x) / r.width * drag.view[2], drag.view[1] - (ev.clientY - drag.y) / r.height * drag.view[3], drag.view[2], drag.view[3]]);
      apply();
    });
    const stop = () => { drag = null; svg.classList.remove("grab"); };
    svg.addEventListener("pointerup", stop);
    svg.addEventListener("pointercancel", stop);
    apply();
  }
  function zoom(factor) {
    const next = view[2] * factor, scale = next / view[2];
    view = clampView([view[0] + (view[2] - next) / 2, view[1] + (view[3] - view[3] * scale) / 2, next, 0]);
    apply();
  }
  document.addEventListener("click", ev => {
    const b = ev.target.closest("[data-map-control]");
    if (!b) return;
    const action = b.dataset.mapControl;
    if (action === "in") zoom(.78);
    if (action === "out") zoom(1.28);
    if (action === "reset") { view = [0, 0, GW, GH]; apply(); }
  });

  const original = window.gDraw;
  if (typeof original !== "function") return;
  window.gDraw = function (data) {
    const result = original.apply(this, arguments);
    const box = document.getElementById("nxGlobe");
    const svg = box && box.querySelector("svg");
    if (svg) {
      attach(svg);
      const sources = (data && data.map && data.map.points) || [];
      const simulated = sources.filter(p => p.real === false).length;
      const live = sources.length - simulated;
      const status = document.getElementById("nxGlobeSt");
      if (status) {
        status.innerHTML = (live ? OX.chip("ok", live + " located") : "") +
          (simulated ? OX.chip("warn", simulated + " simulated sample") : "") +
          (!sources.length ? OX.chip("", "No located activity") : "");
      }
    }
    return result;
  };
})();
