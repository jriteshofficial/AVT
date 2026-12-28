/* Wires the WebGL 3D Earth (window.NexusGlobe, from nexus-globe.js) into the dashboard's
   "Globe" map mode. Keeps the existing panel, side list and Globe/Flat switch untouched —
   only the globe rendering itself swaps from the 2D canvas to WebGL when it's available.
   Falls back to the original 2D globe if WebGL or three.js isn't present. */
(function () {
  "use strict";
  if (typeof window.gbStart !== "function") return;

  var _start = window.gbStart;
  window.gbStart = function () {
    try {
      if (window.NexusGlobe && window.NexusGlobe.available() && typeof WORLD !== "undefined" && WORLD) {
        var box = document.getElementById("nxGlobe");
        if (box && window.NexusGlobe.mount(box, WORLD)) {
          if (typeof GB !== "undefined" && GB && GB.data && GB.data.map) {
            window.NexusGlobe.setData(GB.data.map.points, GB.data.map.home, !!GB.data.demo);
          }
          return;
        }
      }
    } catch (e) { /* fall back to the 2D globe below */ }
    return _start.apply(this, arguments);
  };

  /* nexus-globe.js is a deferred module, so the dashboard's first globe render ran on the 2D
     canvas before WebGL existed. Poll until three.js, the landmask (WORLD) and the container
     are all ready, then swap the 2D canvas for WebGL once. WORLD is a classic-script binding,
     visible here (but not inside the module), so the swap waits for real data — no premature
     fallback that would strand us on the 2D canvas. */
  var tries = 0;
  var iv = setInterval(function () {
    tries++;
    var box = document.getElementById("nxGlobe");
    var ready = window.NexusGlobe && window.NexusGlobe.available() && typeof WORLD !== "undefined" && WORLD && box;
    if (ready) {
      if (!box.querySelector("canvas") || box.querySelector("canvas.gb")) {
        try { box.innerHTML = ""; window.gbStart(); } catch (e) {}
      }
      clearInterval(iv);
    } else if (tries > 60) {
      clearInterval(iv);
    }
  }, 300);
})();
