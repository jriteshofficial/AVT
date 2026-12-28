/* ============================================================================
   AVT NEXUS — WebGL 3D Earth (three.js, vendored locally, fully offline).
   A dotted-continent Earth built from AVT's own world landmask, with an
   atmospheric fresnel glow, animated great-circle attack paths, pulsing threat
   hotspots and orbit/zoom controls. Honest: it only plots the points AVT's
   /api/x/overview returns (real incidents, or clearly-labelled demo locations).
   Exposes window.NexusGlobe. Falls back silently if WebGL is unavailable.
   ========================================================================== */
import * as THREE from './three.module.min.js';
import { OrbitControls } from './OrbitControls.js';

const R = 2;
const SEVCOL = { critical: 0xff4d64, high: 0xff8a3d, medium: 0xffd24e, low: 0x35e1ff, info: 0x35e1ff };
const sevColor = s => new THREE.Color(SEVCOL[s] || SEVCOL.low);

function v3(lat, lon, r) {
  const phi = (90 - lat) * Math.PI / 180, th = (lon + 180) * Math.PI / 180;
  return new THREE.Vector3(-r * Math.sin(phi) * Math.cos(th), r * Math.cos(phi), r * Math.sin(phi) * Math.sin(th));
}

/* major world cities (lat, lon) used as demo attack origins/targets for the ambient threat feed */
const CITIES = [[40.71,-74.0],[34.05,-118.24],[41.88,-87.63],[51.51,-0.13],[48.85,2.35],[52.52,13.40],[55.75,37.62],[35.68,139.69],[39.90,116.40],[31.23,121.47],[22.32,114.17],[1.35,103.82],[28.61,77.21],[19.08,72.88],[25.20,55.27],[-33.87,151.21],[-23.55,-46.63],[-34.60,-58.38],[19.43,-99.13],[43.65,-79.38],[37.77,-122.42],[47.61,-122.33],[25.76,-80.19],[-26.20,28.04],[30.04,31.24],[41.01,28.98],[59.33,18.07],[52.37,4.90],[50.11,8.68],[37.57,126.98],[13.75,100.50],[-6.21,106.85],[14.60,120.98],[6.52,3.38],[-1.29,36.82],[49.28,-123.12],[60.17,24.94],[41.90,12.50],[40.42,-3.70],[-37.81,144.96],[33.69,73.05],[24.71,46.68]];
const SEV_POOL = ["low", "low", "low", "medium", "medium", "high", "high", "critical"];
const cityVec = () => { const c = CITIES[(Math.random() * CITIES.length) | 0]; return v3(c[0] + (Math.random() - 0.5) * 6, c[1] + (Math.random() - 0.5) * 6, R * 1.005); };

const G = {
  ready: false, el: null, renderer: null, scene: null, camera: null, controls: null,
  earth: null, dynamic: null, arcs: [], hotspots: [], raf: 0, reduced: false, last: 0,
  feed: [], demo: false, homeVec: null, geoHome: null, spawnAcc: 0, geoAsked: false
};

/* Build equirectangular day + night-lights textures from AVT's own world.json landmask.
   This is generated geography (the app's coastline data), not a satellite photo — honest,
   but it renders as recognisable filled continents rather than a dotted sphere. */
function earthTextures(world) {
  const W = world.w, H = world.h, lat0 = world.lat0, lat1 = world.lat1;
  const grid = [];
  for (let j = 0; j < H; j++) grid.push(BigInt("0x" + world.rows[j]).toString(2).padStart(W, "0"));
  const isLand = (j, i) => j >= 0 && j < H && i >= 0 && i < W && grid[j][i] === "1";
  const TW = 2048, TH = 1024;
  const yOf = lat => (90 - lat) / 180 * TH;
  const cw = TW / W + 1.5, ch = (Math.abs(lat1 - lat0) / (H - 1)) / 180 * TH + 1.5;

  // DAY: deep-ocean gradient + filled continents with a lighter coast
  const day = document.createElement("canvas"); day.width = TW; day.height = TH;
  const dc = day.getContext("2d");
  const og = dc.createLinearGradient(0, 0, 0, TH);
  og.addColorStop(0, "#05162b"); og.addColorStop(0.5, "#07213c"); og.addColorStop(1, "#040f1d");
  dc.fillStyle = og; dc.fillRect(0, 0, TW, TH);
  for (let j = 0; j < H; j++) {
    const lat = lat0 + j / (H - 1) * (lat1 - lat0), y = yOf(lat);
    for (let i = 0; i < W; i++) {
      if (grid[j][i] !== "1") continue;
      const x = i / (W - 1) * TW;
      const coast = !(isLand(j - 1, i) && isLand(j + 1, i) && isLand(j, i - 1) && isLand(j, i + 1));
      dc.fillStyle = coast ? "#34a7a0" : "#1d6660";
      dc.fillRect(x - cw / 2, y - ch / 2, cw, ch);
    }
  }
  dc.save(); dc.filter = "blur(2.4px)"; dc.drawImage(day, 0, 0); dc.restore();

  // NIGHT: warm/cyan city lights clustered on land (emissive, shows on the dark side)
  const night = document.createElement("canvas"); night.width = TW; night.height = TH;
  const nc = night.getContext("2d"); nc.fillStyle = "#000"; nc.fillRect(0, 0, TW, TH);
  let placed = 0, guard = 0;
  while (placed < 2400 && guard < 40000) {
    guard++;
    const j = Math.floor(Math.random() * H), i = Math.floor(Math.random() * W);
    if (grid[j][i] !== "1") continue;
    const lat = lat0 + j / (H - 1) * (lat1 - lat0), y = yOf(lat) + (Math.random() - 0.5) * ch, x = i / (W - 1) * TW + (Math.random() - 0.5) * cw;
    const r = Math.random() < 0.12 ? 2.0 : 1.0, a = 0.45 + Math.random() * 0.55;
    nc.fillStyle = Math.random() < 0.7 ? "rgba(180,240,255," + a + ")" : "rgba(255,226,170," + a + ")";
    nc.beginPath(); nc.arc(x, y, r, 0, 6.3); nc.fill(); placed++;
  }

  const dayTex = new THREE.CanvasTexture(day); dayTex.colorSpace = THREE.SRGBColorSpace; dayTex.anisotropy = 4;
  const nightTex = new THREE.CanvasTexture(night);
  return { dayTex, nightTex };
}

function buildEarth(world) {
  const grp = new THREE.Group();
  // Real NASA Blue Marble satellite textures (day + night city lights + topology bump),
  // served locally from /assets so it stays offline. Falls back to generated continents on error.
  const mat = new THREE.MeshPhongMaterial({ color: 0x0d2a4a, emissive: 0xffffff, emissiveIntensity: 0.0, shininess: 14, specular: 0x21425f });
  grp.add(new THREE.Mesh(new THREE.SphereGeometry(R, 96, 96), mat));
  const done = () => { mat.needsUpdate = true; if (G.reduced && G.renderer) G.renderer.render(G.scene, G.camera); };
  const loader = new THREE.TextureLoader();
  loader.load("/assets/earth-blue-marble.jpg",
    t => { if ("colorSpace" in t) t.colorSpace = THREE.SRGBColorSpace; t.anisotropy = 4; mat.map = t; mat.color.set(0xffffff); done(); },
    undefined,
    () => { try { const g = earthTextures(world); mat.map = g.dayTex; mat.emissive.set(0xbfefff); mat.emissiveMap = g.nightTex; mat.emissiveIntensity = 0.9; mat.color.set(0xffffff); done(); } catch (e) {} });
  loader.load("/assets/earth-night.jpg", t => { mat.emissive.set(0xffffff); mat.emissiveMap = t; mat.emissiveIntensity = 0.72; done(); }, undefined, () => {});
  loader.load("/assets/earth-topology.png", t => { mat.bumpMap = t; mat.bumpScale = 0.04; done(); }, undefined, () => {});

  // atmospheric fresnel rim
  grp.add(new THREE.Mesh(
    new THREE.SphereGeometry(R * 1.2, 64, 64),
    new THREE.ShaderMaterial({
      transparent: true, blending: THREE.AdditiveBlending, side: THREE.BackSide, depthWrite: false,
      uniforms: { c: { value: new THREE.Color(0x3ab4ff) } },
      vertexShader: "varying vec3 vN; void main(){ vN = normalize(normalMatrix * normal); gl_Position = projectionMatrix * modelViewMatrix * vec4(position,1.0); }",
      fragmentShader: "uniform vec3 c; varying vec3 vN; void main(){ float i = pow(0.66 - dot(vN, vec3(0.0,0.0,1.0)), 3.0); gl_FragColor = vec4(c, 1.0) * clamp(i,0.0,1.0); }"
    })
  ));
  return grp;
}

function buildStars() {
  const n = 1200, pos = [];
  for (let i = 0; i < n; i++) {
    const v = new THREE.Vector3().setFromSphericalCoords(28 + Math.random() * 14, Math.acos(2 * Math.random() - 1), Math.random() * Math.PI * 2);
    pos.push(v.x, v.y, v.z);
  }
  const g = new THREE.BufferGeometry(); g.setAttribute("position", new THREE.Float32BufferAttribute(pos, 3));
  return new THREE.Points(g, new THREE.PointsMaterial({ color: 0x9fb8d8, size: 0.09, transparent: true, opacity: 0.55 }));
}

function clearDynamic() {
  if (!G.dynamic) return;
  G.dynamic.traverse(o => { if (o.geometry) o.geometry.dispose(); if (o.material) o.material.dispose && o.material.dispose(); });
  G.earth.remove(G.dynamic);
  G.arcs = []; G.hotspots = [];
}

function addArc(a, b, color) {
  const mid = a.clone().add(b).multiplyScalar(0.5);
  const lift = 1 + 0.18 + a.distanceTo(b) * 0.12;
  mid.normalize().multiplyScalar(R * lift);
  const curve = new THREE.QuadraticBezierCurve3(a, mid, b);
  const pts = curve.getPoints(64);
  const geo = new THREE.BufferGeometry().setFromPoints(pts);
  const line = new THREE.Line(geo, new THREE.LineBasicMaterial({ color, transparent: true, opacity: 0.5, blending: THREE.AdditiveBlending, depthWrite: false }));
  G.dynamic.add(line);
  // travelling particle
  const dot = new THREE.Mesh(new THREE.SphereGeometry(0.022, 10, 10), new THREE.MeshBasicMaterial({ color, blending: THREE.AdditiveBlending, depthWrite: false }));
  G.dynamic.add(dot);
  G.arcs.push({ curve, dot, t: Math.random(), speed: 0.12 + Math.random() * 0.1 });
}

function addHotspot(p, color) {
  const core = new THREE.Mesh(new THREE.SphereGeometry(0.03, 12, 12), new THREE.MeshBasicMaterial({ color }));
  core.position.copy(p); G.dynamic.add(core);
  const ringGeo = new THREE.RingGeometry(0.05, 0.062, 28);
  const ring = new THREE.Mesh(ringGeo, new THREE.MeshBasicMaterial({ color, transparent: true, opacity: 0.8, side: THREE.DoubleSide, depthWrite: false }));
  ring.position.copy(p); ring.lookAt(p.clone().multiplyScalar(2));
  G.dynamic.add(ring);
  G.hotspots.push({ ring, phase: Math.random() * Math.PI * 2 });
}

/* bright "this AVT node" home marker */
function addHome(p, label) {
  const col = 0x35e1ff;
  const core = new THREE.Mesh(new THREE.SphereGeometry(0.05, 16, 16), new THREE.MeshBasicMaterial({ color: col }));
  core.position.copy(p); G.dynamic.add(core);
  for (let i = 0; i < 2; i++) {
    const ring = new THREE.Mesh(new THREE.RingGeometry(0.07, 0.085, 36), new THREE.MeshBasicMaterial({ color: col, transparent: true, opacity: 0.8, side: THREE.DoubleSide, depthWrite: false }));
    ring.position.copy(p); ring.lookAt(p.clone().multiplyScalar(2));
    G.dynamic.add(ring); G.hotspots.push({ ring, phase: i * 1.6 });
  }
}

/* ambient DEMO attack strike: origin city -> target (home, or another city) */
function spawnFeed() {
  const a = cityVec();
  const b = G.homeVec ? G.homeVec : cityVec();
  if (a.distanceTo(b) < 0.3) return;
  const col = sevColor(SEV_POOL[(Math.random() * SEV_POOL.length) | 0]);
  const mid = a.clone().add(b).multiplyScalar(0.5);
  mid.normalize().multiplyScalar(R * (1 + 0.16 + a.distanceTo(b) * 0.12));
  const curve = new THREE.QuadraticBezierCurve3(a, mid, b);
  const line = new THREE.Line(new THREE.BufferGeometry().setFromPoints(curve.getPoints(48)),
    new THREE.LineBasicMaterial({ color: col, transparent: true, opacity: 0, blending: THREE.AdditiveBlending, depthWrite: false }));
  const dot = new THREE.Mesh(new THREE.SphereGeometry(0.02, 8, 8), new THREE.MeshBasicMaterial({ color: col, blending: THREE.AdditiveBlending, depthWrite: false }));
  const impact = new THREE.Mesh(new THREE.RingGeometry(0.03, 0.05, 24), new THREE.MeshBasicMaterial({ color: col, transparent: true, opacity: 0, side: THREE.DoubleSide, depthWrite: false }));
  impact.position.copy(b); impact.lookAt(b.clone().multiplyScalar(2));
  G.dynamic.add(line); G.dynamic.add(dot); G.dynamic.add(impact);
  G.feed.push({ curve, line, dot, impact, t: 0, speed: 0.4 + Math.random() * 0.35, impactLife: 0 });
}
function removeFeed(f) {
  [f.line, f.dot, f.impact].forEach(o => { if (!o) return; G.dynamic.remove(o); o.geometry && o.geometry.dispose(); o.material && o.material.dispose(); });
}

const NexusGlobe = {
  available() { try { const c = document.createElement("canvas"); return !!(window.WebGLRenderingContext && (c.getContext("webgl2") || c.getContext("webgl"))); } catch (e) { return false; } },

  mount(el, world) {
    if (!el || !this.available()) return false;
    if (G.el === el && G.ready && G.renderer && el.contains(G.renderer.domElement)) { this.resize(); return true; }
    this.destroy();
    G.el = el; G.reduced = !!(window.OX && OX.reduced && OX.reduced());
    const w = el.clientWidth || 600, h = el.clientHeight || 420;
    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(40, w / h, 0.1, 100); camera.position.set(0, 0.35, 6.1);
    const renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true, powerPreference: "high-performance" });
    renderer.setPixelRatio(Math.min(devicePixelRatio || 1, 1.5)); renderer.setSize(w, h);
    if ("outputColorSpace" in renderer) renderer.outputColorSpace = THREE.SRGBColorSpace;
    renderer.domElement.setAttribute("aria-label", "Interactive 3D globe of attack sources. Drag to rotate, scroll to zoom.");
    el.innerHTML = ""; el.appendChild(renderer.domElement);

    scene.add(new THREE.AmbientLight(0x6688bb, 0.9));
    const dir = new THREE.DirectionalLight(0xbfe4ff, 1.1); dir.position.set(-3, 1.5, 2.5); scene.add(dir);
    // No starfield: the globe sits directly on the page (brief: remove the globe's background).

    const earth = buildEarth(world); scene.add(earth);
    const dynamic = new THREE.Group(); earth.add(dynamic);

    const controls = new OrbitControls(camera, renderer.domElement);
    controls.enableDamping = true; controls.dampingFactor = 0.06; controls.rotateSpeed = 0.5;
    controls.enablePan = false; controls.minDistance = 3.2; controls.maxDistance = 11; controls.zoomSpeed = 0.7;
    controls.autoRotate = !G.reduced; controls.autoRotateSpeed = 0.35;

    Object.assign(G, { ready: true, renderer, scene, camera, controls, earth, dynamic, last: performance.now() });

    if (G.reduced) { this.render(); } else {
      const loop = t => {
        if (!G.ready) return;
        G.raf = requestAnimationFrame(loop);
        if (document.hidden || !G.el || G.el.offsetParent === null) return;
        const dt = Math.min(0.05, (t - G.last) / 1000); G.last = t;
        for (const a of G.arcs) { a.t = (a.t + dt * a.speed) % 1; a.dot.position.copy(a.curve.getPoint(a.t)); }
        const s = 1 + Math.sin(t * 0.004) * 0.35;
        for (const hs of G.hotspots) { const k = 1 + (Math.sin(t * 0.004 + hs.phase) * 0.5 + 0.5) * 1.4; hs.ring.scale.set(k, k, k); hs.ring.material.opacity = 0.75 * (1.6 - k) / 1.6; }
        if (G.demo) {
          G.spawnAcc += dt;
          while (G.spawnAcc > 0.5 && G.feed.length < 16) { G.spawnAcc -= 0.5; spawnFeed(); }
          for (let k = G.feed.length - 1; k >= 0; k--) {
            const f = G.feed[k]; f.t += dt * f.speed;
            if (f.t < 1) { f.dot.position.copy(f.curve.getPoint(f.t)); f.line.material.opacity = Math.min(0.6, f.t * 1.3); }
            else {
              f.dot.visible = false;
              f.line.material.opacity = Math.max(0, f.line.material.opacity - dt * 1.4);
              f.impactLife += dt; const sc = 1 + f.impactLife * 6;
              f.impact.scale.set(sc, sc, sc); f.impact.material.opacity = Math.max(0, 0.85 - f.impactLife * 1.7);
              if (f.line.material.opacity <= 0.01 && f.impact.material.opacity <= 0.01) { removeFeed(f); G.feed.splice(k, 1); }
            }
          }
        }
        controls.update();
        G.renderer.render(scene, camera);
      };
      G.raf = requestAnimationFrame(loop);
    }
    window.addEventListener("resize", this._rsz = () => this.resize());
    // also re-fit when the container itself changes size (e.g. quiet<->active layout), not just the window
    if (window.ResizeObserver) { try { this._ro = new ResizeObserver(() => this.resize()); this._ro.observe(el); } catch (e) {} }
    return true;
  },

  setData(points, home, demo) {
    if (!G.ready) return;
    clearDynamic();
    G.dynamic = new THREE.Group(); G.earth.add(G.dynamic);
    G.feed = []; G.demo = !!demo; G.spawnAcc = 0;
    const hv = G.geoHome || (home && home.lat != null ? v3(home.lat, home.lon, R * 1.01) : null);
    G.homeVec = hv;
    if (hv) addHome(hv, (home && home.label) || "This AVT node");
    (points || []).slice(0, 60).forEach(p => {
      if (p.lat == null || p.lon == null) return;
      const col = sevColor(p.sev), pos = v3(p.lat, p.lon, R * 1.005);
      addHotspot(pos, col);
      if (hv) addArc(pos, hv, col);
    });
    if (G.reduced) this.render();
    this.requestGeo();
  },

  /* ask the browser (with consent) for this node's real location, and drop a home marker there.
     Honest: approximate, per-browser; cached in localStorage; silent if denied/unavailable. */
  requestGeo() {
    if (G.geoAsked || G.geoHome) return;
    G.geoAsked = true;
    try {
      const saved = JSON.parse(localStorage.getItem("nx_home") || "null");
      if (saved && saved.lat != null) { G.geoHome = v3(saved.lat, saved.lon, R * 1.01); G.homeVec = G.geoHome; addHome(G.geoHome, "This AVT node"); if (G.reduced) this.render(); return; }
    } catch (e) {}
    if (!navigator.geolocation) return;
    navigator.geolocation.getCurrentPosition(pos => {
      const lat = pos.coords.latitude, lon = pos.coords.longitude;
      try { localStorage.setItem("nx_home", JSON.stringify({ lat, lon })); } catch (e) {}
      G.geoHome = v3(lat, lon, R * 1.01); G.homeVec = G.geoHome;
      addHome(G.geoHome, "This AVT node");
      if (G.reduced) this.render();
    }, () => {}, { enableHighAccuracy: false, timeout: 8000, maximumAge: 600000 });
  },

  render() { if (G.ready) { G.controls.update(); G.renderer.render(G.scene, G.camera); } },

  resize() {
    if (!G.ready || !G.el) return;
    const w = G.el.clientWidth || 600, h = G.el.clientHeight || 420;
    G.camera.aspect = w / h; G.camera.updateProjectionMatrix(); G.renderer.setSize(w, h);
    if (G.reduced) this.render();
  },

  destroy() {
    if (G.raf) cancelAnimationFrame(G.raf);
    if (this._rsz) window.removeEventListener("resize", this._rsz);
    if (this._ro) { try { this._ro.disconnect(); } catch (e) {} this._ro = null; }
    if (G.renderer) { try { G.renderer.dispose(); G.renderer.domElement.remove(); } catch (e) {} }
    Object.assign(G, { ready: false, renderer: null, scene: null, camera: null, controls: null, earth: null, dynamic: null, arcs: [], hotspots: [], raf: 0 });
  }
};

window.NexusGlobe = NexusGlobe;
