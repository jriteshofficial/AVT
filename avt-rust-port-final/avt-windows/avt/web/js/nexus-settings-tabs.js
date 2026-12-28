/* nexus-settings-tabs.js — turns the long, stacked Settings page into tabs.
   Settings already has a left category nav (.scx-nav with .scx-l buttons) + stacked .scx-cat
   sections in #scxMain. This shows ONE category at a time (so the page is short, not a 10k-px
   wall) and the nav buttons act as tabs. Search still works across all categories; clearing it
   returns to the active tab. Reuses the existing .scx-l.cur active style. */
(function () {
  "use strict";
  let CUR = null;

  const cats = () => Array.prototype.slice.call(document.querySelectorAll("#scxMain .scx-cat"));
  const firstId = () => { const c = cats()[0]; return c ? c.id.replace(/^scx-/, "") : null; };

  function tabTo(id) {
    if (!id) return;
    CUR = id;
    cats().forEach(c => { c.hidden = (c.id !== "scx-" + id); });
    document.querySelectorAll(".scx-nav .scx-l").forEach(b => b.classList.toggle("cur", b.dataset.c === id));
    const main = document.getElementById("scxMain"); if (main) main.scrollTop = 0;
    try { window.scrollTo({ top: 0, behavior: "auto" }); } catch (e) {}
  }

  function enter() {
    if (!document.getElementById("scxMain")) return;
    const q = ((document.getElementById("scxQ") || {}).value || "").trim();
    if (q) return;                                  // searching: let the filter show all matches
    if (!CUR || !document.getElementById("scx-" + CUR)) CUR = firstId();
    if (CUR) tabTo(CUR);
  }

  if (typeof scxBuild === "function") { const _b = scxBuild; scxBuild = function () { const r = _b.apply(this, arguments); setTimeout(enter, 0); return r; }; }
  if (typeof scxFilter === "function") { const _f = scxFilter; scxFilter = function () { const r = _f.apply(this, arguments); if (!((document.getElementById("scxQ") || {}).value || "").trim()) enter(); return r; }; }

  function wrapGo() {
    if (typeof ACT !== "undefined" && ACT.scxGo && !ACT.scxGo.__tab) {
      const f = d => {
        const q=$("scxQ");if(q&&q.value){q.value="";scxFilter()}
        tabTo(d.c);
        const s = document.getElementById("scx-" + d.c);
        if (s) { const inp = s.querySelector("input,select,button"); if (inp) try { inp.focus({ preventScroll: true }); } catch (e) {} }
      };
      f.__tab = 1; ACT.scxGo = f;
    }
  }
  const open=ACT.scxOpen;
  ACT.scxOpen=d=>{
    if(d.v!=="set")return open(d);
    navTo("set");
    setTimeout(()=>{
      const block=d.t&&$(d.t),cat=block?.closest(".scx-cat")||$("scx-"+d.t);
      if(cat){ACT.scxGo({c:cat.id.slice(4)});block?.scrollIntoView({block:"center"})}
    },80);
  };
  wrapGo(); setTimeout(wrapGo, 0);

  if (typeof show === "function") { const _s = show; show = function (v) { const r = _s.apply(this, arguments); if (v === "set") setTimeout(enter, 30); return r; }; }
})();
