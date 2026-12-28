/* ================= AVT 5.0: workspace core =================
   Per-user preferences, the compact dashboard strip, the Settings Center, and a small modal used by both.
   Everything here reads real AVT endpoints; where something is not measured or not configured, it says so. */
const OX={prefs:null,subs:[],
 on(f){this.subs.push(f);if(this.prefs)try{f(this.prefs)}catch(x){}},
 _emit(){document.body.classList.toggle("ox-reduce",this.reduced());this.subs.forEach(f=>{try{f(this.prefs)}catch(x){}})},
 load(){return api("x/prefs").then(p=>{this.prefs=p;this._emit();return p}).catch(()=>null)},
 save(d){return api("x/prefs","POST",d).then(p=>{this.prefs=p;this._emit();return p})},
 reduced(){return matchMedia("(prefers-reduced-motion: reduce)").matches||document.body.classList.contains("calm")||!!(this.prefs&&this.prefs.motion&&this.prefs.motion.reduce)},
 chip:(cls,t)=>'<span class="ox-chip '+cls+'"><i></i>'+e(t)+"</span>",
 /* a small in-page dialog (no browser confirm(), which blocks automation and looks foreign) */
 ask(title,text,yes,no){return new Promise(res=>{let m=$("oxModal");if(!m){m=document.createElement("div");m.id="oxModal";m.setAttribute("role","dialog");m.setAttribute("aria-modal","true");document.body.appendChild(m)}
  m.innerHTML='<div class="oxm-card"><h2>'+e(title)+"</h2><p>"+e(text)+'</p><div class="oxm-row"><button data-oxm="0">'+e(no||"Cancel")+'</button><button class="go" data-oxm="1">'+e(yes||"OK")+"</button></div></div>";m.classList.add("on");
  const done=v=>{m.classList.remove("on");m.onclick=null;document.removeEventListener("keydown",key);res(v)},key=ev=>{if(ev.key==="Escape")done(false)};
  m.onclick=ev=>{const b=ev.target.closest("[data-oxm]");if(b)done(b.dataset.oxm==="1");else if(ev.target===m)done(false)};document.addEventListener("keydown",key);setTimeout(()=>m.querySelector(".go").focus(),30)})}};
matchMedia("(prefers-reduced-motion: reduce)").addEventListener("change",()=>OX._emit());
new MutationObserver(()=>document.body.classList.toggle("ox-reduce",OX.reduced())).observe(document.body,{attributes:true,attributeFilter:["class"]});
setTimeout(()=>OX.load(),400);

/* ---------- neutral wording for things built in code (static text is changed in index.html) ---------- */
(function(){const ps=$("profS");if(ps){ps.setAttribute("aria-label","Zone view");ps.title="Show all zones or one zone"}
 const relabel=()=>{const o=ps&&ps.querySelector('option[value="all"]');if(o&&o.textContent!=="All zones")o.textContent="All zones"};relabel();if(ps)new MutationObserver(relabel).observe(ps,{childList:true});
 const ph=(id,t,p,src)=>{const v=$("v-"+id);if(!v)return;let h=v.querySelector(":scope>.nx-ph");if(!h){h=document.createElement("div");h.className="nx-ph";v.prepend(h)}h.innerHTML="<div><h1>"+e(t)+"</h1><p>"+e(p)+'</p></div><span class="src">'+e(src)+"</span>"};OX.ph=ph;
 ph("live","Zones","Devices by zone and how they are doing right now. For paths and the live device radar, open Network map.","Source: device inventory and live updates");
 ph("set","Settings","Search across categories or choose a section. Unsaved changes are marked.","AVT configuration");
 Object.assign(PAGEINFO,{live:["Zones","Devices by zone and how they are doing right now. For paths and the live device radar, open Network map.","Source: device inventory and live updates"],
  nmap:["Network map","Every device, zone and the gateway as one selectable map, plus a live radar of who joined, left or changed. Positions are logical hops, not physical places.","Source: inventory, presence checks, Wi-Fi accounting and incidents"]})})();

/* ---------- dashboard: a compact information strip instead of the banner ---------- */
function oxHero(){const d=OV,h=document.querySelector("#v-ov .hero3");if(!d||!h)return;const k=d.kpi,ps=d.posture.score,pc=ps>=80?"ok":ps>=50?"warn":"bad",hl=d.health||{};
 const worst=[["CPU",hl.cpu],["memory",hl.mem],["disk",hl.disk]].filter(x=>x[1]!=null).sort((a,b)=>b[1]-a[1])[0]||["",0],load=worst[1],hc=hl.at?(load>=90?"bad":load>=75?"warn":"ok"):"";
 const alert=k.critical?OX.chip("bad",k.critical+" critical open"):k.open?OX.chip("warn",k.open+" open incident"+(k.open===1?"":"s")):OX.chip("ok","No open incidents");
 const keep=$("clockHold");if(keep)keep.remove();h.classList.add("ox-strip");h.setAttribute("aria-label","Status summary");
 h.innerHTML='<div class="oxs-brand"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 2.5l8 3.1v6.1c0 5-3.4 8.6-8 10.3-4.6-1.7-8-5.3-8-10.3V5.6z"/><path d="M8.6 12.2l2.3 2.3 4.6-4.9"/></svg><div><b>AVT</b><span>'+e(d.org||"Your organization")+"</span></div></div>"+
  '<div class="oxs-cell"><span>Security posture</span><b class="ox-num '+pc+'">'+ps+'<small>/100</small></b><button class="oxs-why" data-act="oxPosture" aria-label="How the posture score is calculated">How?</button></div>'+
  '<div class="oxs-cell"><span>Important alerts</span>'+alert+"</div>"+
  '<div class="oxs-cell"><span>System health</span>'+(hl.at?'<b class="ox-num '+hc+'">'+Math.round(load)+'<small>% '+e(worst[0])+'</small></b>':'<b class="mu">not measured</b>')+"</div>"+
  '<div class="oxs-cell"><span>Devices online</span><b class="ox-num">'+k.online+"<small> of "+k.devices+"</small></b></div>"+
  '<div class="oxs-cell oxs-end"><span>Last updated</span><b class="oxs-t" title="'+e(new Date(d.now*1000).toLocaleString())+'">'+e(new Date(d.now*1000).toLocaleTimeString([],{hour:"2-digit",minute:"2-digit",second:"2-digit"}))+"</b>"+(d.demo?OX.chip("sim","Sample data"):OX.chip("ion","Live data"))+'</div><div id="clockHold" hidden></div><span id="dD" hidden></span><span id="hiT" hidden></span><span id="hiS" hidden></span>';if(keep){keep.hidden=true;$("clockHold").replaceWith(keep)}}
ACT.oxPosture=()=>OX.ask("Security posture",(OV&&OV.posture.how)||"","Open incidents","Close").then(y=>{if(y)navTo("inc")});
(function(){const _d=ovDraw;ovDraw=function(){_d();oxHero()}})();

/* ================= Settings Center ================= */
const SCX=[
 ["look","Appearance & cursor","Theme, text size, calm mode, the pointer, your organization's name and logo.",["Name and look","Time and weather","Cursor and motion"]],
 ["net","Network & discovery","What AVT may look at on your network, IP location, network policies and sample data.",["Permissions","IP location","Network policies","Sample data"]],
 ["maya","AI & avatar","Choose the AI connection, appearance and assistant name.",["AI connection","Assistant name","You and the assistant","Avatar Studio"]],
 ["voice","Voice & wake word","Compare speech models, test wake words and adjust live conversation.",["Voice control","Voice","Real-time","Realtime","Live conversation"]],
 ["notify","Phone & on-call","Pair a device and configure alert escalation.",["Phone","On-call"]],
 ["sec","Security, keys & backups","Encrypted key vault, sign-in protection, backups, e-mail and the audit trail.",["Security status"]],
 ["int","Integrations & EVOLVE","Connected systems, threat-intelligence sources and security-tool connectors, with their real state.",["Integration status"]]];
let SCX_DIRTY=new Set(),SCX_BUILT=false;
const SCX_AUTO=new Set(["s_theme","s_scale","s_calm","scxQ","oxCurOn","oxCurStyle","oxCurInt","oxMotion"]);   /* these save (or only filter) the moment they change */
function scxBuild(){const v=$("v-set");if(!v||SCX_BUILT)return;SCX_BUILT=true;
 const panels=[...v.querySelectorAll(".p")].filter(p=>p.querySelector("h2"));
 /* renames: the content of these panels did not change */
 panels.forEach(p=>{const h=p.querySelector("h2"),t=h.firstChild&&h.firstChild.nodeType===3?h.firstChild:null,txt=h.textContent.trim();
  if(txt.startsWith("Assistant avatar")&&t)t.textContent="Assistant name ";if(txt.startsWith("Demo data")&&t)t.textContent="Sample data ";if(txt.startsWith("Campus rules")&&t)t.textContent="Network policies "});
 const wrap=document.createElement("div");wrap.className="scx";
 wrap.innerHTML='<aside class="scx-nav" aria-label="Settings sections"><label class="scx-search"><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="11" cy="11" r="7"/><path d="M20 20l-3.5-3.5"/></svg><input id="scxQ" type="search" placeholder="Search settings" autocomplete="off" aria-label="Search settings"></label>'+
  SCX.map(([id,t])=>'<button class="scx-l" data-act="scxGo" data-c="'+id+'"><span>'+e(t)+'</span><i id="scxN_'+id+'"></i></button>').join("")+'<p class="scx-dirty" id="scxDirty" hidden></p></aside><div class="scx-main" id="scxMain"></div>';
 const head=v.querySelector(":scope>.nx-ph");if(head)head.after(wrap);else v.prepend(wrap);
 const main=wrap.querySelector("#scxMain"),cats={};
 SCX.forEach(([id,t,d])=>{const s=document.createElement("section");s.className="scx-cat";s.id="scx-"+id;s.innerHTML='<header><h2 class="scx-h">'+e(t)+"</h2><p>"+e(d)+'</p></header><div class="scx-grid"></div>';main.appendChild(s);cats[id]=s.querySelector(".scx-grid")});
 const more=document.createElement("section");more.className="scx-cat";more.id="scx-more";more.innerHTML='<header><h2 class="scx-h">More</h2></header><div class="scx-grid"></div>';
 /* new panels */
 cats.look.insertAdjacentHTML("beforeend",'<div class="p" id="scxCursor"><h2>Cursor and motion</h2><p class="mu">A reactive pointer for mouse and trackpad. It turns itself off on touch screens, when your system asks for reduced motion, and in calm mode. Saved for your account only.</p>'+
  '<label class="ck"><input type="checkbox" id="oxCurOn"><span>Reactive cursor (optional)<small>Off by default: your normal mouse pointer is used. When on, it changes shape over buttons, map targets, Maya and risky actions.</small></span></label>'+
  '<label class="fl" for="oxCurStyle">Style</label><select id="oxCurStyle"><option value="reticle">Reticle: ring, dot and target brackets</option><option value="minimal">Minimal: dot and soft ring</option></select>'+
  '<label class="fl" for="oxCurInt">Intensity <span id="oxCurIntV"></span></label><input type="range" id="oxCurInt" min="0" max="100" step="5">'+
  '<label class="ck"><input type="checkbox" id="oxMotion"><span>Reduce motion for me<small>Like calm mode, but only for your account: no cursor effects and still avatars.</small></span></label>'+
  '<div class="ox-try" id="oxTry" aria-label="Cursor preview"><button type="button">Button</button><span data-cursor="scan" class="oxt-scan">Map target</span><span data-cursor="ai" class="oxt-ai">Maya</span><button type="button" class="bad" data-cursor="danger">Isolate</button><input placeholder="Text field" aria-label="Text field preview"></div><p class="mu" id="oxCurNote"></p></div>');
 cats.net.insertAdjacentHTML("beforeend",'<div class="p" id="scxGeo"><h2>IP location <small>HTTPS only, off by default</small></h2><div id="scxGeoB"></div></div>');
 cats.sec.insertAdjacentHTML("beforeend",'<div class="p" id="scxSec"><h2>Security status</h2><div id="scxSecB"></div></div>');
 cats.int.insertAdjacentHTML("beforeend",'<div class="p" id="scxInt"><h2>Integration status</h2><div id="scxIntB"></div></div>');
 cats.maya.insertAdjacentHTML("beforeend",'<div class="p" id="scxAvatar"><h2>Avatar Studio</h2><div id="oxStudio"></div></div>');
 panels.forEach(p=>{const txt=p.querySelector("h2").textContent.trim();const c=SCX.find(c=>c[3].some(n=>txt.startsWith(n)));(c?cats[c[0]]:more.querySelector(".scx-grid")).appendChild(p)});
 if(more.querySelector(".p")){main.appendChild(more);wrap.querySelector(".scx-nav").insertAdjacentHTML("beforeend",'<button class="scx-l" data-act="scxGo" data-c="more">More</button>')}
 cats.notify.insertAdjacentHTML("afterbegin",'<div class="p"><h2>Phone pairing</h2><p>View alerts and review approvals from a paired phone.</p><button class="go" data-act="nav" data-v="phone">Connected phones</button></div>');
 SCX.forEach(([id])=>{const g=cats[id],order=SCX.find(c=>c[0]===id)[3];[...g.children].sort((a,b)=>idx(a)-idx(b)).forEach(n=>g.appendChild(n));function idx(n){const t=(n.querySelector("h2")||{}).textContent||"";const i=order.findIndex(o=>t.trim().startsWith(o));return i<0?99:i}});
 v.querySelectorAll(":scope > .g, :scope > .p").forEach(n=>{if(!n.querySelector(".p,h2"))n.remove()});
 v.querySelectorAll(":scope > .g").forEach(n=>{if(!n.children.length)n.remove()});
 /* counts, search, unsaved-change tracking */
 SCX.forEach(([id])=>{$("scxN_"+id).textContent=cats[id].querySelectorAll(":scope > .p").length});
 $("scxQ").addEventListener("input",scxFilter);
 main.addEventListener("input",scxMark);main.addEventListener("change",scxMark);
 main.addEventListener("click",ev=>{const b=ev.target.closest("button");if(!b)return;const p=b.closest(".p");if(p&&(b.classList.contains("go")||/save|apply|start|stop|remove|reset|use|test/i.test(b.textContent)))scxClean(p)});   /* a save attempt clears the mark at once; a failed save says so in its own message */
 const io=new IntersectionObserver(es=>{es.forEach(en=>{if(en.isIntersecting){const id=en.target.id.slice(4);document.querySelectorAll(".scx-l").forEach(b=>b.classList.toggle("cur",b.dataset.c===id))}})},{rootMargin:"-30% 0px -60% 0px"});
 main.querySelectorAll(".scx-cat").forEach(s=>io.observe(s));
 OX.on(scxCursorFill);scxCursorWire();if(typeof oxStudioBuild==="function")oxStudioBuild($("oxStudio"))}
function scxMark(ev){const t=ev.target;if(!t||SCX_AUTO.has(t.id)||t.closest(".ox-try")||t.closest("#oxStudio"))return;const p=t.closest(".p");if(!p||!p.closest("#scxMain"))return;
 p._edit=Date.now();if(!p.classList.contains("dirty")){p.classList.add("dirty");const h=p.querySelector("h2");if(h&&!h.querySelector(".scx-un"))h.insertAdjacentHTML("beforeend",' <span class="scx-un">Unsaved</span>')}SCX_DIRTY.add(p);scxDirtyNote()}
function scxClean(p){p.classList.remove("dirty");const u=p.querySelector(".scx-un");if(u)u.remove();SCX_DIRTY.delete(p);scxDirtyNote()}
function scxDirtyNote(){const n=SCX_DIRTY.size,d=$("scxDirty");if(!d)return;d.hidden=!n;d.textContent=n+" section"+(n===1?"":"s")+" with unsaved changes"}
function scxFilter(){const q=$("scxQ").value.trim().toLowerCase();document.querySelectorAll("#scxMain .scx-cat").forEach(c=>{let any=false;c.querySelectorAll(":scope .scx-grid > .p").forEach(p=>{const hit=!q||p.textContent.toLowerCase().includes(q);p.hidden=!hit;any=any||hit});c.hidden=!any});
 let none=$("scxNone");if(!none){none=document.createElement("p");none.id="scxNone";none.className="nx-empty";$("scxMain").prepend(none)}none.hidden=!!document.querySelector("#scxMain .scx-cat:not([hidden])");none.textContent='No setting matches "'+$("scxQ").value+'". Try a shorter word, such as "key", "voice" or "theme".'}
/* a settings refresh from the server (another tab, Maya, a voice command) never overwrites a field you are still editing */
(function(){if(typeof fillSet!=="function")return;const _f=fillSet;fillSet=function(){const keep=[];SCX_DIRTY.forEach(p=>p.querySelectorAll("input,select,textarea").forEach(i=>{if(i.type==="file")return;keep.push([i,i.type==="checkbox"||i.type==="radio"?i.checked:i.value])}));
 const r=_f.apply(this,arguments);keep.forEach(([i,v])=>{if(i.type==="checkbox"||i.type==="radio")i.checked=v;else i.value=v});return r}})();
/* many older settings save themselves when a field changes: any successful settings write clears sections edited just before it */
(function(){const _api=api;api=function(p,m){const r=_api.apply(this,arguments);if(m==="POST"&&SCX_DIRTY.size){const t0=Date.now();r.then(()=>{SCX_DIRTY.forEach(x=>{if(t0-(x._edit||0)<4000)scxClean(x)})}).catch(()=>{})}return r}})();
ACT.scxGo=d=>{const s=$("scx-"+d.c);if(s){s.scrollIntoView({behavior:OX.reduced()?"auto":"smooth",block:"start"});const f=s.querySelector("input,select,button");if(f)f.focus({preventScroll:true})}};
/* leaving the page with unsaved changes asks first */
addEventListener("beforeunload",ev=>{if(SCX_DIRTY.size){ev.preventDefault();ev.returnValue=""}});
(function(){const _s=show;show=function(v){if(page==="set"&&v!=="set"&&SCX_DIRTY.size&&!show._ok){OX.ask("Leave without saving?",SCX_DIRTY.size+" settings section"+(SCX_DIRTY.size===1?" has":"s have")+" changes that are not saved.","Leave without saving","Stay").then(y=>{if(y){SCX_DIRTY.forEach(scxClean);show._ok=1;try{show(v)}finally{show._ok=0}}});return}
 _s(v);if(v==="set"){scxBuild();scxLoadAsync()}}})();
function scxLoadAsync(){
 /* IP location: the same controls as on Keys, backups and e-mail */
 const g=$("scxGeoB");if(g){if(!can("settings.manage"))g.innerHTML='<p class="mu">Changing IP location needs the settings permission.</p>';else api("x/geo").then(r=>{geoDrawInto(g,r)}).catch(er=>NX.error(g,er))}
 /* security status: each line comes from its own endpoint; a refused one says why */
 const sb=$("scxSecB");if(sb){NX.loading(sb);const rows=[];const sa=can("system.admin"),row=(t,st,txt,btn)=>'<div class="scx-row"><div><b>'+e(t)+"</b><span>"+txt+"</span></div>"+st+(btn||"")+"</div>";
  const go=(v,tab,l)=>'<button class="sm" data-act="scxOpen" data-v="'+v+'"'+(tab?' data-t="'+tab+'"':"")+">"+e(l)+"</button>";
  Promise.all([sa?api("x/vault").catch(()=>null):null,sa?api("x/backups").catch(()=>null):null,sa?api("x/mail").catch(()=>null):null]).then(([vt,bk,ml])=>{
   rows.push(vt?row("Encrypted key vault",vt.crypto?OX.chip("ok",vt.algorithm):OX.chip("bad","Not encrypted"),vt.crypto?(vt.active?"Active key "+e(vt.active)+", "+vt.keys.length+" key"+(vt.keys.length===1?"":"s")+" on the keyring":"No secret stored yet")+(vt.plaintext&&vt.plaintext.length?", <b class=\"wn\">"+vt.plaintext.length+" stored in plain text</b>":""):"Install the cryptography package to encrypt stored keys.",go("sc","keys","Keys")):row("Encrypted key vault",OX.chip("","Super Administrator only"),"Only the Super Administrator can see the key vault."));
   rows.push(bk?row("Encrypted backups",bk.backups.length?OX.chip("ok",bk.backups.length+" backup"+(bk.backups.length===1?"":"s")):OX.chip("warn","No backup yet"),bk.backups.length?"Newest: "+e(fdt(bk.backups[0].ts||bk.backups[0].mtime||0)):"Create one and keep the passphrase somewhere safe.",go("sc","backup","Backups")):row("Encrypted backups",OX.chip("","Super Administrator only"),"Only the Super Administrator manages backups."));
   rows.push(ml?row("E-mail delivery",ml.provider==="outbox"?OX.chip("warn","Outbox only"):OX.chip("ion",ml.provider_label),ml.provider==="outbox"?"Messages are written to a folder, nothing is sent. Choose SMTP, SendGrid or Resend to send.":"Messages go through a queue with 5 retries.",go("sc","mail","E-mail")):row("E-mail delivery",OX.chip("","Super Administrator only"),"Only the Super Administrator configures e-mail."));
   const u=ACC&&ACC.user;rows.push(row("Your sign-in",!ACC.accounts?OX.chip("warn","Single-user mode"):u&&u.mfa_on?OX.chip("ok","MFA on"):OX.chip("warn","MFA off"),!ACC.accounts?"Accounts are not set up; anyone at this computer is the administrator. Open /login to create the Super Administrator.":"Authenticator app, recovery codes and your sessions are in My account.",ACC.accounts?go("acct","","My account"):""));
   rows.push(row("Audit trail",OX.chip("ion","Hash-chained"),"Every sign-in, role change and response action is recorded and linked to the previous record.",can("audit_logs.view")?go("sec","","Audit log"):""));
   sb.innerHTML=rows.join("")})}
 /* integrations: connected systems, EVOLVE sources and the security-tool connectors (built or not) */
 const ib=$("scxIntB");if(ib){NX.loading(ib);Promise.all([can("integrations.view")?api("x/hub").catch(()=>null):null,can("threat_intelligence.view")?api("x/evolve").catch(()=>null):null]).then(([hb,ev])=>{
  const st={ok:["ok","Working"],retrying:["warn","Retrying"],failing:["bad","Failing"],stale:["warn","Stale"],never:["","Never synced"],off:["","Off"]};
  let h='<h3 class="scx-sub">Connected systems</h3>'+(hb?(hb.items.length?hb.items.map(s=>'<div class="scx-row"><div><b>'+e(s.name)+"</b><span>"+e(s.kind||"")+" "+e(s.note||"")+"</span></div>"+OX.chip(s.state==="up"?"ok":s.state==="down"?"bad":"warn",s.state||"unknown")+"</div>").join(""):'<p class="mu">None connected yet.</p>'):'<p class="mu">Needs the integrations permission.</p>');
  h+='<h3 class="scx-sub">EVOLVE intelligence sources</h3>'+(ev?ev.sources.map(s=>{const c=st[s.state]||["",s.state];return'<div class="scx-row"><div><b>'+e(s.name)+"</b><span>"+e(s.trust)+(s.records?", "+s.records.toLocaleString()+" records":"")+(s.last_ok?", last sync "+e(NX.ago(s.last_ok)):"")+(s.last_error?' <b class="wn">'+e(s.last_error)+"</b>":"")+"</span></div>"+OX.chip(c[0],c[1])+"</div>"}).join(""):'<p class="mu">Needs the threat-intelligence permission.</p>');
  h+='<h3 class="scx-sub">Security tools</h3><div id="scxConn"><div class="nx-loading">Loading...</div></div>';
  h+='<div class="row" style="margin-top:.6rem">'+(can("integrations.view")?'<button class="sm go" data-act="scxOpen" data-v="intg">Open the Integration Center</button><button class="sm" data-act="scxOpen" data-v="hub">Connected systems</button>':"")+(can("threat_intelligence.view")?'<button class="sm" data-act="scxOpen" data-v="evo">EVOLVE</button>':"")+'<button class="sm" data-act="scxOpen" data-v="con">How to connect</button></div>';
  ib.innerHTML=h;
  /* the security-tool connectors, as the Integration Center reports them */
  (can("integrations.view")?api("x/connect"):Promise.reject(new Error("Needs the integrations permission."))).then(c=>{const ST={connected:["ok","Connected"],not_tested:["","Not connected yet"],degraded:["warn","Degraded"],failing:["bad","Failing"],disconnected:["","Disconnected"],revoked:["warn","Credentials revoked"]};
   $("scxConn").innerHTML=Object.entries(c.kinds).map(([k,v])=>{const its=c.items.filter(i=>i.kind===k);return its.length?its.map(i=>'<div class="scx-row"><div><b>'+e(i.name)+"</b><span>"+e(v.name)+": "+e(i.state_text)+"</span></div>"+OX.chip((ST[i.state]||[""])[0],(ST[i.state]||["",i.state])[1])+"</div>").join(""):'<div class="scx-row"><div><b>'+e(v.name)+"</b><span>"+e(v.what)+"</span></div>"+OX.chip("","Not set up")+"</div>"}).join("")}).catch(er=>{$("scxConn").innerHTML='<p class="mu">'+e(er.message)+"</p>"})})}}
ACT.scxOpen=d=>{if(d.t)SCT=d.t;navTo(d.v)};

/* the IP location panel, drawn into any container (Keys page and Settings Center); one copy exists at a time */
function geoDrawInto(box,r){geoDraw(r,box)}

/* cursor panel */
function scxCursorFill(p){if(!$("oxCurOn")||!p)return;$("oxCurOn").checked=p.cursor.on;$("oxCurStyle").value=p.cursor.style==="off"?"reticle":p.cursor.style;$("oxCurInt").value=p.cursor.intensity;$("oxCurIntV").textContent=p.cursor.intensity+"%";$("oxMotion").checked=p.motion.reduce;
 const fine=matchMedia("(pointer: fine)").matches,why=!fine?"This screen has no mouse or trackpad, so the system pointer is used.":OX.reduced()?"Reduced motion is on (system setting, calm mode or the box above), so the system pointer is used.":p.cursor.on?"Move the pointer over the preview to see each state.":"The reactive cursor is off.";$("oxCurNote").textContent=why}
function scxCursorWire(){const sv=d=>OX.save(d).then(()=>toast("ok","Saved for your account","")).catch(er=>toast("bad","Not saved",er.message));
 $("oxCurOn").addEventListener("change",ev=>sv({cursor:{on:ev.target.checked}}));$("oxCurStyle").addEventListener("change",ev=>sv({cursor:{style:ev.target.value}}));
 $("oxCurInt").addEventListener("input",ev=>{$("oxCurIntV").textContent=ev.target.value+"%";document.documentElement.style.setProperty("--oxc-int",ev.target.value/100)});$("oxCurInt").addEventListener("change",ev=>sv({cursor:{intensity:+ev.target.value}}));
 $("oxMotion").addEventListener("change",ev=>sv({motion:{reduce:ev.target.checked}}))}
