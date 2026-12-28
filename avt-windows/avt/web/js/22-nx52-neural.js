/* ================= AVT 5.2: Neural interface =================
   - Neural field: a living network drawn behind the app. Coloured pulses are fired only by real live events
     (incidents, devices, connector events, work orders); the faint grey drift is decoration and carries no data.
   - Synapse rail: the side menu sits on an axon line; a spark travels to the section you open. Groups with several
     pages open a flyout with every page and what it is for.
   - Pages enter with one short staggered reveal. Everything stops in calm mode, with "reduce motion" and on hidden tabs.
   - Fixes: the zone view always starts at All zones, AI and voice model names no longer stick to the wrong provider,
     real model lists with a verified state, organisation sector, and the offline location database. */

/* ---------- zone view: a new visit starts at All zones. A zone you pick stays while this tab is open (also on reload),
   so a department screen keeps its view; closing the tab or opening AVT elsewhere starts at All zones again. ---------- */
(function(){try{let z="all";try{z=sessionStorage.getItem("avt_zone")||"all"}catch(x){}
 if(typeof PROF!=="undefined"&&PROF!==z){PROF=z;LS("avt_prof",z)}
 const s=$("profS");if(s)s.addEventListener("change",()=>{try{sessionStorage.setItem("avt_zone",s.value)}catch(x){}})}catch(x){}})();

const NXS={on:false,raf:0,last:0,nodes:[],pulses:[],cv:null,cx:null,w:0,h:0,dpr:1,col:{}};
function nxNeuralOK(){const t=document.documentElement.getAttribute("data-theme");return(t==="neural"||t==="aurora"||t==="nebula")&&!OX.reduced()}
function nxCols(){const s=getComputedStyle(document.documentElement),g=n=>(s.getPropertyValue(n)||"").trim();
 NXS.col={a:g("--nx-a")||"#9b8cff",b:g("--nx-b")||"#47e5ff",line:g("--nx-line")||"rgba(155,140,255,.16)",bad:g("--bad")||"#ff5c6c",ok:g("--ok")||"#3ddc97",warn:g("--warn")||"#f5b84b",ai:g("--ai")||"#c3a3ff",sig:g("--signal")||"#56d6ec"}}
function nxField(){let cv=$("nxField");if(!cv){cv=document.createElement("canvas");cv.id="nxField";cv.setAttribute("aria-hidden","true");document.body.prepend(cv)}NXS.cv=cv;NXS.cx=cv.getContext("2d");nxSize();nxCols();
 const n=Math.round(Math.min(44,Math.max(20,innerWidth*innerHeight/38000)));NXS.nodes=Array.from({length:n},()=>({x:Math.random()*NXS.w,y:Math.random()*NXS.h,vx:(Math.random()-.5)*.12,vy:(Math.random()-.5)*.12,r:Math.random()*1.4+.6}));nxToggle()}
function nxSize(){const c=NXS.cv;if(!c)return;NXS.dpr=Math.min(1.5,devicePixelRatio||1);NXS.w=innerWidth;NXS.h=innerHeight;c.width=NXS.w*NXS.dpr;c.height=NXS.h*NXS.dpr;c.style.width=NXS.w+"px";c.style.height=NXS.h+"px";NXS.cx.setTransform(NXS.dpr,0,0,NXS.dpr,0,0)}
function nxToggle(){const want=nxNeuralOK()&&!document.hidden;if(NXS.cv)NXS.cv.hidden=!nxNeuralOK();if(want&&!NXS.on){NXS.on=true;NXS.raf=requestAnimationFrame(nxTick)}else if(!want&&NXS.on){NXS.on=false;cancelAnimationFrame(NXS.raf)}if(!want&&nxNeuralOK())nxDraw(0)}
function nxTick(t){if(!NXS.on)return;NXS.raf=requestAnimationFrame(nxTick);if(t-NXS.last<33)return;const dt=Math.min(3,(t-NXS.last)/33);NXS.last=t;
 for(const p of NXS.nodes){p.x+=p.vx*dt;p.y+=p.vy*dt;if(p.x<-20)p.x=NXS.w+20;if(p.x>NXS.w+20)p.x=-20;if(p.y<-20)p.y=NXS.h+20;if(p.y>NXS.h+20)p.y=-20}nxDraw(dt)}
function nxDraw(dt){const c=NXS.cx,N=NXS.nodes,D=150,C=NXS.col;if(!c)return;c.clearRect(0,0,NXS.w,NXS.h);c.lineWidth=1;
 for(let i=0;i<N.length;i++)for(let j=i+1;j<N.length;j++){const a=N[i],b=N[j],dx=a.x-b.x,dy=a.y-b.y,d2=dx*dx+dy*dy;if(d2<D*D){c.globalAlpha=(1-Math.sqrt(d2)/D)*.8;c.strokeStyle=C.line;c.beginPath();c.moveTo(a.x,a.y);c.lineTo(b.x,b.y);c.stroke()}}
 c.fillStyle=C.a;for(const p of N){c.globalAlpha=.9;c.beginPath();c.arc(p.x,p.y,p.r,0,6.283);c.fill();c.globalAlpha=.12;c.beginPath();c.arc(p.x,p.y,p.r*4,0,6.283);c.fill()}
 NXS.pulses=NXS.pulses.filter(p=>p.t<1);for(const p of NXS.pulses){p.t+=.018*(dt||1);const a=N[p.a],b=N[p.b];if(!a||!b)continue;const x=a.x+(b.x-a.x)*p.t,y=a.y+(b.y-a.y)*p.t;
  c.globalAlpha=.9*(1-p.t*.6);c.strokeStyle=p.c;c.lineWidth=1.6;c.beginPath();c.moveTo(a.x,a.y);c.lineTo(x,y);c.stroke();c.fillStyle=p.c;c.beginPath();c.arc(x,y,2.6,0,6.283);c.fill();
  c.globalAlpha=.25*(1-p.t);c.beginPath();c.arc(x,y,9,0,6.283);c.fill()}c.globalAlpha=1}
/* a real event lights a chain of three synapses */
function nxPulse(kind){if(!NXS.on||!NXS.nodes.length)return;const C=NXS.col,col={bad:C.bad,ok:C.ok,warn:C.warn,ai:C.ai,sig:C.sig}[kind]||C.b;let a=Math.floor(Math.random()*NXS.nodes.length);
 for(let k=0;k<3;k++){const A=NXS.nodes[a];let best=-1,bd=1e9;NXS.nodes.forEach((p,i)=>{if(i===a)return;const d=(p.x-A.x)**2+(p.y-A.y)**2;if(d>900&&d<bd&&Math.random()>.35){bd=d;best=i}});if(best<0)break;NXS.pulses.push({a,b:best,t:-k*.55,c:col});a=best}}
window.nxPulse=nxPulse;
LIVE.on("incident",()=>nxPulse("bad"));LIVE.on("asset",()=>nxPulse("sig"));LIVE.on("presence",()=>nxPulse("ok"));LIVE.on("connector",()=>nxPulse("ai"));LIVE.on("order",()=>nxPulse("warn"));
addEventListener("resize",()=>{if(NXS.cv)nxSize()});document.addEventListener("visibilitychange",nxToggle);
new MutationObserver(()=>{nxCols();nxToggle()}).observe(document.documentElement,{attributes:true,attributeFilter:["data-theme","class"]});
new MutationObserver(nxToggle).observe(document.body,{attributes:true,attributeFilter:["class"]});

/* ---------- synapse rail, spark and flyout menu ---------- */
function nxRail(){const nav=document.querySelector("#side nav");if(!nav||nav.dataset.nx)return;nav.dataset.nx=1;nav.classList.add("nx-rail");
 nav.insertAdjacentHTML("afterbegin",'<i class="nx-axon" aria-hidden="true"></i><i class="nx-spark" id="nxSpark" aria-hidden="true"></i>');
 let fly=$("nxFly");if(!fly){fly=document.createElement("div");fly.id="nxFly";fly.setAttribute("role","menu");fly.hidden=true;document.body.appendChild(fly)}
 let T=0,openG="";const close=()=>{clearTimeout(T);fly.hidden=true;fly.classList.remove("on");openG=""};
 const open=(b,focus)=>{const g=b.dataset.g,G=GROUPS.find(x=>x[0]===g);if(!G||G[2].length<2){close();return}const pages=[...new Set(G[2])].filter(v=>$("v-"+v)&&(typeof PPERM==="undefined"||!PPERM[v]||can(PPERM[v])));if(pages.length<2){close();return}
  openG=g;const r=b.getBoundingClientRect();fly.innerHTML='<p class="nx-fh">'+e(G[1])+"</p>"+pages.map(v=>{const inf=(typeof PAGEINFO!=="undefined"&&PAGEINFO[v])||[];return'<button role="menuitem" data-act="nxFlyGo" data-v="'+e(v)+'" data-g="'+e(g)+'"'+(v===page?' aria-current="page"':"")+"><b>"+e(pageLabel(v))+"</b>"+(inf[1]?"<small>"+e(String(inf[1]).split(". ")[0].replace(/\.$/,""))+"</small>":"")+"</button>"}).join("");
  fly.style.top=Math.max(8,Math.min(innerHeight-fly.offsetHeight-8,r.top-8))+"px";fly.style.left=(r.right+10)+"px";fly.hidden=false;requestAnimationFrame(()=>{fly.style.top=Math.max(8,Math.min(innerHeight-fly.offsetHeight-8,r.top-8))+"px";fly.classList.add("on")});if(focus){const f=fly.querySelector("button");if(f)f.focus()}};
 nav.addEventListener("mouseover",ev=>{const b=ev.target.closest("button[data-g]");if(!b||innerWidth<900||OX.prefs.flyout===false)return;clearTimeout(T);T=setTimeout(()=>open(b),openG?60:260)});
 nav.addEventListener("mouseleave",()=>{clearTimeout(T);T=setTimeout(close,260)});fly.addEventListener("mouseenter",()=>clearTimeout(T));fly.addEventListener("mouseleave",()=>{T=setTimeout(close,200)});
 nav.addEventListener("keydown",ev=>{const b=ev.target.closest("button[data-g]");if(b&&ev.key==="ArrowRight"){ev.preventDefault();open(b,true)}});
 fly.addEventListener("keydown",ev=>{const L=[...fly.querySelectorAll("button")],i=L.indexOf(document.activeElement);if(ev.key==="ArrowDown"){ev.preventDefault();(L[i+1]||L[0]).focus()}else if(ev.key==="ArrowUp"){ev.preventDefault();(L[i-1]||L[L.length-1]).focus()}else if(ev.key==="Escape"||ev.key==="ArrowLeft"){ev.preventDefault();const g=openG;close();const b=nav.querySelector('button[data-g="'+g+'"]');if(b)b.focus()}});
 document.addEventListener("click",ev=>{if(!fly.hidden&&!ev.target.closest("#nxFly"))close()});addEventListener("scroll",close,true);
 window.nxFlyClose=close;nxSparkTo(false)}
ACT.nxFlyGo=d=>{if(window.nxFlyClose)nxFlyClose();navTo(d.v,d.g)};
function nxSparkTo(anim){const s=$("nxSpark"),b=document.querySelector("#side nav button.cur");if(!s||!b)return;const y=b.offsetTop+b.offsetHeight/2;
 if(anim&&!OX.reduced()){s.classList.remove("fire");void s.offsetWidth;s.classList.add("fire")}s.style.transform="translateY("+y+"px)"}
(function(){const _s=show;show=function(v){const prev=page;_s(v);try{nxRail();setTimeout(()=>nxSparkTo(prev!==page),0);if(prev!==page)nxEnter(v);
 /* Wi-Fi changes wait up to 30 s while you are elsewhere; opening the Wi-Fi page fetches them now instead */
 if(v==="wifi"&&prev!=="wifi"&&typeof LIVE!=="undefined"&&LIVE.want&&LIVE.want.has("wifi")&&LIVE.due>Date.now()+500)sync("user")}catch(x){}}})();

/* one staggered reveal per page change */
function nxEnter(v){if(OX.reduced())return;const sec=$("v-"+v);if(!sec)return;const P=[...sec.querySelectorAll(".p, .kpi, .ic-card, .scx-cat, .nm-mapP")].filter(p=>p.offsetParent!==null).slice(0,14);
 P.forEach((p,i)=>{p.style.setProperty("--nx-i",i);p.classList.remove("nx-in");void p.offsetWidth;p.classList.add("nx-in")});setTimeout(()=>P.forEach(p=>p.classList.remove("nx-in")),1300)}

/* numbers on the dashboard count to their new value */
const NXCNT=new Map();
function nxCount(root){if(!root)return;root.querySelectorAll(".kpi").forEach(k=>{const b=k.querySelector(".v3 b"),lab=(k.querySelector("h3")||{}).textContent||"";if(!b)return;const to=parseFloat(b.textContent);if(!isFinite(to)||String(to)!==b.textContent.trim())return;
 const from=NXCNT.has(lab)?NXCNT.get(lab):0;NXCNT.set(lab,to);if(from===to||OX.reduced())return;const t0=performance.now(),dur=700;b.textContent=from;
 const step=t=>{const f=Math.min(1,(t-t0)/dur),v=from+(to-from)*(1-Math.pow(1-f,3));b.textContent=f<1?Math.round(v):to;if(f<1)requestAnimationFrame(step)};requestAnimationFrame(step)})}
(function(){const k=$("kpis");if(k)new MutationObserver(()=>nxCount(k)).observe(k,{childList:true})})();

/* ---------- Settings: sector, AI models, voice fixes, offline location database ---------- */
const NXSECT=[["general","General organisation"],["healthcare","Healthcare"],["finance","Finance and banking"],["education","Education"],["government","Government and public sector"],["manufacturing","Manufacturing and OT"],["energy","Energy and utilities"],["retail","Retail and e-commerce"],["technology","Technology and SaaS"],["telecom","Telecommunications"],["logistics","Transport and logistics"],["hospitality","Hospitality"],["legal","Legal and professional services"],["nonprofit","Non-profit"],["homelab","Home lab or small office"]];
const nxSectOpts=cur=>NXSECT.map(([k,l])=>'<option value="'+k+'"'+(k===cur?" selected":"")+">"+e(l)+"</option>").join("");
(function(){const w=$("w_sector");if(w){w.innerHTML=nxSectOpts("general");const h=$("w_secH");const upd=()=>{h.textContent="Maya weighs the impact on this sector's critical services before suggesting isolation or shutdowns."};upd()}})();
/* model fields belong to one provider: switching provider empties them instead of keeping a wrong name */
(function(){["ai_m","v_model","rt_model","v_voice"].forEach(id=>{const i=$(id);if(i){i.setAttribute("autocomplete","off");i.setAttribute("spellcheck","false")}});
 const clr=()=>{const m=$("ai_m");if(m){m.value="";m.dispatchEvent(new Event("input",{bubbles:true}))}const L=$("nxAiList");if(L)L.innerHTML="";nxAiStatus()};
 const pre=$("ai_pre"),pv=$("ai_p");if(pre)pre.addEventListener("change",clr);if(pv)pv.addEventListener("change",clr);
 const vk=$("v_kind");if(vk)vk.addEventListener("change",()=>{$("v_model").value="";$("v_voice").value="";$("v_model").placeholder="service default"})})();
/* the AI panel gets a real model list and an honest state line */
(function(){const m=$("ai_m");if(!m||$("nxAiRow"))return;m.insertAdjacentHTML("afterend",'<div class="row" id="nxAiRow"><button class="sm" data-act="nxAiModels">Load models from the provider</button><span class="mu" id="nxAiNote"></span></div><div id="nxAiList" class="chips nx-models"></div><p id="nxAiSt" class="nx-mst"></p>')})();
let NXM=null;
function nxAiStatus(){const box=$("nxAiSt");if(!box)return;const cur={p:($("ai_p")||{}).value,u:($("ai_u")||{}).value,m:($("ai_m")||{}).value};
 if(!NXM||!NXM.ai){box.textContent="";return}const a=NXM.ai,dirty=A.settings&&A.settings.ai&&(cur.p!==A.settings.ai.provider||cur.u!==A.settings.ai.url||cur.m!==A.settings.ai.model);
 box.innerHTML=a.provider==="offline"?'<i class="nx-dot"></i>No AI service: built-in answers.':'<i class="nx-dot '+(a.verified&&!dirty?"ok":"warn")+'"></i>Saved: <b>'+e(a.provider)+"</b>, model <b>"+e(a.model||((a.default_model||"provider default")+" (default)"))+"</b>. "+(dirty?"You changed the fields: save, then test.":a.verified?"Test passed "+NX.ago(a.verified_at)+".":a.last_test&&a.last_test.same&&!a.last_test.ok?"Last test failed: "+e(a.last_test.reply):"Not tested with this model yet. Press Test connection.")}
function nxModelsLoad(){return api("x/models").then(r=>{NXM=r;nxAiStatus();nxVoiceStatus()}).catch(()=>{})}
ACT.nxAiModels=(d,t)=>{const p=$("ai_p").value,note=$("nxAiNote");if(p==="offline"){note.textContent="Choose a provider first.";return}t.disabled=true;note.textContent="Saving the connection, then asking the provider...";
 const k=$("ai_k").value.trim();saveAvt({ai:{provider:p,url:$("ai_u").value,...(k?{key:k}:{})}}).then(()=>{$("ai_k").value="";return api("x/models/ai")}).then(r=>{note.textContent=r.note;
  $("nxAiList").innerHTML=r.items.map(i=>'<button data-act="nxAiPick" data-id="'+e(i.id)+'" data-cur="'+(i.id===$("ai_m").value?1:0)+'" title="'+e(i.name)+'">'+e(i.id)+"</button>").join("")||""}).catch(er=>{note.textContent=er.message}).finally(()=>{t.disabled=false;nxModelsLoad()})};
ACT.nxAiPick=d=>{$("ai_m").value=d.id;document.querySelectorAll("#nxAiList button").forEach(b=>b.dataset.cur=b.dataset.id===d.id?1:0);saveAvt({ai:{model:d.id}},"Model saved: "+d.id).then(()=>{$("nxAiSt").innerHTML='<i class="nx-dot"></i>Testing '+e(d.id)+"...";return api("x/models/aitest","POST",{})}).then(r=>{toast(r.ok?"ok":"bad",r.ok?"Model works":"Model test failed",r.ok?d.id+" answered.":r.reply)}).catch(()=>{}).finally(nxModelsLoad)};
(function(){const _t=ACT.testAI;if(!_t)return;ACT.testAI=function(){const r=_t.apply(this,arguments);Promise.resolve(r).finally(()=>setTimeout(nxModelsLoad,600));return r}})();
(function(){const _s=ACT.saveAI;if(!_s)return;ACT.saveAI=function(){const r=_s.apply(this,arguments);Promise.resolve(r).finally(()=>setTimeout(nxModelsLoad,400));return r}})();
function nxVoiceStatus(){const v=NXM&&NXM.voice,el=$("v_now");if(!v||!el||!A.settings||!A.settings.voice)return;
 if(v.mode!=="api"){el.textContent=v.mode==="browser"?"Speaking with this browser's voices.":"Voice is off.";return}
 el.textContent="Saved: "+({openai:"OpenAI-compatible speech",elevenlabs:"ElevenLabs",custom:"custom voice service"}[v.service]||v.service)+", voice "+(v.voice||"service default")+", model "+(v.model||(v.default_model?v.default_model+" (default)":"service default"))+"."}
(function(){const _f=fillSet;fillSet=function(){const r=_f.apply(this,arguments);try{nxAiStatus();nxVoiceStatus();const s=$("s_sector");if(s)s.value=B.settings.sector||"general"}catch(x){}return r}})();
(function(){const _m=ACT.modelsLoad;if(!_m)return;ACT.modelsLoad=function(){const r=_m.apply(this,arguments);Promise.resolve(r).then(()=>{const m=$("v_mods");if(m&&!m.querySelector(".mu")&&m.children.length&&A.settings.voice.kind==="openai")m.insertAdjacentHTML("beforeend",'<span class="mu nx-docnote">If your key cannot list models, this is OpenAI\'s documented list, not one checked with your key.</span>')});return r}})();

/* Settings Center additions */
(function(){if(typeof scxBuild!=="function")return;const _b=scxBuild;scxBuild=function(){const first=!SCX_BUILT;const r=_b.apply(this,arguments);if(!first)return r;
 const look=document.querySelector("#scx-look .scx-grid"),net=document.querySelector("#scx-net .scx-grid"),maya=document.querySelector("#scx-maya .scx-grid");
 const org=$("s_org");if(org&&!$("s_sector")){org.insertAdjacentHTML("afterend",'<label class="fl" for="s_sector">Sector</label><select id="s_sector">'+nxSectOpts(B.settings.sector||"general")+'</select><small class="mu nx-hint">Maya weighs the impact on this sector\'s critical services. Saved at once.</small>');
  $("s_sector").addEventListener("change",ev=>saveSet({sector:ev.target.value},"Sector saved"))}
 if(net&&!$("scxGeoDb"))net.insertAdjacentHTML("beforeend",'<div class="p" id="scxGeoDb"><h2>Offline location database <small>nothing leaves this computer</small></h2><div id="scxGeoDbB"></div></div>');
 if(maya&&!$("scxModels"))maya.insertAdjacentHTML("afterbegin",'<div class="p" id="scxModels"><h2>AI models in use</h2><div id="scxModelsB"></div></div>');
 document.querySelectorAll(".scx-cat").forEach(c=>{const n=$("scxN_"+c.id.slice(4));if(n)n.textContent=c.querySelectorAll(".scx-grid > .p").length});return r}})();
(function(){if(typeof scxLoadAsync!=="function")return;const _l=scxLoadAsync;scxLoadAsync=function(){const r=_l.apply(this,arguments);nxGeoDb();nxModelsPanel();return r}})();
function nxModelsPanel(){const b=$("scxModelsB");if(!b)return;if(!can("ai.configure")){b.innerHTML='<p class="mu">Seeing the AI configuration needs the AI settings permission.</p>';return}NX.loading(b);
 api("x/models").then(r=>{NXM=r;const a=r.ai,v=r.voice,t=r.realtime;const row=(n,txt,st,sub)=>'<div class="scx-row"><div><b>'+e(n)+"</b><span>"+txt+(sub?'<br><small class="mu">'+sub+"</small>":"")+"</span></div>"+st+"</div>";
  b.innerHTML='<p class="mu">Each part of Maya can use a different service. A model shows as working only after a real test call with exactly that model.</p>'+
   row("Assistant (chat and investigations)",a.provider==="offline"?"Built-in answers, no AI service":e(a.provider)+", model "+e(a.model||((a.default_model||"provider default")+" (default)")),OX.chip(a.provider==="offline"?"":a.verified?"ok":"warn",a.provider==="offline"?"Off":a.verified?"Test passed":"Not tested"),a.verified?"Tested "+NX.ago(a.verified_at):"")+
   row("Voice (Maya speaking)",v?(v.mode==="api"?e(v.service)+", model "+e(v.model||((v.default_model||"service default")+" (default)"))+", voice "+e(v.voice||"default"):v.mode==="browser"?"This browser's voices":"Off"):"-",OX.chip("",v&&v.mode==="api"?(v.key_set?"Key saved":"No key"):"Free"),"")+
   row("Real-time conversation",t?(e(t.model)+", voice "+e(t.voice)):"-",OX.chip("",t&&t.key_set?"Key saved":"No key"),"")+
   '<div class="row"><button class="sm" data-act="scxOpen" data-v="set" data-t="ai_p">Change the assistant model</button>'+(t&&t.key_set?'<button class="sm" data-act="nxRtModels">List real-time models</button>':"")+'</div><div id="nxRtList" class="chips nx-models"></div>';nxAiStatus()}).catch(er=>NX.error(b,er))}
ACT.nxRtModels=()=>api("x/models/realtime").then(r=>{$("nxRtList").innerHTML=r.items.map(i=>'<button data-act="nxRtPick" data-id="'+e(i.id)+'" data-cur="'+(i.id===r.current?1:0)+'">'+e(i.id)+"</button>").join("")||'<span class="mu">'+e(r.note)+"</span>"}).catch(er=>toast("bad","Could not list models",er.message));
ACT.nxRtPick=d=>api("x/rtset","POST",{model:d.id}).then(()=>{toast("ok","Real-time model saved",d.id);nxModelsPanel()}).catch(er=>toast("bad","Not saved",er.message));
let NXGT=0;
function nxGeoDb(){const b=$("scxGeoDbB");if(!b)return;api("x/geodb").then(r=>{const d=r.download,man=can("settings.manage"),busy=["starting","downloading","installing"].includes(d.state),mb=n=>(n/1048576).toFixed(1)+" MB";
 b.innerHTML='<p class="mu">'+e(r.note)+'</p><div class="scx-row"><div><b>'+(r.installed?"Installed":"Not installed")+"</b><span>"+(r.installed?"DB-IP Lite "+e(r.version)+", "+Object.entries(r.files).map(([k,f])=>k.toUpperCase()+" "+mb(f.bytes)).join(", ")+". SHA-512 checked against the registry before use.":"About 64 MB download (130 MB on disk). The download is checked with SHA-512 before it is used.")+"</span></div>"+OX.chip(r.installed?"ok":"",r.installed?"Offline lookups on":"Off")+"</div>"+
  (busy?'<div class="nx-prog" role="progressbar" aria-valuemin="0" aria-valuemax="100" aria-valuenow="'+(d.total?Math.round(d.got/d.total*100):0)+'"><i style="width:'+(d.total?Math.min(100,d.got/d.total*100):8)+'%"></i></div><p class="mu">'+(d.state==="installing"?"Checking and installing...":"Downloading "+mb(d.got)+(d.total?" of "+mb(d.total):"")+"...")+"</p>":"")+
  (d.state==="failed"?'<p class="bd">Download failed: '+e(d.error)+"</p>":"")+
  (man?'<div class="row">'+(busy?"":'<button class="sm go" data-act="nxGeoDl">'+(r.installed?"Update the database":"Download the database")+"</button>")+(r.installed&&!busy?'<button class="sm" data-act="nxGeoRm">Remove it</button>':"")+"</div>":'<p class="mu">Downloading needs the settings permission.</p>')+
  '<p class="mu nx-attr"><a href="'+e(r.attribution.url)+'" target="_blank" rel="noopener noreferrer">'+e(r.attribution.text)+"</a>, licensed "+e(r.attribution.licence)+".</p>";
 clearTimeout(NXGT);if(busy&&page==="set")NXGT=setTimeout(nxGeoDb,1500)}).catch(er=>NX.error(b,er))}
ACT.nxGeoDl=()=>api("x/geodb","POST",{action:"download"}).then(nxGeoDb).catch(er=>toast("bad","Download not started",er.message));
ACT.nxGeoRm=()=>OX.ask("Remove the offline database?","Locations of outside addresses then come only from the online provider, if one is on.","Remove","Keep").then(y=>{if(y)api("x/geodb","POST",{action:"remove"}).then(nxGeoDb)});

/* start */
(function(){const go=()=>{if(!document.querySelector("#side nav")){setTimeout(go,200);return}nxRail();nxField();nxModelsLoad()};go()})();
