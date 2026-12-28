/* ================= AVT 5.0: Maya's avatar =================
   Illustrated SVG characters (4 presets or a layered design of your own) with seven states driven by what Maya is really
   doing: idle, listening (mic on or you are typing to her), thinking (a request to Maya is running), speaking (her voice is
   playing), success, warning (open critical work) and error (her last request failed).
   An uploaded photo is a still picture: it never moves and is never lip-synced; only the ring around it shows the state. */
const OXA_PRESETS={sentinel:{name:"Cyber Sentinel",frame:"hex",core:"visor",aura:"rings",accent:"#8fa4ff"},pulse:{name:"Pulse Orb",frame:"circle",core:"orb",aura:"halo",accent:"#56d6ec"},
 visor:{name:"Ops Visor",frame:"shield",core:"visor",aura:"scan",accent:"#c3a3ff"},core:{name:"Minimal Core",frame:"squircle",core:"grid",aura:"none",accent:"#e9ecf2"}};
const OXA_STATES=[["idle","Idle"],["listening","Listening"],["thinking","Thinking"],["speaking","Speaking"],["success","Success"],["warning","Warning"],["error","Error"]];
const OXA={state:"idle",busy:0,okUntil:0,errUntil:0,typeUntil:0,hosts:new Set(),
 cfg(p){const a=(p||OX.prefs||{}).avatar||{kind:"preset",preset:"sentinel"};if(a.kind==="photo"&&a.photo)return{photo:a.photo,accent:"#8fa4ff",anim:a.anim,intensity:a.intensity};
  const b=a.kind==="custom"?a.custom:OXA_PRESETS[a.preset]||OXA_PRESETS.sentinel;return Object.assign({},b,{anim:a.anim||"calm",intensity:a.intensity==null?60:a.intensity})},
 svg(c){const F={circle:'<circle class="oxa-frame" cx="60" cy="60" r="40"/>',hex:'<polygon class="oxa-frame" points="60,18 96,39 96,81 60,102 24,81 24,39"/>',
   shield:'<path class="oxa-frame" d="M60 16 L96 28 V58 C96 80 80 96 60 104 C40 96 24 80 24 58 V28Z"/>',squircle:'<rect class="oxa-frame" x="22" y="22" width="76" height="76" rx="26"/>'}[c.frame]||"";
  const C={visor:'<rect class="oxa-visor" x="34" y="49" width="52" height="18" rx="9"/><rect class="oxa-eye" x="43" y="55" width="11" height="6" rx="3"/><rect class="oxa-eye" x="66" y="55" width="11" height="6" rx="3"/>',
   eye:'<circle class="oxa-visor" cx="60" cy="58" r="17"/><circle class="oxa-eye" cx="60" cy="58" r="7.5"/><circle class="oxa-pupil" cx="62.5" cy="55.5" r="2.2"/>',
   orb:'<circle class="oxa-visor" cx="60" cy="58" r="19"/><circle class="oxa-orb2" cx="60" cy="58" r="12"/><circle class="oxa-eye" cx="60" cy="58" r="5.5"/>',
   grid:'<g class="oxa-grid">'+[0,1,2].map(r=>[0,1,2].map(k=>'<rect class="'+(r===1?"oxa-eye":"oxa-cell")+'" x="'+(45+k*11)+'" y="'+(43+r*11)+'" width="8" height="8" rx="2"/>').join("")).join("")+"</g>"}[c.core]||"";
  const A={rings:'<circle class="oxa-r1" cx="60" cy="60" r="50"/><circle class="oxa-r2" cx="60" cy="60" r="56"/>',halo:'<circle class="oxa-halo" cx="60" cy="60" r="54"/>',
   scan:'<circle class="oxa-r1" cx="60" cy="60" r="52"/><path class="oxa-scan" d="M60 60 L60 6 A54 54 0 0 1 104 29 Z"/>',none:""}[c.aura]||"";
  const voice=[0,1,2,3,4].map(i=>'<rect class="oxa-v" x="'+(47+i*6)+'" y="76" width="3.2" height="9" rx="1.6" style="--i:'+i+'"/>').join("");
  return'<svg class="oxa" viewBox="0 0 120 120" aria-hidden="true"><g class="oxa-aura">'+A+'</g><g class="oxa-body">'+F+'<g class="oxa-core">'+C+"</g>"+voice+"</g>"+
   '<g class="oxa-fx"><g class="oxa-think"><circle cx="60" cy="10" r="3.2"/><circle cx="60" cy="10" r="3.2"/><circle cx="60" cy="10" r="3.2"/></g>'+
   '<path class="oxa-listen" d="M17 46 Q10 60 17 74 M103 46 Q110 60 103 74"/>'+
   '<g class="oxa-badge"><circle cx="94" cy="94" r="12"/><path class="oxa-ok" d="M88.5 94.5 L92.5 98.5 L100 90.5"/><path class="oxa-warn" d="M94 87.5 V96 M94 100 V100.5"/><path class="oxa-err" d="M89.5 89.5 L98.5 98.5 M98.5 89.5 L89.5 98.5"/></g></g></svg>'},
 html(c,big){if(c.photo)return'<div class="oxa-photo"><img src="'+c.photo+'" alt=""><i class="oxa-pring"></i></div>';return this.svg(c)},
 mount(el,opts){opts=opts||{};el.classList.add("oxa-host");if(opts.preview)el.dataset.preview="1";this.hosts.add(el);this.paint(el,opts.cfg);return el},
 paint(el,c){c=c||(el._cfg)||this.cfg();el._cfg=el.dataset.preview?c:null;el.innerHTML=this.html(c);el.style.setProperty("--oxa-acc",c.accent||"#8fa4ff");el.style.setProperty("--oxa-int",(c.intensity==null?60:c.intensity)/100);
  el.dataset.anim=c.anim||"calm";el.dataset.kind=c.photo?"photo":"svg";if(!el.dataset.preview)el.dataset.s=this.state},
 refresh(){const c=this.cfg();this.hosts.forEach(h=>{if(!document.body.contains(h)){this.hosts.delete(h);return}if(!h.dataset.preview)this.paint(h,c)});this.mini(c)},
 /* the small round picture in chat bubbles (a CSS background) follows the chosen look, as a still image */
 mini(c){let url;if(c.photo)url=c.photo;else{const s=this.svg(c).replace('class="oxa"','xmlns="http://www.w3.org/2000/svg" class="oxa"');
   const css="<style>.oxa-frame{fill:#181c24;stroke:"+c.accent+";stroke-width:3}.oxa-visor{fill:#0a0c10;stroke:"+c.accent+";stroke-width:2}.oxa-eye,.oxa-cell{fill:"+c.accent+"}.oxa-cell{opacity:.35}.oxa-orb2{fill:none;stroke:"+c.accent+";opacity:.5}.oxa-pupil{fill:#0a0c10}.oxa-aura,.oxa-fx,.oxa-v{display:none}</style>";
   url="data:image/svg+xml;charset=utf-8,"+encodeURIComponent(s.replace("<g class=\"oxa-aura\">",css+"<g class=\"oxa-aura\">"))}
  document.documentElement.style.setProperty("--oxa-mini",'url("'+url.replace(/"/g,"%22")+'")')},
 set(s){if(s===this.state)return;this.state=s;this.hosts.forEach(h=>{if(!h.dataset.preview)h.dataset.s=s});const l=$("oxaLive");if(l)l.textContent="Maya: "+(OXA_STATES.find(x=>x[0]===s)||[0,s])[1]},
 tick(){if(document.hidden)return;const n=Date.now();let s="idle";
  const speaking=(window.speechSynthesis&&speechSynthesis.speaking)||(window._aud&&!window._aud.paused&&!window._aud.ended);   /* only real playback, never an estimate */
  if(this.errUntil>n)s="error";else if(this.busy>0)s="thinking";else if(this.okUntil>n)s="success";else if(speaking)s="speaking";
  else if(this.typeUntil>n||(typeof micOn!=="undefined"&&micOn))s="listening";
  else if((typeof S!=="undefined"&&S.incidents&&S.incidents.some(i=>i.status!=="resolved"&&(i.sev==="critical"||i.sev==="high")))||(typeof BR!=="undefined"&&BR&&BR.mood&&BR.mood!=="calm"))s="warning";
  this.set(s)}};
/* real signals: requests to Maya, typing to her, her voice */
(function(){const _api=api,MAYA=/^(ask|x\/maya|x\/investigate|x\/analyze|x\/tools|x\/rt)\b/;
 api=function(p){const m=typeof p==="string"&&MAYA.test(p);if(!m)return _api.apply(this,arguments);OXA.busy++;OXA.tick();
  return _api.apply(this,arguments).then(r=>{OXA.busy=Math.max(0,OXA.busy-1);OXA.okUntil=Date.now()+1800;OXA.tick();return r},er=>{OXA.busy=Math.max(0,OXA.busy-1);OXA.errUntil=Date.now()+3500;OXA.tick();throw er})}})();
document.addEventListener("input",ev=>{const t=ev.target;if(t&&["copQ","q","avq","ccq"].includes(t.id)){OXA.typeUntil=Date.now()+2500;OXA.tick()}});
setInterval(()=>OXA.tick(),400);
OX.on(()=>OXA.refresh());

/* where Maya appears: the dashboard copilot, the docked panel and the Maya page */
(function(){const live=document.createElement("span");live.id="oxaLive";live.className="sr-only";live.setAttribute("aria-live","polite");document.body.appendChild(live);
 const place=()=>{const im=$("copAv");if(im&&!im.previousElementSibling?.classList?.contains("oxa-host")){const h=document.createElement("div");h.className="oxa-cop";im.before(h);im.hidden=true;OXA.mount(h)}
  const avb=$("avb");if(avb&&!avb.querySelector(".oxa-host")){const h=document.createElement("span");h.className="oxa-dock";avb.prepend(h);OXA.mount(h)}
  const ask=document.querySelector("#v-ask .p>h2");if(ask&&!ask.querySelector(".oxa-host")){const h=document.createElement("span");h.className="oxa-ask";ask.prepend(h);OXA.mount(h)}};
 place();setTimeout(place,1500);
 const _s=show;show=function(v){_s(v);place()}})();

/* ================= Avatar Studio (Settings > Maya & Avatar Studio) ================= */
let OXS=null;
function oxStudioBuild(box){if(!box)return;const p=OX.prefs;if(!p){OX.on(function once(){if(!box.dataset.b){oxStudioBuild(box)}});return}if(box.dataset.b)return;box.dataset.b=1;
 const a=p.avatar;OXS={kind:a.kind,preset:a.preset,custom:Object.assign({},a.custom),photo:a.photo,anim:a.anim,intensity:a.intensity,preview:"idle"};
 box.innerHTML='<div class="oxs-studio"><div class="oxs-left"><div class="nx-tabs" role="tablist" id="oxsTab">'+[["preset","Presets"],["custom","Create your own"],["photo","Photo"]].map(([k,l])=>'<button role="tab" data-act="oxsTab" data-t="'+k+'" aria-selected="'+(k===OXS.kind)+'">'+l+"</button>").join("")+'</div><div id="oxsBody"></div>'+
  '<div class="oxs-common"><label class="fl" for="oxsAnim">Animation style</label><select id="oxsAnim"><option value="calm">Calm: slow breathing, rare blinks</option><option value="lively">Lively: quicker, more expressive</option></select>'+
  '<label class="fl" for="oxsInt">Animation intensity <span id="oxsIntV"></span></label><input type="range" id="oxsInt" min="0" max="100" step="5"></div></div>'+
  '<div class="oxs-right"><div class="oxs-stage"><div id="oxsPrev"></div></div><div class="oxs-states" role="group" aria-label="Preview a state">'+OXA_STATES.map(([k,l])=>'<button class="sm'+(k==="idle"?" cur":"")+'" data-act="oxsState" data-s="'+k+'">'+l+"</button>").join("")+'</div>'+
  '<p class="mu oxs-note" id="oxsNote"></p><div class="row"><button class="go" data-act="oxsApply">Apply to Maya</button><button data-act="oxsReset">Undo changes</button><span id="oxsDirty" class="oxs-un" hidden>Not applied</span></div></div></div>';
 $("oxsAnim").addEventListener("change",ev=>{OXS.anim=ev.target.value;oxsPaint(true)});$("oxsInt").addEventListener("input",ev=>{OXS.intensity=+ev.target.value;oxsPaint(true)});
 oxsBody();oxsPaint(false)}
function oxsCfg(){if(OXS.kind==="photo"&&OXS.photo)return{photo:OXS.photo,accent:"#8fa4ff",anim:OXS.anim,intensity:OXS.intensity};const b=OXS.kind==="custom"?OXS.custom:OXA_PRESETS[OXS.preset];return Object.assign({},b,{anim:OXS.anim,intensity:OXS.intensity})}
function oxsPaint(dirty){const pv=$("oxsPrev");if(!pv)return;if(!pv.classList.contains("oxa-host"))OXA.mount(pv,{preview:true,cfg:oxsCfg()});else OXA.paint(pv,oxsCfg());pv.dataset.s=OXS.preview;
 $("oxsAnim").value=OXS.anim;$("oxsInt").value=OXS.intensity;$("oxsIntV").textContent=OXS.intensity+"%";$("oxsDirty").hidden=!dirty;
 $("oxsNote").textContent=(OXS.kind==="photo"?"A photo is a still picture. It does not move and is not lip-synced; only the ring around it shows Maya's state. ":"")+(OX.reduced()?"Reduced motion is on, so states are shown with a still badge instead of movement.":"States follow what Maya is really doing: a running request shows Thinking, her voice shows Speaking.");
 document.querySelectorAll("#oxsTab button").forEach(b=>b.setAttribute("aria-selected",b.dataset.t===OXS.kind))}
function oxsBody(){const b=$("oxsBody");if(OXS.kind==="preset"){b.innerHTML='<div class="oxs-presets">'+Object.entries(OXA_PRESETS).map(([k,v])=>'<button class="oxs-card'+(k===OXS.preset?" cur":"")+'" data-act="oxsPreset" data-p="'+k+'" aria-pressed="'+(k===OXS.preset)+'"><span class="oxs-mini" data-p="'+k+'"></span><b>'+e(v.name)+"</b></button>").join("")+"</div>";
  b.querySelectorAll(".oxs-mini").forEach(m=>OXA.mount(m,{preview:true,cfg:Object.assign({},OXA_PRESETS[m.dataset.p],{anim:OXS.anim,intensity:OXS.intensity})}));return}
 if(OXS.kind==="custom"){const c=OXS.custom,ch=(k,opts)=>'<div class="oxs-opt"><span>'+{frame:"Frame",core:"Core",aura:"Aura"}[k]+'</span><div role="radiogroup" aria-label="'+k+'">'+opts.map(([v,l])=>'<button class="sm'+(c[k]===v?" cur":"")+'" role="radio" aria-checked="'+(c[k]===v)+'" data-act="oxsOpt" data-k="'+k+'" data-v="'+v+'">'+l+"</button>").join("")+"</div></div>";
  b.innerHTML=ch("frame",[["circle","Circle"],["hex","Hexagon"],["shield","Shield"],["squircle","Rounded square"]])+ch("core",[["visor","Visor"],["eye","Single eye"],["orb","Orb"],["grid","Grid"]])+ch("aura",[["rings","Rings"],["halo","Halo"],["scan","Scanner"],["none","None"]])+
   '<div class="oxs-opt"><span>Accent colour</span><div><input type="color" id="oxsAcc" value="'+e(c.accent)+'" aria-label="Accent colour">'+["#8fa4ff","#56d6ec","#c3a3ff","#f5b84b","#ff7aa8","#e9ecf2"].map(x=>'<button class="oxs-sw" data-act="oxsAcc" data-c="'+x+'" style="background:'+x+'" aria-label="Accent '+x+'"></button>').join("")+"</div></div>";
  $("oxsAcc").addEventListener("input",ev=>{OXS.custom.accent=ev.target.value;oxsPaint(true)});return}
 b.innerHTML='<p class="mu">Upload a picture (PNG, JPEG or WebP). Drag it to frame your face and zoom with the slider. It is cropped to a square and stored for your account only.</p><input type="file" id="oxsFile" accept="image/png,image/jpeg,image/webp" aria-label="Choose a photo">'+
  '<div class="oxs-crop" id="oxsCrop" hidden><div class="oxs-view" id="oxsView" tabindex="0" aria-label="Crop area. Drag or use arrow keys to move the picture."><img id="oxsImg" alt="Photo being cropped" draggable="false"></div><label class="fl" for="oxsZoom">Zoom</label><input type="range" id="oxsZoom" min="100" max="300" value="100"><div class="row"><button class="go" data-act="oxsCropDone">Use this crop</button></div></div>'+
  (OXS.photo?'<div class="row"><button data-act="oxsPhotoRemove">Remove the photo</button></div>':"");
 $("oxsFile").addEventListener("change",oxsLoadFile)}
ACT.oxsTab=d=>{OXS.kind=d.t;oxsBody();oxsPaint(true)};
ACT.oxsPreset=d=>{OXS.preset=d.p;OXS.kind="preset";oxsBody();oxsPaint(true)};
ACT.oxsOpt=d=>{OXS.custom[d.k]=d.v;oxsBody();oxsPaint(true)};
ACT.oxsAcc=d=>{OXS.custom.accent=d.c;$("oxsAcc").value=d.c;oxsPaint(true)};
ACT.oxsState=d=>{OXS.preview=d.s;document.querySelectorAll(".oxs-states button").forEach(b=>b.classList.toggle("cur",b.dataset.s===d.s));$("oxsPrev").dataset.s=d.s};
ACT.oxsReset=()=>{const b=$("oxStudio");b.dataset.b="";oxStudioBuild(b)};
ACT.oxsPhotoRemove=()=>{OXS.photo="";if(OXS.kind==="photo")OXS.kind="preset";oxsBody();oxsPaint(true)};
ACT.oxsApply=()=>{const d={avatar:{kind:OXS.kind==="photo"&&!OXS.photo?"preset":OXS.kind,preset:OXS.preset,custom:OXS.custom,photo:OXS.photo||"",anim:OXS.anim,intensity:OXS.intensity}};
 OX.save(d).then(()=>{$("oxsDirty").hidden=true;toast("ok","Avatar applied","Maya now looks like this wherever she appears.")}).catch(er=>toast("bad","Not applied",er.message))};
/* photo crop: pan and zoom inside a square, exported at 320 x 320 */
let OXCROP={x:0,y:0,z:1,iw:0,ih:0};
function oxsLoadFile(ev){const f=ev.target.files[0];if(!f)return;if(!/^image\/(png|jpeg|webp)$/.test(f.type)){toast("bad","Not a supported picture","Use PNG, JPEG or WebP.");return}if(f.size>8e6){toast("bad","Picture too large","Choose one under 8 MB.");return}
 const r=new FileReader();r.onload=()=>{const im=$("oxsImg");im.onload=()=>{OXCROP={x:0,y:0,z:1,iw:im.naturalWidth,ih:im.naturalHeight};$("oxsCrop").hidden=false;$("oxsZoom").value=100;oxsCropDraw()};im.src=r.result};r.readAsDataURL(f);
 const v=$("oxsView");let drag=null;
 v.onpointerdown=e2=>{drag={x:e2.clientX,y:e2.clientY,ox:OXCROP.x,oy:OXCROP.y};v.setPointerCapture(e2.pointerId)};v.onpointermove=e2=>{if(!drag)return;OXCROP.x=drag.ox+(e2.clientX-drag.x);OXCROP.y=drag.oy+(e2.clientY-drag.y);oxsCropDraw()};v.onpointerup=()=>{drag=null};
 v.onkeydown=e2=>{const s=10,k={ArrowLeft:[s,0],ArrowRight:[-s,0],ArrowUp:[0,s],ArrowDown:[0,-s]}[e2.key];if(k){e2.preventDefault();OXCROP.x+=k[0];OXCROP.y+=k[1];oxsCropDraw()}};
 $("oxsZoom").oninput=e2=>{OXCROP.z=+e2.target.value/100;oxsCropDraw()}}
function oxsCropDraw(){const V=220,base=V/Math.min(OXCROP.iw,OXCROP.ih),sc=base*OXCROP.z,w=OXCROP.iw*sc,h=OXCROP.ih*sc;OXCROP.x=Math.min((w-V)/2,Math.max(-(w-V)/2,OXCROP.x));OXCROP.y=Math.min((h-V)/2,Math.max(-(h-V)/2,OXCROP.y));
 const im=$("oxsImg");im.style.width=w+"px";im.style.height=h+"px";im.style.transform="translate("+(OXCROP.x+(V-w)/2)+"px,"+(OXCROP.y+(V-h)/2)+"px)"}
ACT.oxsCropDone=()=>{const V=220,O=320,im=$("oxsImg"),base=V/Math.min(OXCROP.iw,OXCROP.ih),sc=base*OXCROP.z,w=OXCROP.iw*sc,h=OXCROP.ih*sc,left=OXCROP.x+(V-w)/2,top=OXCROP.y+(V-h)/2;
 const cv=document.createElement("canvas");cv.width=cv.height=O;const g=cv.getContext("2d");g.drawImage(im,-left/sc,-top/sc,V/sc,V/sc,0,0,O,O);
 let url=cv.toDataURL("image/webp",.86);if(!/^data:image\/webp/.test(url))url=cv.toDataURL("image/jpeg",.86);if(url.length>390000)url=cv.toDataURL("image/jpeg",.7);
 OXS.photo=url;OXS.kind="photo";$("oxsCrop").hidden=true;oxsBody();oxsPaint(true)};
