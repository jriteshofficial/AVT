/* ================= AVT 5.0: Network map, device inspector and live radar =================
   One selectable map built from GET /api/x/netmap: AVT -> gateway -> zones -> devices, plus outside threat sources.
   Selecting anything highlights its path and opens the inspector. The radar shows presence (online, idle, offline) and
   the drift list shows who joined, left or changed. Positions are logical, never physical: the page says so. */
let NM=null,NMF="all",NMSEL=null,NMH=24,NMQ="",NMT=0,NMLOAD=0;
(function(){const net=GROUPS.find(g=>g[0]==="net");if(net&&!net[2].includes("nmap"))net[2].splice(1,0,"nmap");
 Object.assign(PNAME,{nmap:"Network map",live:"Zones"});if(typeof PPERM!=="undefined")PPERM.nmap="network.view";
 const main=document.querySelector("main");if(!$("v-nmap")){const s=document.createElement("section");s.className="v";s.id="v-nmap";main.appendChild(s)}
 if(typeof applyRole==="function")try{applyRole()}catch(x){}})();
(function(){const _s=show;show=function(v){_s(v);if(page==="nmap")nmOpen()}})();
/* live: inventory, presence, incident and Wi-Fi events refresh the map, at most every 3 s, only while it is open and visible */
["asset","presence","incident","wifi"].forEach(n=>LIVE.on(n,()=>{if(page!=="nmap"||document.hidden||NMT)return;NMT=setTimeout(()=>{NMT=0;if(page==="nmap"&&!document.hidden)nmLoad(true)},Math.max(400,NMLOAD+3000-Date.now()))}));
LIVE.onResync(()=>{if(page==="nmap")nmLoad(true)});

function nmOpen(){const v=$("v-nmap");if(!v.dataset.built){v.dataset.built=1;
 v.innerHTML='<div class="nm-bar"><div class="nm-f" role="toolbar" aria-label="Map filter">'+
  [["all","All devices"],["online","Online & new"],["flag","Flagged & incidents"],["path","Gateway path"],["threat","Threat sources"]].map(([k,l])=>'<button class="nm-chip'+(k===NMF?" cur":"")+'" data-act="nmF" data-f="'+k+'" aria-pressed="'+(k===NMF)+'">'+l+'<i id="nmC_'+k+'"></i></button>').join("")+
  '</div><div class="nm-tools"><input id="nmQ" type="search" placeholder="Find a device, IP or MAC" aria-label="Find a device"><select id="nmH" aria-label="Time window"><option value="1">Last hour</option><option value="24" selected>Last 24 hours</option><option value="168">Last 7 days</option></select></div></div>'+
  '<div class="nm-grid"><div class="p nm-mapP"><div class="nm-head"><h2>Map <small id="nmSum"></small></h2><span id="nmSample"></span></div><div id="nmMap" class="nm-map" aria-label="Network map"></div>'+
  '<div class="nm-legend"><span><i class="lg on"></i>online</span><span><i class="lg idle"></i>idle</span><span><i class="lg off"></i>offline</span><span><i class="lg iso"></i>isolated</span><span><i class="lg inc"></i>open incident</span><span><i class="lg new"></i>new in window</span></div><p class="nm-acc" id="nmAcc"></p></div>'+
  '<aside class="p nm-insp" id="nmInsp" aria-live="polite"></aside></div>'+
  '<div class="nm-grid2"><div class="p"><div class="nm-head"><h2>Live radar <small>presence, not distance</small></h2><span class="mu" id="nmRadN"></span></div><div class="nm-radar" id="nmRadar"></div><p class="nm-acc">Inner ring: online. Middle: idle. Outer: offline or isolated. Each zone has its own slice. The ring shows how recently a device was seen, not how far away it is.</p></div>'+
  '<div class="p"><div class="nm-head"><h2>Who just joined or changed?</h2><span class="mu" id="nmDriftN"></span></div><ol class="nm-drift" id="nmDrift"></ol></div></div>';
 $("nmQ").addEventListener("input",ev=>{NMQ=ev.target.value.trim().toLowerCase();nmDraw()});
 $("nmH").addEventListener("change",ev=>{NMH=+ev.target.value;nmLoad()});
 OX.ph("nmap",...PAGEINFO.nmap);nmInspect(null)}
 nmLoad()}
function nmLoad(quiet){NMLOAD=Date.now();if(!quiet&&!NM)NX.loading($("nmMap"),"Building the map...");
 return api("x/netmap?hours="+NMH).then(d=>{const sig=nmSig(d);if(quiet&&NM&&sig===NM._sig){NM.at=d.at;return}d._sig=sig;NM=d;const f=document.activeElement&&document.activeElement.closest&&document.activeElement.closest("#nmMap .oxn");const fk=f&&[f.dataset.k,f.dataset.id];
  nmDraw();if(NMSEL)nmInspect(NMSEL,true);if(fk){const g=document.querySelector('#nmMap .oxn[data-k="'+fk[0]+'"][data-id="'+CSS.escape(fk[1])+'"]');if(g)g.focus({preventScroll:true})}}).catch(er=>NX.error($("nmMap"),er,"nmRe"))}
ACT.nmRe=()=>nmLoad();
ACT.nmF=d=>{NMF=d.f;document.querySelectorAll(".nm-chip").forEach(b=>{const on=b.dataset.f===NMF;b.classList.toggle("cur",on);b.setAttribute("aria-pressed",on)});if(NMF==="path"&&!NMSEL){const g=NM&&NM.devices.find(x=>x.incidents)||NM&&NM.devices[0];if(g)NMSEL={k:"d",id:g.id}}nmDraw();if(NMSEL)nmInspect(NMSEL,true)};

/* redraw only when something visible changed, so hover and keyboard focus survive live updates */
function nmSig(d){return JSON.stringify([d.devices.map(x=>[x.id,x.state,x.trust,x.incidents,x.zone,x.new,x.name]),d.zones.map(z=>[z.name,z.online,z.devices]),d.drift.length&&d.drift[0].ts,d.drift.length,d.wifi.length,d.sources.length,d.gateway.ip])}
function nmMatch(dv){if(NMQ&&!(dv.name+" "+dv.ip+" "+dv.mac+" "+dv.zone+" "+dv.type).toLowerCase().includes(NMQ))return false;
 if(NMF==="online")return dv.state==="online"||dv.new;if(NMF==="flag")return dv.incidents>0||dv.trust==="flagged";if(NMF==="threat")return dv.incidents>0||NM.sources.some(s=>s.targets.includes(dv.id));return true}
function nmHash(s){let h=0;for(const c of String(s))h=(h*31+c.charCodeAt(0))|0;return Math.abs(h)}
function nmDraw(){const d=NM;if(!d)return;const W=1100,H=700,cx=W/2,cy=H/2;
 const all=d.devices,vis=all.filter(nmMatch),zones=d.zones,zrx=W*.31,zry=H*.31;
 const counts={all:all.length,online:all.filter(x=>x.state==="online"||x.new).length,flag:all.filter(x=>x.incidents||x.trust==="flagged").length,path:all.length,threat:d.sources.length};
 Object.entries(counts).forEach(([k,n])=>{const c=$("nmC_"+k);if(c)c.textContent=n});
 $("nmSum").textContent=vis.length+" of "+all.length+" devices, "+zones.length+" zone"+(zones.length===1?"":"s");
 $("nmSample").innerHTML=d.sample?OX.chip("sim","Includes sample data"):OX.chip("ion","Live data");$("nmAcc").textContent=d.accuracy;
 const zpos={};zones.forEach((z,i)=>{const a=-Math.PI/2+i*2*Math.PI/Math.max(1,zones.length);zpos[z.name]={x:cx+Math.cos(a)*zrx,y:cy+Math.sin(a)*zry,a}});
 const sel=NMSEL,selDev=sel&&sel.k==="d"?all.find(x=>x.id===sel.id):null,selZone=sel&&sel.k==="z"?sel.id:selDev&&selDev.zone,selSrc=sel&&sel.k==="s"?d.sources.find(s=>s.ip===sel.id):null;
 const hot=new Set();if(selDev){hot.add("d"+selDev.id);hot.add("z"+selDev.zone);hot.add("gw")}if(selZone)hot.add("z"+selZone),hot.add("gw");if(selSrc){hot.add("s"+selSrc.ip);hot.add("gw");selSrc.targets.forEach(t=>{const x=all.find(a=>a.id===t);if(x){hot.add("d"+t);hot.add("z"+x.zone)}})}
 const dim=NMF==="path"&&hot.size,cls=k=>(hot.has(k)?" hot":dim?" dim":"");
 let edges="",nodes="";
 /* AVT and the gateway */
 const gw={x:cx,y:cy-14},avt={x:cx,y:cy+50};
 edges+='<line class="nm-e'+cls("gw")+'" x1="'+gw.x+'" y1="'+gw.y+'" x2="'+avt.x+'" y2="'+avt.y+'"/>';
 /* zones and devices */
 zones.forEach(z=>{const p=zpos[z.name];edges+='<line class="nm-e'+cls("z"+z.name)+'" x1="'+gw.x+'" y1="'+gw.y+'" x2="'+p.x+'" y2="'+p.y+'"/>';
  /* devices sit in a small pod on the outer side of their zone; names show for small pods, the rest on hover and in the inspector */
  const ds=vis.filter(x=>x.zone===z.name),cap=30,shown=ds.slice(0,cap),n=shown.length,cols=Math.min(n,n>12?6:5)||1,rows=Math.ceil(n/cols),gap=27,dx=Math.cos(p.a),dy=Math.sin(p.a);
  const off=Math.abs(dy)>.6?30+rows*gap/2:64+cols*gap/2,px=p.x+dx*off,py=p.y+dy*(off*.8+8);
  shown.forEach((dv,i)=>{const c=i%cols,r=Math.floor(i/cols),x=px+(c-(cols-1)/2)*gap,y=py+(r-(rows-1)/2)*gap;dv._x=x;dv._y=y;dv._lab=n===1||(sel&&sel.k==="d"&&sel.id===dv.id);
   edges+='<line class="nm-e sm'+cls("d"+dv.id)+'" x1="'+p.x+'" y1="'+p.y+'" x2="'+x+'" y2="'+y+'"/>';
   const st=dv.state==="isolated"?"iso":dv.state==="offline"?"off":dv.state,ring=dv.incidents?'<circle r="13" class="nm-incr '+e(dv.inc_sev||"")+'"/>':"",nw=dv.new?'<circle r="17" class="nm-newr"/>':"",tr=dv.trust==="flagged"?'<path class="nm-flag" d="M6 -12 v-7 l7 2.5 -7 2.5"/>':dv.trust==="trusted"?'<path class="nm-trust" d="M5 -14 l2.5 2.5 4.5 -5"/>':"";
   nodes+='<g class="oxn nm-d '+st+(dv.sample?" sample":"")+cls("d"+dv.id)+(sel&&sel.k==="d"&&sel.id===dv.id?" sel":"")+'" transform="translate('+x.toFixed(1)+","+y.toFixed(1)+')" tabindex="0" role="button" data-k="d" data-id="'+dv.id+'" aria-label="'+e(dv.name+", "+dv.state+(dv.incidents?", "+dv.incidents+" open incidents":""))+'">'+nw+ring+'<circle r="8" class="nm-dot"/><title>'+e(dv.name+" \u00b7 "+dv.ip+" \u00b7 "+dv.state)+"</title>"+tr+(dv._lab?'<text y="22">'+e(dv.name.length>16?dv.name.slice(0,15)+"…":dv.name)+"</text>":"")+"</g>"});
  if(ds.length>cap)nodes+='<text class="nm-more" x="'+px+'" y="'+(py+rows*gap/2+18)+'">+'+(ds.length-cap)+" more (use search)</text>";
  nodes+='<g class="oxn nm-z'+cls("z"+z.name)+(sel&&sel.k==="z"&&sel.id===z.name?" sel":"")+'" transform="translate('+p.x.toFixed(1)+","+p.y.toFixed(1)+')" tabindex="0" role="button" data-k="z" data-id="'+e(z.name)+'" aria-label="Zone '+e(z.name)+", "+z.online+" of "+z.devices+' online"><rect x="-46" y="-15" width="92" height="30" rx="9"/><text y="4">'+e(z.name.length>13?z.name.slice(0,12)+"…":z.name)+'</text><text class="nm-zc" y="27">'+z.online+"/"+z.devices+(z.flagged?" · "+z.flagged+" flagged":"")+"</text></g>"});
 /* outside threat sources (only in the threat view, or when selected) */
 if(NMF==="threat"||selSrc){d.sources.slice(0,14).forEach((s,i,arr)=>{const a=Math.PI*.15+i*(Math.PI*.7/Math.max(1,arr.length-1)),x=cx+Math.cos(a+Math.PI)*(W*.47),y=cy-H*.38+i*(H*.76/Math.max(1,arr.length-1));
  s.targets.forEach(t=>{const dv=vis.find(z=>z.id===t);if(dv&&dv._x)edges+='<line class="nm-e th'+cls("s"+s.ip)+'" x1="'+x+'" y1="'+y+'" x2="'+dv._x+'" y2="'+dv._y+'"/>'});
  if(!s.targets.length)edges+='<line class="nm-e th'+cls("s"+s.ip)+'" x1="'+x+'" y1="'+y+'" x2="'+gw.x+'" y2="'+gw.y+'"/>';
  nodes+='<g class="oxn nm-s '+e(s.sev)+cls("s"+s.ip)+(sel&&sel.k==="s"&&sel.id===s.ip?" sel":"")+'" transform="translate('+x.toFixed(1)+","+y.toFixed(1)+')" tabindex="0" role="button" data-k="s" data-id="'+e(s.ip)+'" aria-label="Threat source '+e(s.ip)+'"><path d="M0 -10 L10 0 L0 10 L-10 0Z"/><text x="16" y="4" text-anchor="start">'+e(s.ip)+(s.blocked?" (blocked)":"")+"</text></g>"})}
 nodes+='<g class="oxn nm-gw'+cls("gw")+(sel&&sel.k==="g"?" sel":"")+'" transform="translate('+gw.x+","+gw.y+')" tabindex="0" role="button" data-k="g" data-id="gw" aria-label="Gateway '+e(d.gateway.ip||"unknown")+'"><circle r="22"/><path d="M-9 0h18M0 -9v18" /><text y="40">Gateway '+e(d.gateway.ip||"(unknown)")+"</text></g>";
 nodes+='<g class="nm-avt" transform="translate('+avt.x+","+avt.y+')"><rect x="-30" y="-12" width="60" height="24" rx="8"/><text y="4">AVT</text></g>';
 if(!all.length){NX.empty($("nmMap"),"No devices yet","Run discovery on the Devices page, add a device, or turn on sample data in Settings.");nmRadar();nmDrift();return}
 $("nmMap").innerHTML='<svg viewBox="0 0 '+W+" "+H+'" role="group" aria-label="Network map: gateway in the middle, zones around it, devices around their zone">'+edges+nodes+"</svg>";
 $("nmMap").querySelectorAll(".oxn").forEach(g=>{g.addEventListener("click",()=>nmPick(g));g.addEventListener("keydown",ev=>{if(ev.key==="Enter"||ev.key===" "){ev.preventDefault();nmPick(g)}})});
 nmRadar();nmDrift()}
function nmPick(g){NMSEL={k:g.dataset.k,id:g.dataset.k==="d"?+g.dataset.id:g.dataset.id};nmDraw();nmInspect(NMSEL);const f=document.querySelector('#nmMap .oxn[data-k="'+g.dataset.k+'"][data-id="'+CSS.escape(g.dataset.id)+'"]');if(f)f.focus()}

/* ---------- inspector ---------- */
const NMST={online:["ok","Online"],idle:["warn","Idle"],offline:["bad","Offline"],isolated:["bad","Isolated"]};
function nmRow(k,v){return v===undefined||v===null||v===""?"":"<dt>"+e(k)+"</dt><dd>"+v+"</dd>"}
function nmInspect(sel,quiet){const b=$("nmInsp");if(!b)return;if(!sel||!NM){b.innerHTML='<h2>Inspector</h2><p class="mu">Select a device, zone, the gateway or a threat source on the map or radar.</p><ul class="nm-tips"><li>Arrow keys are not needed: Tab moves between nodes, Enter selects.</li><li>"Gateway path" dims everything except the selected device\'s path.</li></ul>';return}
 const d=NM,gw=d.gateway;
 if(sel.k==="d"){const dv=d.devices.find(x=>x.id===sel.id);if(!dv){b.innerHTML='<h2>Inspector</h2><p class="mu">That device is no longer in the inventory.</p>';return}
  const s=NMST[dv.state]||["",dv.state],path=[e(dv.name),e(dv.zone),"gateway "+e(gw.ip||"(unknown)"),"AVT ("+e(gw.host)+")"];
  b.innerHTML='<div class="nm-ih"><h2>'+e(dv.name)+"</h2>"+OX.chip(s[0],s[1])+(dv.sample?OX.chip("sim","Sample"):"")+'</div><p class="mu nm-why">'+e(dv.state_why)+"</p>"+
   '<dl class="nm-kv">'+nmRow("Last seen",dv.last_seen?e(fdt(dv.last_seen))+" ("+e(NX.ago(dv.last_seen))+")":"not measured")+nmRow("IP address",e(dv.ip||"unknown"))+nmRow("MAC",e(dv.mac||"unknown"))+nmRow("Name / host",e(dv.name))+nmRow("Vendor",e(dv.vendor||"unknown (no vendor database)"))+
   nmRow("Type",e(dv.type))+nmRow("Zone",e(dv.zone))+nmRow("Owner",e(dv.owner||""))+nmRow("Criticality",e(dv.crit||""))+nmRow("Found by",e(dv.source))+nmRow("Open incidents",dv.incidents?'<b class="'+(dv.inc_sev==="critical"||dv.inc_sev==="high"?"bd":"wn")+'">'+dv.incidents+" ("+e(dv.inc_sev)+")</b>":"none")+nmRow("Trust tag",dv.trust?OX.chip(dv.trust==="trusted"?"ok":"warn",dv.trust):"none")+"</dl>"+
   '<h3 class="nm-sub">Path</h3><ol class="nm-path">'+path.map(p=>"<li>"+p+"</li>").join("")+'</ol><p class="nm-acc">Logical path from the inventory and this computer\'s gateway, not a traceroute.</p>'+
   '<div class="nm-acts">'+(can("network.scan")?'<button class="sm" data-act="nmProbe" data-id="'+dv.id+'"'+(dv.sample?' disabled title="Sample devices have no real address"':"")+">Probe reachability</button>":"")+
   (can("assets.manage")?'<button class="sm" data-act="nmTrust" data-id="'+dv.id+'" data-t="'+(dv.trust==="trusted"?"":"trusted")+'">'+(dv.trust==="trusted"?"Remove trusted":"Mark trusted")+'</button><button class="sm" data-act="nmTrust" data-id="'+dv.id+'" data-t="'+(dv.trust==="flagged"?"":"flagged")+'">'+(dv.trust==="flagged"?"Clear flag":"Flag")+"</button>":"")+
   (can("logs.view")?'<button class="sm" data-act="nmLogs" data-n="'+e(dv.name)+'">Inspect logs</button>':"")+(dv.incidents&&can("incidents.view")?'<button class="sm" data-act="nmInc">Open incidents</button>':"")+
   (can("ai.use")?'<button class="sm ox-maya" data-act="nmAsk" data-n="'+e(dv.name)+'" data-ip="'+e(dv.ip||"")+'">Ask Maya about this device</button>':"")+'</div><div id="nmOut" aria-live="polite"></div>';return}
 if(sel.k==="z"){const z=d.zones.find(x=>x.name===sel.id);if(!z){nmInspect(null);return}const ds=d.devices.filter(x=>x.zone===z.name);
  b.innerHTML='<div class="nm-ih"><h2>'+e(z.name)+"</h2>"+OX.chip("ion","Zone")+'</div><dl class="nm-kv">'+nmRow("Devices",z.devices)+nmRow("Online",z.online)+nmRow("Flagged or with incidents",z.flagged)+"</dl>"+
   '<h3 class="nm-sub">Devices</h3><ul class="nm-list">'+ds.slice(0,40).map(x=>'<li><button class="lnk2" data-act="nmSel" data-k="d" data-id="'+x.id+'">'+e(x.name)+"</button>"+OX.chip((NMST[x.state]||[""])[0],x.state)+"</li>").join("")+"</ul>";return}
 if(sel.k==="g"){b.innerHTML='<div class="nm-ih"><h2>Gateway</h2>'+OX.chip("ion","Default route")+'</div><dl class="nm-kv">'+nmRow("Gateway",e(gw.ip||"unknown"))+nmRow("This computer",e(gw.host)+" "+e(gw.my_ip||""))+nmRow("Zones behind it",d.zones.length)+nmRow("Wi-Fi users online",d.wifi.length)+'</dl><p class="nm-acc">Read from this computer\'s routing table. Devices in other subnets may sit behind further routers that AVT cannot see.</p>';return}
 if(sel.k==="s"){const s=d.sources.find(x=>x.ip===sel.id);if(!s){nmInspect(null);return}
  b.innerHTML='<div class="nm-ih"><h2>'+e(s.ip)+"</h2>"+OX.chip(s.sev==="critical"||s.sev==="high"?"bad":"warn","Threat source")+(s.blocked?OX.chip("ok","Blocked"):"")+'</div><dl class="nm-kv">'+nmRow("Incidents",s.incidents.length?s.incidents.map(i=>"#"+i).join(", "):"none in this window")+nmRow("Targets",s.targets.map(t=>{const x=d.devices.find(a=>a.id===t);return x?e(x.name):"#"+t}).join(", ")||"none recorded")+nmRow("Worst severity",e(s.sev))+"</dl>"+
   '<div class="nm-acts">'+(can("threat_intelligence.view")?'<button class="sm" data-act="nmIntel" data-ip="'+e(s.ip)+'">Look up this address</button>':"")+(can("ai.use")?'<button class="sm ox-maya" data-act="nmAsk" data-n="'+e(s.ip)+'" data-ip="'+e(s.ip)+'">Ask Maya</button>':"")+'</div><p class="nm-acc">The address comes from incident evidence or AVT\'s block list. Its location is not guessed here.</p>';return}}
ACT.nmSel=d=>{NMSEL={k:d.k,id:d.k==="d"?+d.id:d.id};nmDraw();nmInspect(NMSEL)};
ACT.nmProbe=(d,t)=>{t.disabled=true;$("nmOut").innerHTML='<div class="nx-loading">Probing from this computer...</div>';api("x/probe/"+d.id,"POST",{}).then(r=>{t.disabled=false;$("nmOut").innerHTML='<p class="nm-res">'+(r.sample?OX.chip("sim","Not probed"):OX.chip(r.reachable?"ok":"bad",r.reachable?"Reachable":"No answer"))+" "+e(r.note)+(r.rtt_ms!=null?" Round trip "+r.rtt_ms+" ms.":"")+(r.rdns?" Reverse DNS: "+e(r.rdns)+".":"")+"</p>";if(r.ok)nmLoad(true)}).catch(er=>{t.disabled=false;$("nmOut").innerHTML='<div class="nx-err">'+e(er.message)+"</div>"})};
ACT.nmTrust=d=>api("x/trust/"+d.id,"POST",{tag:d.t}).then(()=>{toast("ok",d.t?"Tagged "+d.t:"Tag removed","Recorded in the audit log.");return nmLoad(true)}).catch(er=>toast("bad","Not changed",er.message));
ACT.nmLogs=d=>{navTo("log");setTimeout(()=>{const f=$("lf");if(f){f.value=d.n;f.dispatchEvent(new Event("input",{bubbles:true}))}},250)};
ACT.nmInc=()=>navTo("inc");
ACT.nmIntel=d=>{navTo("for");setTimeout(()=>{const i=$("ipq")||document.querySelector('#v-for input[placeholder*="address"]');if(i){i.value=d.ip;const b=i.parentElement.querySelector("button");if(b)b.click()}},250)};
ACT.nmAsk=d=>{const q="Tell me about "+d.n+(d.ip&&d.ip!==d.n?" ("+d.ip+")":"")+": its status, recent logs and any incidents.";navTo("ask");setTimeout(()=>{const i=$("q");if(i){i.value=q;i.focus()}},200)};

/* ---------- radar ---------- */
function nmRadar(){const d=NM,b=$("nmRadar");if(!b||!d)return;const S=320,c=S/2,zones=d.zones.map(z=>z.name),zi=n=>Math.max(0,zones.indexOf(n));
 const ring={online:.32,idle:.6,offline:.86,isolated:.86};let blips="";const seen=d.devices.filter(nmMatch);
 seen.forEach(dv=>{const sl=2*Math.PI/Math.max(1,zones.length),a=-Math.PI/2+zi(dv.zone)*sl+((nmHash(dv.id)%1000)/1000*.8+.1)*sl,r=(ring[dv.state]||.86)*c*(.92+(nmHash(dv.name)%100)/1250);
  blips+='<g class="oxr-blip '+(dv.state==="isolated"?"iso":dv.state==="offline"?"off":dv.state)+(dv.new?" new":"")+(dv.incidents?" inc":"")+(NMSEL&&NMSEL.k==="d"&&NMSEL.id===dv.id?" sel":"")+'" transform="translate('+(c+Math.cos(a)*r).toFixed(1)+","+(c+Math.sin(a)*r).toFixed(1)+')" data-k="d" data-id="'+dv.id+'" tabindex="-1"><circle r="'+(dv.incidents?5.5:4)+'"/><title>'+e(dv.name+" ("+dv.zone+"): "+dv.state)+"</title></g>"});
 d.wifi.slice(0,60).forEach(w=>{const a=-Math.PI/2+(nmHash(w.ap||"wifi")%360)/360*2*Math.PI+(nmHash(w.user)%100)/400,r=c*(.2+(nmHash(w.user)%60)/600);blips+='<g class="oxr-blip wifi" transform="translate('+(c+Math.cos(a)*r).toFixed(1)+","+(c+Math.sin(a)*r).toFixed(1)+')"><circle r="2.6"/><title>'+e(w.user+" on "+(w.ap||"Wi-Fi"))+"</title></g>"});
 const spokes=zones.map((z,i)=>{const a=-Math.PI/2+i*2*Math.PI/Math.max(1,zones.length);return'<line class="oxr-sp" x1="'+c+'" y1="'+c+'" x2="'+(c+Math.cos(a)*c*.97)+'" y2="'+(c+Math.sin(a)*c*.97)+'"/>'}).join("");
 b.innerHTML='<svg viewBox="0 0 '+S+" "+S+'" role="img" aria-label="Radar: '+seen.filter(x=>x.state==="online").length+" online, "+seen.filter(x=>x.state==="idle").length+" idle, "+seen.filter(x=>x.state==="offline"||x.state==="isolated").length+' offline or isolated"><defs><radialGradient id="oxrG"><stop offset="0" stop-color="var(--signal)" stop-opacity=".16"/><stop offset="1" stop-color="var(--signal)" stop-opacity="0"/></radialGradient><linearGradient id="oxrS" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stop-color="var(--signal)" stop-opacity="0"/><stop offset="1" stop-color="var(--signal)" stop-opacity=".35"/></linearGradient></defs>'+
  '<circle cx="'+c+'" cy="'+c+'" r="'+(c-2)+'" fill="url(#oxrG)" class="oxr-bg"/>'+[.32,.6,.86].map(k=>'<circle class="oxr-ring" cx="'+c+'" cy="'+c+'" r="'+(k*c)+'"/>').join("")+spokes+
  '<g class="oxr-sweep" style="transform-origin:'+c+"px "+c+'px"><path d="M'+c+" "+c+" L"+(c*2-4)+" "+c+" A"+(c-4)+" "+(c-4)+" 0 0 0 "+(c+Math.cos(-.5)*(c-4))+" "+(c+Math.sin(-.5)*(c-4))+' Z" fill="url(#oxrS)"/></g>'+blips+'<circle cx="'+c+'" cy="'+c+'" r="5" class="oxr-c"/></svg>';
 $("nmRadN").textContent=seen.filter(x=>x.state==="online").length+" online · "+d.wifi.length+" on Wi-Fi";
 b.querySelectorAll(".oxr-blip[data-id]").forEach(g=>g.addEventListener("click",()=>{NMSEL={k:"d",id:+g.dataset.id};nmDraw();nmInspect(NMSEL)}))}
function nmDrift(){const d=NM,b=$("nmDrift");if(!b||!d)return;const L=d.drift.slice(0,24);
 $("nmDriftN").textContent=d.drift.length+" change"+(d.drift.length===1?"":"s")+" in the "+(NMH===1?"last hour":NMH===24?"last 24 hours":"last 7 days");
 b.innerHTML=L.length?L.map(r=>{const k=/joined/.test(r.kind)?"ok":/left|offline/.test(r.kind)?"bad":"ion";return'<li><time>'+e(hms(r.ts))+"</time>"+OX.chip(k,r.kind)+(r.id?'<button class="lnk2" data-act="nmSel" data-k="d" data-id="'+r.id+'">'+e(r.text)+"</button>":"<span>"+e(r.text)+"</span>")+"</li>"}).join(""):'<li class="mu">No joins, departures or state changes in this window. Presence is checked for discovered devices when "Find devices" is allowed in Settings.</li>'}
