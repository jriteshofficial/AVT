/* ================= AVT 5.3: Threat Hunt, Analyze, and the 3D globe =================
   Hunt: type an address, domain, user, host, process or hash, or ask in plain words. Results come only from what AVT
   recorded; the constellation shows how the things around it connect. Click any star to pivot on it.
   Analyze: phishing e-mails (.eml), packet captures (pcap / pcapng) and files, read as data only, never opened or run.
   Globe: the dashboard map as a rotating 3D globe with great-circle arcs; the flat map stays one click away. */
(function(){const add=(key,label,pages,after,icon,perm)=>{if(!GROUPS.some(g=>g[0]===key)){const i=GROUPS.findIndex(g=>g[0]===after);GROUPS.splice(i<0?GROUPS.length-1:i+1,0,[key,label,pages])}
  ICO[key]=icon;if(typeof GPERM!=="undefined")GPERM[key]=perm;const prev=document.querySelector('#side nav button[data-g="'+after+'"]');
  if(prev&&!document.querySelector('#side nav button[data-g="'+key+'"]'))prev.insertAdjacentHTML("afterend",'<button data-act="grp" data-g="'+key+'" aria-label="'+e(label)+'">'+SV(icon)+"<span>"+e(label)+"</span></button>")};
 add("hunt","Threat Hunt",["hunt","anl","dec"],"ti",'<circle cx="11" cy="11" r="6.5"/><path d="M20.5 20.5l-4.9-4.9M11 7.5v7M7.5 11h7"/>',"logs.view");
 Object.assign(PNAME,{hunt:"Hunt",anl:"Analyze",dec:"Deception"});
 if(typeof PPERM!=="undefined")Object.assign(PPERM,{hunt:"logs.view",anl:"incidents.view",dec:"intel.review"});
 Object.assign(PAGEINFO,{hunt:["Threat Hunt","Search everything AVT recorded for an address, domain, user, host, process or hash, or describe what you are looking for in plain words. Click any star in the constellation to pivot on it.","Source: incidents, sensor events, logs, DNS, intelligence, phishing reports and the honeypot"],
  anl:["Analyze","Check a suspicious e-mail, a packet capture or a file. AVT reads them as data only: it never opens a link, runs a file or sends the file anywhere.","Source: the file you add"],
  dec:["Deception","Decoy services and honeytokens that nothing legitimate uses, so every touch is a strong signal.","Source: AVT's honeypot and honeytoken watch"]});
 const main=document.querySelector("main");["hunt","anl","dec"].forEach(v=>{if(!$("v-"+v)){const s=document.createElement("section");s.className="v";s.id="v-"+v;main.appendChild(s)}});
 if(typeof applyRole==="function")try{applyRole()}catch(x){}})();
(function(){const _s=show;show=function(v){_s(v);if(page==="hunt")hnOpen();else if(page==="anl")anOpen()}})();
const SEVC={critical:"var(--bad)",high:"var(--orange)",medium:"var(--warn)",low:"var(--signal)",info:"var(--mu)"};
const copyBtn=id=>'<button class="sm" data-act="nxCopy" data-id="'+id+'">Copy</button>';
ACT.nxCopy=d=>{const t=$(d.id).textContent;(navigator.clipboard?navigator.clipboard.writeText(t):Promise.reject()).then(()=>toast("ok","Copied","")).catch(()=>toast("medium","Select and copy it","Copying is blocked here."))};

/* ======================= Hunt ======================= */
let HN={v:"",r:null,hy:null,mode:"ioc",trail:[]};
function hnOpen(){const v=$("v-hunt");if(v.dataset.built)return;v.dataset.built=1;OX.ph("hunt",...PAGEINFO.hunt);
 v.insertAdjacentHTML("beforeend",'<div class="p hn-bar"><div class="hn-modes" role="tablist" aria-label="Hunt type"><button role="tab" data-act="hnMode" data-m="ioc" aria-selected="true">Indicator</button><button role="tab" data-act="hnMode" data-m="hypo" aria-selected="false">Ask in plain words</button></div>'+
  '<form id="hnF" class="hn-form" autocomplete="off"><input id="hnQ" aria-label="What to hunt for" placeholder="An address, domain, user, host, process or hash"><button class="go">Hunt</button></form>'+
  '<div class="hn-ex" id="hnEx"></div><nav class="hn-trail" id="hnTrail" aria-label="Pivot trail"></nav></div>'+
  '<div id="hnCoverage"></div><div class="hn-grid"><div class="p hn-stage"><div class="ph"><h2>Observed relationships</h2><span class="va mu" id="hnStat"></span></div><p class="hn-provenance">Links join entities found together in AVT records. Hover over a link to inspect its reason and match count.</p><div id="hnCv" class="hn-cv"></div><div class="hn-leg" id="hnLeg"></div></div><div class="hn-side" id="hnSide"></div></div><div id="hnHy"></div>');
 $("hnF").onsubmit=ev=>{ev.preventDefault();const q=$("hnQ").value.trim();if(!q)return;HN.mode==="hypo"?hnHypo(q):hnRun(q,true)};hnEx();hnEmpty()}
function hnEx(){const ex=HN.mode==="ioc"?["45.155.205.233","powershell.exe","svc_backup","evil-cdn.xyz"]:["failed logins from outside in the last 4 hours","powershell on servers in the last day","anything critical from 81.2.69.10 this week","admin group changes in the last 7 days"];
 $("hnEx").innerHTML='<span class="mu">Try:</span>'+ex.map(x=>'<button class="chip3" data-act="hnTry" data-q="'+e(x)+'">'+e(x)+"</button>").join("")}
ACT.hnMode=d=>{HN.mode=d.m;document.querySelectorAll(".hn-modes button").forEach(b=>b.setAttribute("aria-selected",b.dataset.m===d.m));$("hnQ").placeholder=d.m==="ioc"?"An address, domain, user, host, process or hash":"Describe what you are looking for, in plain words";hnEx();$("hnQ").focus()};
ACT.hnTry=d=>{$("hnQ").value=d.q;$("hnF").requestSubmit()};
ACT.huntFor=d=>{navTo("hunt","hunt");setTimeout(()=>{if(HN.mode!=="ioc")ACT.hnMode({m:"ioc"});$("hnQ").value=d.v;hnRun(d.v,true)},60)};
function hnEmpty(){$("hnCv").innerHTML='<div class="hn-empty"><svg class="hn-target" viewBox="0 0 64 64" aria-hidden="true"><circle cx="32" cy="32" r="26"/><circle cx="32" cy="32" r="16"/><circle cx="32" cy="32" r="5"/><path d="M32 2v10M32 52v10M2 32h10M52 32h10"/></svg><b>Ready to hunt</b><span>Type an address, domain, user, host, process or hash above and press Hunt — or switch to plain words and describe a hunch.</span></div>';$("hnSide").innerHTML="";$("hnStat").textContent="Waiting for a search"}
function hnRun(v,fresh){const seq=HN.seq=(HN.seq||0)+1;$("hnCoverage").replaceChildren();if(fresh)HN.trail=[];if(!HN.trail.includes(v))HN.trail.push(v);HN.v=v;$("hnHy").innerHTML="";NX.loading($("hnCv"),"Searching everything AVT recorded...");
 $("hnTrail").innerHTML=HN.trail.map((t,i)=>'<button class="lnk" data-act="hnPivot" data-v="'+e(t)+'"'+(i===HN.trail.length-1?' aria-current="true"':"")+">"+e(t)+"</button>").join('<span aria-hidden="true">&rsaquo;</span>');
 let done=false;const guard=setTimeout(()=>{if(!done&&HN.seq===seq)NX.error($("hnCv"),new Error("The hunt is taking too long. Check the server and try again."))},15000);
 return api("x/hunt?value="+encodeURIComponent(v)+"&hours=720").then(r=>{done=true;clearTimeout(guard);if(HN.seq!==seq)return;HN.r=r;coverageGraph(r);hnGraph(r);hnSide(r)}).catch(er=>{done=true;clearTimeout(guard);if(HN.seq===seq)NX.error($("hnCv"),er)})}
ACT.hnPivot=d=>{const i=HN.trail.indexOf(d.v);if(i>=0)HN.trail=HN.trail.slice(0,i+1);hnRun(d.v)};
const HNT={query:["Your search","var(--nx-a,var(--ion))"],incident:["Incident","var(--bad)"],host:["Device","var(--signal)"],ip:["Outside address","var(--orange)"],internal:["Inside address","var(--ok)"],user:["User","var(--ai)"],process:["Process","var(--warn)"],file:["File","#9aa7ff"],hash:["Hash","#ff9de2"],domain:["Domain","#7fe0c9"],phishing:["Phishing report","var(--bad)"],honeypot:["Honeypot","var(--orange)"],intel:["Threat intel","var(--bad)"],dns:["DNS","#7fe0c9"]};
function hnGraph(r){const G=r.graph||{nodes:[],links:[]},cv=$("hnCv"),W=cv.clientWidth||760,H=Math.max(420,Math.min(620,W*.7));$("hnStat").textContent=r.total+" record(s) in "+Object.keys(r.counts).length+" source(s)";
 if(G.nodes.length<=1){cv.innerHTML='<div class="hn-empty"><div class="hn-orb dim" aria-hidden="true"></div><b>Nothing recorded for '+e(r.value)+'</b><span>AVT searched incidents, sensor events, logs, DNS, intelligence, phishing reports and the honeypot for the last 30 days.</span></div>';$("hnLeg").innerHTML="";return}
 const N=G.nodes.map((n,i)=>Object.assign({},n,{x:W/2+Math.cos(i*2.4)*(40+i*6),y:H/2+Math.sin(i*2.4)*(40+i*6),vx:0,vy:0})),ix=Object.fromEntries(N.map((n,i)=>[n.id,i])),L=G.links.filter(l=>l.a in ix&&l.b in ix);
 const root=N.find(n=>n.type==="query");if(root){root.x=W/2;root.y=H/2;root.fix=1}
 for(let it=0;it<260;it++){const k=1-it/260;for(let i=0;i<N.length;i++)for(let j=i+1;j<N.length;j++){const a=N[i],b=N[j];let dx=a.x-b.x,dy=a.y-b.y,d2=dx*dx+dy*dy+.01,f=2600/d2;if(d2>90000)continue;const d=Math.sqrt(d2);dx/=d;dy/=d;a.vx+=dx*f;a.vy+=dy*f;b.vx-=dx*f;b.vy-=dy*f}
  for(const l of L){const a=N[ix[l.a]],b=N[ix[l.b]],dx=b.x-a.x,dy=b.y-a.y,d=Math.sqrt(dx*dx+dy*dy)+.01,f=(d-95)*.035;a.vx+=dx/d*f;a.vy+=dy/d*f;b.vx-=dx/d*f;b.vy-=dy/d*f}
  for(const n of N){n.vx+=(W/2-n.x)*.004;n.vy+=(H/2-n.y)*.004;if(!n.fix){n.x+=Math.max(-12,Math.min(12,n.vx*k));n.y+=Math.max(-12,Math.min(12,n.vy*k))}n.vx*=.5;n.vy*=.5;n.x=Math.max(30,Math.min(W-30,n.x));n.y=Math.max(30,Math.min(H-34,n.y))}}
 const red=OX.reduced();let ls="",ns="";
 L.forEach((l,i)=>{const a=N[ix[l.a]],b=N[ix[l.b]],c=(HNT[b.type]||HNT.query)[1],p="M"+a.x.toFixed(1)+" "+a.y.toFixed(1)+"Q"+((a.x+b.x)/2-(b.y-a.y)*.09)+" "+((a.y+b.y)/2+(b.x-a.x)*.09)+" "+b.x.toFixed(1)+" "+b.y.toFixed(1);
  ls+='<path d="'+p+'" class="hn-l" stroke="'+c+'" style="stroke-width:'+Math.min(3.5,.8+Math.log2(1+l.n)).toFixed(1)+'"><title>'+e(l.n+" recorded match(es) · "+l.why)+"</title></path>"+(red||i>60?"":'<circle r="2.2" fill="'+c+'" class="hn-p"><animateMotion dur="'+(2.2+(i%5)*.5)+'s" begin="-'+(i*.3).toFixed(1)+'s" repeatCount="indefinite" path="'+p+'"/></circle>')});
 N.forEach((n,i)=>{const t=HNT[n.type]||HNT.query,r_=n.type==="query"?16:Math.min(13,6+Math.log2(1+n.n)*2.2),ring=n.sev?SEVC[n.sev]:t[1],piv=n.type!=="query"&&!/^(src|inc):/.test(n.id);
  ns+='<g class="hn-n'+(n.type==="query"?" root":"")+'" transform="translate('+n.x.toFixed(1)+" "+n.y.toFixed(1)+')" style="--d:'+(i*40)+'ms"'+(piv?' tabindex="0" role="button" data-act="hnPivot" data-v="'+e(n.label.replace(/…$/,""))+'"':n.id.startsWith("inc:")?' tabindex="0" role="button" data-act="openInc" data-id="'+n.id.slice(4)+'"':"")+' aria-label="'+e(t[0]+": "+n.label)+'">'+
   (n.type==="query"&&!red?'<circle r="30" class="hn-halo" stroke="'+t[1]+'"/><circle r="30" class="hn-halo b" stroke="'+t[1]+'"/>':"")+'<circle r="'+(r_+5).toFixed(1)+'" fill="'+t[1]+'" class="hn-glow"/><circle r="'+r_.toFixed(1)+'" fill="var(--s1)" stroke="'+ring+'" stroke-width="2.2"/><circle r="'+(r_*.42).toFixed(1)+'" fill="'+t[1]+'"/>'+
   '<text y="'+(r_+13).toFixed(1)+'" class="hn-t">'+e(n.label.length>26?n.label.slice(0,25)+"…":n.label)+"</text><title>"+e(t[0]+": "+n.label+(n.n>1?" ("+n.n+" times)":""))+(piv?" | click to pivot":"")+"</title></g>"});
 cv.innerHTML='<svg viewBox="0 0 '+W+" "+H+'" class="hn-svg" role="img" aria-label="Constellation of '+N.length+' related things">'+ls+ns+"</svg>";
 const used=[...new Set(N.map(n=>n.type))];$("hnLeg").innerHTML=used.map(t=>'<span><i style="background:'+(HNT[t]||HNT.query)[1]+'"></i>'+e((HNT[t]||[t])[0])+"</span>").join("")}
function hnSide(r){const s=$("hnSide"),k=r.kind;
 s.innerHTML='<div class="p"><h2>'+e(r.value)+' <small class="mu">'+e(k)+"</small></h2>"+(r.first?'<p class="mu">First seen '+NX.ago(r.first)+", last "+NX.ago(r.last)+".</p>":'<p class="mu">Not seen in the last 30 days.</p>')+
  '<div class="hn-cnt">'+Object.entries(r.counts).map(([a,b])=>"<span><b>"+b+"</b>"+e(a)+"</span>").join("")+"</div>"+
  (k==="ip"?'<div id="hnOrig" class="hn-orig"></div>':"")+
  '<div class="row"><button class="sm go" data-act="hnEnrich">Check reputation</button>'+(k==="ip"?'<button class="sm" data-act="hnBlock" data-v="'+e(r.value)+'">Block address</button>':"")+'</div><div id="hnEn" aria-live="polite"></div></div>'+
  '<div class="p"><h2>Where it was seen</h2><ol class="hn-hits">'+(r.hits.slice(0,40).map(h=>'<li><i style="background:'+(SEVC[h.sev]||SEVC.info)+'"></i><div><b>'+e(h.text)+"</b><small>"+e(h.source)+(h.host?" · "+e(h.host):"")+" · "+NX.ago(h.ts)+"</small>"+(h.incident?'<button class="lnk" data-act="openInc" data-id="'+h.incident+'">Open incident #'+h.incident+"</button>":"")+"</div></li>").join("")||'<li class="mu">Nothing yet.</li>')+"</ol></div>";
 if(k==="ip")hnOrigin(r.value)}
function hnOrigin(ip){const box=$("hnOrig");if(!box)return;box.innerHTML='<span class="mu" style="font-size:.78rem">Checking the path (VPN / proxy / Tor)...</span>';
 api("x/origin?ip="+encodeURIComponent(ip)).then(o=>{const C={tor:"var(--bad)",vpn:"var(--orange)",hosting:"var(--warn)",mobile:"var(--signal)",direct:"var(--ok)",internal:"var(--mu)"}[o.type]||"var(--mu)";
  box.innerHTML='<span class="gb-orig'+(o.masked?" gb-mask":"")+'" style="--oc:'+C+'">'+e(o.label)+"</span>"+(o.place&&o.place.text?'<span class="mu" style="font-size:.78rem">'+e(o.place.text)+(o.owner?" · "+e(o.owner):"")+"</span>":"")+
   (o.forwarded&&o.forwarded.length?'<div class="fwd">Earlier hop(s) in the logs: '+o.forwarded.map(h=>'<code>'+e(h)+'</code>').join("")+' <button class="lnk" data-act="hnTry" data-q="'+e(o.forwarded[0])+'">hunt it</button></div>':"")+
   (o.signals||[]).map(x=>'<p class="sig">'+e(x)+"</p>").join("")+'<p class="hn-honest">'+e(o.honest||o.note||"")+"</p>"}).catch(()=>{box.innerHTML=""})}
ACT.hnEnrich=()=>{const b=$("hnEn");NX.loading(b,"Checking...");api("x/enrich?value="+encodeURIComponent(HN.v)).then(r=>{b.innerHTML='<p class="hn-ver '+e(r.verdict)+'">'+e(r.verdict)+'</p><ul class="hn-sum">'+r.summary.map(x=>"<li>"+e(x)+"</li>").join("")+"</ul>"+(r.enrichment&&!r.enrichment.on?'<p class="mu">Outside lookups are off. Turn on VirusTotal or AbuseIPDB in Settings, Integrations & EVOLVE.</p>':"")}).catch(er=>NX.error(b,er))};
ACT.hnBlock=d=>OX.ask("Block "+d.v+"?","AVT adds it to its block list; the web filter and connected firewalls that read the list will stop it. You can unblock it later.","Block","Cancel").then(y=>{if(y)call("x/blockip","POST",{ip:d.v},"Blocked "+d.v)});
function hnHypo(t){HN.seq=(HN.seq||0)+1;$("hnCoverage").replaceChildren();HN.v=t;NX.loading($("hnCv"),"Turning your words into a hunt...");$("hnTrail").innerHTML="";
 const ai=S.stats&&S.stats.engine&&S.stats.engine!=="offline";
 api("x/hypo","POST",{text:t,ai}).then(r=>{HN.hy=r;$("hnStat").textContent=r.total+" match(es)";
  const tl=r.timeline,mx=Math.max(1,...tl);
  $("hnCv").innerHTML='<div class="hy-sum"><p class="hy-exp">'+e(r.explain)+'</p><div class="hy-tl" aria-label="Matches over time">'+tl.map((n,i)=>'<i style="--h:'+(n/mx*100).toFixed(0)+'%" title="'+n+'"></i>').join("")+'</div><p class="mu">Parsed by '+e(r.filter.parser)+'. '+e(r.note)+"</p></div>";
  $("hnLeg").innerHTML="";
  $("hnSide").innerHTML='<div class="p"><h2>Busiest devices</h2>'+(r.hosts.length?'<ol class="hn-hits">'+r.hosts.map(([h,n])=>'<li><i></i><div><b>'+e(h)+"</b><small>"+n+' match(es)</small><button class="lnk" data-act="huntFor" data-v="'+e(h)+'">Hunt this device</button></div></li>').join("")+"</ol>":'<p class="mu">No device stands out.</p>')+"</div>"+
   '<div class="p"><h2>Run it in Splunk <small class="mu">SPL</small></h2><pre class="hy-q" id="hySpl">'+e(r.queries.spl)+"</pre>"+copyBtn("hySpl")+'<h2>Run it in Sentinel <small class="mu">KQL</small></h2><pre class="hy-q" id="hyKql">'+e(r.queries.kql)+"</pre>"+copyBtn("hyKql")+"</div>";
  $("hnHy").innerHTML='<div class="p"><h2>Matches</h2><table class="t3"><thead><tr><th>When</th><th>Where</th><th>What</th><th>Device</th><th>Severity</th></tr></thead><tbody>'+(r.results.slice(0,150).map(x=>"<tr><td>"+e(hms(x.ts))+"</td><td>"+e(x.where)+"</td><td>"+e(x.text)+(x.incident?' <button class="lnk" data-act="openInc" data-id="'+x.incident+'">#'+x.incident+"</button>":"")+"</td><td>"+e(x.host||x.src||"")+"</td><td>"+e(x.sev||"")+"</td></tr>").join("")||'<tr><td colspan="5" class="mu">Nothing matched. Try a longer time window or fewer conditions.</td></tr>')+"</tbody></table></div>"}).catch(er=>NX.error($("hnCv"),er))}

/* ======================= Analyze: e-mail, capture, file ======================= */
let ANZ={tab:"mail"};
function anOpen(){const v=$("v-anl");if(!v.dataset.built){v.dataset.built=1;OX.ph("anl",...PAGEINFO.anl);
 v.insertAdjacentHTML("beforeend",'<div class="an-tabs" role="tablist" aria-label="What to analyze">'+[["mail","Phishing e-mail",".eml file or pasted source"],["pcap","Packet capture","pcap or pcapng, up to 40 MB"],["file","Suspicious file","any file, up to 25 MB"]].map(([k,l,s])=>'<button role="tab" data-act="anTab" data-t="'+k+'" aria-selected="'+(k===ANZ.tab)+'"><b>'+l+"</b><small>"+s+"</small></button>").join("")+'</div>'+
  '<div class="an-grid"><div><div class="p an-drop" id="anDrop" tabindex="0" role="button" aria-label="Choose a file to analyze"><div class="an-ico" aria-hidden="true"></div><b id="anDT"></b><span id="anDS"></span><input type="file" id="anF" hidden></div><div id="anPaste"></div><div id="anRes"></div></div><div class="p an-hist"><h2>Recent analyses</h2><div id="anHist"></div></div></div>');
 const dz=$("anDrop"),fi=$("anF");dz.onclick=()=>fi.click();dz.onkeydown=ev=>{if(ev.key==="Enter"||ev.key===" "){ev.preventDefault();fi.click()}};
 dz.ondragover=ev=>{ev.preventDefault();dz.classList.add("on")};dz.ondragleave=()=>dz.classList.remove("on");dz.ondrop=ev=>{ev.preventDefault();dz.classList.remove("on");if(ev.dataTransfer.files[0])anSend(ev.dataTransfer.files[0])};
 fi.onchange=()=>{if(fi.files[0])anSend(fi.files[0]);fi.value=""}}anTabDraw();anHist()}
ACT.anTab=d=>{ANZ.tab=d.t;document.querySelectorAll(".an-tabs button").forEach(b=>b.setAttribute("aria-selected",b.dataset.t===d.t));anTabDraw()};
function anTabDraw(){const T={mail:["Drop a suspicious e-mail here","Save it from Outlook or Gmail as .eml (Gmail: Show original, Download). AVT checks the sender, the route, SPF/DKIM/DMARC, every link and every attachment."],
  pcap:["Drop a packet capture here","Wireshark, tcpdump or Zeek captures (pcap, pcapng). AVT finds scans, beacons, DNS tunnelling, clear-text passwords, downloads and known-bad addresses."],
  file:["Drop a suspicious file here","AVT reads the file without opening or running it: real type, hashes, program structure, macros, embedded links, and code that steals, encrypts or persists."]}[ANZ.tab];
 $("anDT").textContent=T[0];$("anDS").textContent=T[1];$("anF").accept=ANZ.tab==="mail"?".eml,.msg,.txt,message/rfc822":ANZ.tab==="pcap"?".pcap,.pcapng,.cap":"";
 $("anPaste").innerHTML=ANZ.tab==="mail"?'<details class="p"><summary>Or paste the full message source</summary><textarea id="anSrc" rows="6" spellcheck="false" placeholder="Received: from ...&#10;From: ...&#10;Subject: ..."></textarea><button class="sm go" data-act="anPasteGo">Analyze</button></details>':""}
const b64=buf=>{let s="";const u=new Uint8Array(buf);for(let i=0;i<u.length;i+=32768)s+=String.fromCharCode.apply(null,u.subarray(i,i+32768));return btoa(s)};
function anSend(f){const lim=ANZ.tab==="pcap"?40:ANZ.tab==="file"?25:15;if(f.size>lim*1048576){toast("bad","File too large","The limit is "+lim+" MB.");return}
 NX.loading($("anRes"),"Analyzing "+f.name+" ("+(f.size/1024).toFixed(0)+" KB)...");
 f.arrayBuffer().then(buf=>ANZ.tab==="mail"?api("x/phish","POST",{b64:b64(buf),name:f.name}):api("x/analyse","POST",{kind:ANZ.tab,name:f.name,b64:b64(buf)})).then(r=>{anShow(r,ANZ.tab);anHist()}).catch(er=>NX.error($("anRes"),er))}
ACT.anPasteGo=()=>{const t=$("anSrc").value;if(t.trim().length<20){toast("medium","Paste the whole message","Include the headers.");return}NX.loading($("anRes"),"Analyzing...");api("x/phish","POST",{eml:t}).then(r=>{anShow(r,"mail");anHist()}).catch(er=>NX.error($("anRes"),er))};
function anHist(){Promise.all([api("x/phish").catch(()=>({items:[]})),api("x/analyse").catch(()=>({items:[]}))]).then(([m,a])=>{const L=[...m.items.map(x=>Object.assign({kind:"mail",name:x.subject,ts:x.ts,verdict:x.verdict,id:x.id},x)),...a.items].sort((x,y)=>y.ts-x.ts).slice(0,30);
 $("anHist").innerHTML=L.length?'<ol class="an-hl">'+L.map(x=>'<li><button class="lnk2" data-act="anLoad" data-k="'+x.kind+'" data-id="'+x.id+'"><i class="an-v '+e((x.verdict||"").replace(/ /g,"-"))+'"></i><span><b>'+e(x.name||x.subject||"(no subject)")+"</b><small>"+({mail:"E-mail",pcap:"Capture",file:"File"}[x.kind])+" · "+e(x.verdict)+" · "+NX.ago(x.ts)+"</small></span></button></li>").join("")+"</ol>":'<p class="mu">Nothing analyzed yet.</p>'})}
ACT.anLoad=d=>{NX.loading($("anRes"));(d.k==="mail"?api("x/phish/"+d.id):api("x/analyse/"+d.id)).then(r=>{if(d.k==="mail")r.id=r.id||+d.id;anShow(r,d.k)}).catch(er=>NX.error($("anRes"),er))};
function anRing(score,verdict){const c=verdict==="malicious"?"var(--bad)":verdict==="suspicious"?"var(--orange)":verdict==="review"?"var(--warn)":"var(--ok)",p=Math.max(2,Math.min(100,score||0));
 return'<div class="an-ring" style="--p:'+p+';--c:'+c+'"><svg viewBox="0 0 36 36" aria-hidden="true"><circle cx="18" cy="18" r="15.9" class="bg"/><circle cx="18" cy="18" r="15.9" class="fg" stroke-dasharray="'+p+' 100"/></svg><b>'+(score!=null?score:"")+"</b></div>"}
function iocList(io){const rows=[];(io.ips||[]).forEach(v=>rows.push(["Address",v]));(io.domains||[]).forEach(v=>rows.push(["Domain",v]));(io.urls||[]).slice(0,20).forEach(v=>rows.push(["Link",v]));(io.hashes||[]).forEach(v=>v&&rows.push(["SHA-256",v]));if(io.sender)rows.push(["Sender",io.sender]);if(io.origin_ip)rows.push(["Sending server",io.origin_ip]);
 return rows.length?'<table class="t3 an-ioc"><tbody>'+rows.slice(0,60).map(([k,v])=>"<tr><td>"+e(k)+'</td><td class="mono">'+e(v)+'</td><td><button class="lnk" data-act="huntFor" data-v="'+e(k==="Link"?(v.split("/")[2]||v):v)+'">Hunt</button></td></tr>').join("")+"</tbody></table>":'<p class="mu">No indicators.</p>'}
function anShow(r,k){const fs=r.findings||[];
 const head='<div class="p an-head">'+anRing(r.score!=null?r.score:{malicious:90,suspicious:55,review:25}[r.verdict]||5,r.verdict)+'<div><p class="an-verdict '+e((r.verdict||"").replace(/ /g,"-"))+'">'+e(r.verdict)+"</p><h2>"+e(k==="mail"?(r.subject||"(no subject)"):r.name)+"</h2><p class=\"mu\">"+
  (k==="mail"?"From "+e(r.sender.name?r.sender.name+" <"+r.sender.address+">":r.sender.address)+(r.reply_to&&r.reply_to!==r.sender.address?" · replies go to "+e(r.reply_to):""):k==="pcap"?r.packets+" packets, "+r.hosts+" hosts, "+r.flows+" flows, "+r.duration+" s":e(r.type)+", "+(r.size/1024).toFixed(1)+" KB")+
  '</p><p class="mono mu an-sha">SHA-256 '+e(r.sha256)+'</p></div><div class="an-acts">'+(r.verdict&&r.verdict!=="nothing found"&&r.verdict!=="no clear signs"&&r.id?'<button class="sm go" data-act="anInc" data-k="'+k+'" data-id="'+r.id+'">Open an incident</button>':"")+'<button class="sm" data-act="huntFor" data-v="'+e(r.sha256)+'">Hunt this hash</button></div></div>';
 const fl='<div class="p"><h2>What AVT found</h2>'+(fs.length?'<ol class="an-fl">'+fs.map((f,i)=>'<li style="--i:'+i+'"><i style="background:'+(SEVC[f.sev]||SEVC.medium)+'"></i><div><b>'+e(f.title||f.text||"")+"</b><span>"+e(f.why||"")+"</span>"+(f.mitre?'<small class="mono">'+e(f.mitre)+"</small>":"")+((f.evidence||[]).length?'<ul class="an-ev">'+f.evidence.map(x=>'<li class="mono">'+e(x)+"</li>").join("")+"</ul>":"")+"</div></li>").join("")+"</ol>":'<p class="mu">Nothing suspicious stood out.</p>')+'<p class="mu">'+e(r.note||"")+"</p></div>";
 let det="";
 if(k==="mail"){det='<div class="p"><h2>Sign-in checks</h2><div class="an-auth">'+["spf","dkim","dmarc"].map(x=>{const v=(r.auth||{})[x]||"none";return'<span class="an-a '+(v==="pass"?"ok":v==="none"?"":"bad")+'"><b>'+x.toUpperCase()+"</b>"+e(v)+"</span>"}).join("")+'</div><h2>Route</h2><ol class="an-hops">'+(r.hops||[]).map(h=>"<li>"+e(h.from||h.by||h.raw||"").slice(0,160)+(h.ip?' <span class="mono">'+e(h.ip)+"</span>":"")+"</li>").join("")+"</ol>"+
  "<h2>Links</h2>"+((r.links||[]).length?'<table class="t3"><tbody>'+r.links.slice(0,30).map(l=>'<tr><td class="mono">'+e(l.url).slice(0,120)+"</td><td>"+(l.why||[]).map(w=>'<span class="ox-chip bad">'+e(w)+"</span>").join(" ")+"</td></tr>").join("")+"</tbody></table>":'<p class="mu">No links.</p>')+
  "<h2>Attachments</h2>"+((r.attachments||[]).length?'<table class="t3"><tbody>'+r.attachments.map(a=>"<tr><td>"+e(a.name)+'</td><td class="mono">'+e((a.sha256||"").slice(0,16))+"…</td><td>"+(a.why||[]).map(w=>'<span class="ox-chip bad">'+e(w)+"</span>").join(" ")+"</td></tr>").join("")+"</tbody></table>":'<p class="mu">No attachments.</p>')+
  '<h2>What to do</h2><ol class="an-steps">'+(r.steps||[]).map(s=>"<li>"+e(s)+"</li>").join("")+"</ol></div>"}
 else if(k==="pcap"){const P=r.protocols||[],mx=Math.max(1,...P.map(p=>p.bytes));
  det='<div class="p"><h2>Protocols</h2><div class="an-bars">'+P.map(p=>'<div><span>'+e(p.name)+'</span><i style="--w:'+(p.bytes/mx*100).toFixed(0)+'%"></i><small>'+(p.bytes/1024).toFixed(0)+" KB</small></div>").join("")+"</div>"+
   '<h2>Biggest conversations</h2><table class="t3"><thead><tr><th>From</th><th>To</th><th>Proto</th><th>Packets</th><th>Bytes</th></tr></thead><tbody>'+(r.top_flows||[]).slice(0,15).map(f=>'<tr><td class="mono">'+e(f.src)+":"+f.sport+'</td><td class="mono">'+e(f.dst)+":"+f.dport+"</td><td>"+e(f.proto)+"</td><td>"+f.pkts+"</td><td>"+f.bytes+"</td></tr>").join("")+"</tbody></table>"+
   '<h2>DNS lookups <small class="mu">'+r.dns_total+'</small></h2><div class="an-chips">'+[...new Set((r.dns||[]).map(d=>d.name))].slice(0,60).map(n=>'<button class="chip3" data-act="huntFor" data-v="'+e(n)+'">'+e(n)+"</button>").join("")+"</div>"+
   ((r.tls||[]).length?'<h2>TLS server names</h2><div class="an-chips">'+[...new Set(r.tls.map(t=>t.sni))].slice(0,40).map(n=>'<span class="chip3">'+e(n)+"</span>").join("")+"</div>":"")+
   ((r.http||[]).length?'<h2>HTTP requests</h2><table class="t3"><tbody>'+r.http.slice(0,20).map(h=>"<tr><td>"+e(h.method)+'</td><td class="mono">'+e((h.host||h.dst)+h.uri).slice(0,120)+"</td><td>"+e(h.ua).slice(0,50)+"</td></tr>").join("")+"</tbody></table>":"")+"</div>"}
 else{det='<div class="p"><h2>File facts</h2><dl class="an-dl"><dt>Real type</dt><dd>'+e(r.type)+"</dd><dt>MD5</dt><dd class=\"mono\">"+e(r.md5)+"</dd><dt>SHA-1</dt><dd class=\"mono\">"+e(r.sha1)+"</dd><dt>Entropy</dt><dd>"+r.entropy+" of 8"+(r.entropy>7.2?" (packed or encrypted)":"")+"</dd>"+
   (r.pe?"<dt>Program</dt><dd>"+e(r.pe.machine)+(r.pe.dll?" DLL":"")+", built "+e(r.pe.compiled)+"</dd><dt>Sections</dt><dd>"+r.pe.sections.map(s=>e(s.name)+" ("+s.entropy+")").join(", ")+"</dd><dt>Imports</dt><dd>"+e(r.pe.imports.join(", "))+"</dd>":"")+
   ((r.archive||[]).length?"<dt>Inside</dt><dd>"+e(r.archive.slice(0,20).join(", "))+"</dd>":"")+"</dl>"+((r.strings||[]).length?'<h2>Interesting strings</h2><pre class="an-str">'+e(r.strings.slice(0,40).join("\n"))+"</pre>":"")+"</div>"}
 $("anRes").innerHTML=head+'<div class="an-cols"><div>'+fl+det+'</div><div class="p"><h2>Indicators</h2>'+iocList(r.iocs||{})+"</div></div>";
 $("anRes").scrollIntoView({behavior:OX.reduced()?"auto":"smooth",block:"start"})}
ACT.anInc=d=>(d.k==="mail"?api("x/phish/"+d.id+"/incident","POST",{}):api("x/analyse/"+d.id+"/incident","POST",{})).then(r=>{toast("ok",r.existed?"Incident already open":"Incident opened","#"+r.incident);ACT.openInc({id:r.incident})}).catch(er=>toast("bad","Not opened",er.message));



/* Rehearse loss of one evidence source without changing telemetry or incidents.
   A source is a record category plus its reported producer. The support counts
   below describe only the returned records. They do not estimate confidence. */
function coverageGraph(result){
 const root=$("hnCoverage"),hits=result.hits||[];
 root.replaceChildren();if(!hits.length)return;
 const sources=new Map(),entities=new Map();
 for(const hit of hits){
  const label=hit.where==="incident"?"Incident records":[hit.where,hit.source].filter(Boolean).join(" / ")||"Unspecified";
  if(!sources.has(label))sources.set(label,{name:label,n:0});
  const source=sources.get(label);source.n++;
  const add=(type,value)=>{
   if(!value)return;
   const key=type+" "+String(value).trim().toLowerCase();
   if(!entities.has(key))entities.set(key,{name:type+" "+value,support:new Set(),n:0,latest:hit});
   const entity=entities.get(key);entity.n++;entity.support.add(source);
   if(hit.ts>entity.latest.ts)entity.latest=hit;
  };
  add("Host",hit.host);add("Incident #",hit.incident);
  for(const ip of new Set([hit.src,hit.dst]))add("Address",ip);
 }
 const groups=[...sources.values()].sort((a,b)=>b.n-a.n),nodes=[...entities.values()];
 root.innerHTML='<section class="p coverage"><header><div><small>TELEMETRY RESILIENCE</small><h2>Source loss rehearsal</h2></div>'+
  '<label>Simulate losing <select id="hnLoss"><option value="">No source</option>'+
  groups.map((g,i)=>'<option value="'+i+'">'+e(g.name)+' ('+g.n+')</option>').join("")+
  '</select></label></header><div id="hnImpact" aria-live="polite"></div><div id="hnNetwork"></div>'+
  '<p class="mu">Based on '+hits.length+' of '+result.total+' matching records. A link means a source mentioned an entity. Multiple mentions can share the same origin. This preview leaves monitoring unchanged.</p></section>';
 const choice=$("hnLoss");
 function plot(){
  const lost=choice.value===""?null:groups[+choice.value];
  const missing=n=>lost&&n.support.size===1&&n.support.has(lost);
  const single=nodes.filter(n=>n.support.size===1).length,drop=nodes.filter(missing).length;
  $("hnImpact").innerHTML=[[hits.length-(lost?.n||0),"Records remaining"],[nodes.length-drop,"Entities retained"],[single,"One source only"],[drop,"Entities lost"]].map(([v,label])=>'<span><b>'+v+'</b>'+label+'</span>').join("");
  const rhs=nodes.slice().sort((a,b)=>Number(!!missing(b))-Number(!!missing(a))||b.n-a.n).slice(0,8);
  const lhs=(lost?[lost,...groups.filter(s=>s!==lost)]:groups).slice(0,8);
  const height=Math.max(120,36*Math.max(lhs.length,rhs.length)+24),y=(i,L)=>height*(i+.5)/L.length;
  let edges="",labels="";
  function marker(x,y,text,off,align){
   return '<g transform="translate('+x+' '+y+')" class="'+(off?"lost":"")+'"><circle r="10" opacity=".17"/><circle r="4"/><text x="'+(align?-15:15)+'" y="4" text-anchor="'+(align?"end":"start")+'">'+e(text.length>27?text.slice(0,25)+"..":text)+'</text><title>'+e(text)+'</title></g>'
  }
  lhs.forEach((g,i)=>{
   const a=y(i,lhs);labels+=marker(240,a,g.name,g===lost,true);
   rhs.forEach((n,j)=>{
    if(!n.support.has(g))return;
    const b=y(j,rhs);edges+='<path class="'+(g===lost?"lost":"")+'" d="M240 '+a+' C400 '+a+' 360 '+b+' 520 '+b+'"><title>'+e(g.name+" / "+n.name)+'</title></path>'
   });
  });
  rhs.forEach((n,i)=>labels+=marker(520,y(i,rhs),n.name,missing(n),false));
  $("hnNetwork").innerHTML='<svg role="img" aria-label="Source mentions, up to eight sources and eight entities. Dashed paths show lost mentions." viewBox="0 0 760 '+height+'">'+edges+labels+'</svg>'+
   (nodes.length?'<details><summary>Inspect all '+nodes.length+' entities</summary>'+nodes.map(n=>'<p><b>'+e(n.name)+'</b> &middot; '+(missing(n)?"Lost":"Retained")+' &middot; '+e([...n.support].map(s=>s.name).join(", "))+'<small>'+e(n.latest.ts?new Date(n.latest.ts*1000).toLocaleString():"")+' &middot; '+e(n.latest.text||"")+'</small></p>').join("")+'</details>':'<p>These records have no host, incident or address fields.</p>');
 }
 choice.onchange=plot;plot();
}