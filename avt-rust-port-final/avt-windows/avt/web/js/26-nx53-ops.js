/* ================= AVT 5.3: SOC Command, Deception, Windows rules and the analyst's helpers =================
   - SOC Command: response times (MTTA, MTTC, MTTR) against your target, analyst load and routing, attacker kill-chain
     progress and dwell time, and rule drift (detections that went silent or lost their data).
   - Deception: the honeypot (decoy services on this computer) and honeytokens (fake keys, accounts and markers).
   - Windows rules: the Sysmon and Windows detection pack with thresholds, exceptions, tuning notes and a safe test.
   - Incident helpers: assign, blast radius with a containment dry-run, kill chain.
   - Crisis focus: during a major incident the screen can hide everything except what you need to contain it.
   - Rename anything, the demo-or-real start, and Maya's tone, which follows the real situation. */
(function(){const add=(key,label,pages,after,icon,perm)=>{if(!GROUPS.some(g=>g[0]===key)){const i=GROUPS.findIndex(g=>g[0]===after);GROUPS.splice(i<0?GROUPS.length-1:i+1,0,[key,label,pages])}
  ICO[key]=icon;if(typeof GPERM!=="undefined")GPERM[key]=perm;const prev=document.querySelector('#side nav button[data-g="'+after+'"]');
  if(prev&&!document.querySelector('#side nav button[data-g="'+key+'"]'))prev.insertAdjacentHTML("afterend",'<button data-act="grp" data-g="'+key+'" aria-label="'+e(label)+'">'+SV(icon)+"<span>"+e(label)+"</span></button>")};
 add("soc","SOC Command",["socm"],"inc",'<path d="M4 19V9M10 19V5M16 19v-7M22 19H2"/><circle cx="16" cy="8" r="2"/>',"incidents.view");
 const lab=GROUPS.find(g=>g[0]==="lab");if(lab&&!lab[2].includes("wpk"))lab[2].push("wpk");
 Object.assign(PNAME,{socm:"SOC Command",wpk:"Windows rules"});if(typeof PPERM!=="undefined")Object.assign(PPERM,{socm:"incidents.view",wpk:"lab.view"});
 Object.assign(PAGEINFO,{socm:["SOC Command","How fast the team responds, who is carrying the load, how far attackers got, and which detections went quiet. Everything is measured from what AVT recorded.","Source: incident actions, sessions, the audit log and detection history"],
  wpk:["Windows rules","Detections for Windows and Sysmon events: brute force, encoded PowerShell, credential dumping, PsExec, new admins, ransomware, log clearing and more. Each rule says what it catches, how to tune it and its known false positives.","Source: the Windows events connector"]});
 const main=document.querySelector("main");["socm","wpk"].forEach(v=>{if(!$("v-"+v)){const s=document.createElement("section");s.className="v";s.id="v-"+v;main.appendChild(s)}});
 if(typeof applyRole==="function")try{applyRole()}catch(x){}})();
(function(){const _s=show;show=function(v){_s(v);if(page==="socm")scOpen();else if(page==="dec")dcOpen();else if(page==="wpk")wpOpen()}})();
const mins=s=>s==null?"-":s<90?Math.round(s)+" s":s<5400?Math.round(s/60)+" min":(s/3600).toFixed(1)+" h";

/* ======================= SOC Command ======================= */
function scOpen(){const v=$("v-socm");if(!v.dataset.built){v.dataset.built=1;OX.ph("socm",...PAGEINFO.socm);
 v.insertAdjacentHTML("beforeend",'<div class="sc-kpis" id="scK"></div><div class="sc-grid"><div class="p"><div class="ph"><h2>Attacker progress</h2><span class="va mu" id="scKcN"></span></div><div id="scKc"></div></div><div class="p"><div class="ph"><h2>Analyst load</h2></div><div id="scLd"></div></div></div><div class="p"><div class="ph"><h2>Rule drift</h2><span class="va" id="scDrN"></span></div><div id="scDr"></div></div>')}
 socLoad()}
function socLoad(){const one=(u,box,fn,perm)=>{if(perm&&!can(perm)){const b=$(box);if(b)b.innerHTML='<p class="mu">Your role does not include this view.</p>';return}api(u).then(fn).catch(er=>NX.error($(box),er))};
 one("x/mttr?days=30","scK",scMttr);one("x/load","scLd",scLoadD,"incidents.investigate");one("x/killchain?hours=168","scKc",k=>scKill(k));one("x/drift?days=90","scDr",scDrift,"lab.view")}
function scMttr(m){const r=m.real.incidents?m.real:m.sample,lab=m.real.incidents?"":" (sample data)",tgt=m.target_min*60;
 const card=(t,v,sub,good)=>'<div class="p sc-k'+(v==null?"":good?" ok":" bad")+'"><span>'+t+"</span><b>"+mins(v)+"</b><small>"+sub+"</small></div>";
 $("scK").innerHTML=card("Mean time to acknowledge",r.mtta,r.acknowledged+" of "+r.incidents+" incidents"+lab,r.mtta!=null&&r.mtta<=tgt/4)+card("Mean time to contain",r.mttc,r.contained+" contained"+lab,r.mttc!=null&&r.mttc<=tgt/2)+card("Mean time to resolve",r.mttr,r.resolved+" resolved · target "+m.target_min+" min"+lab,r.mttr!=null&&r.mttr<=tgt)+
  '<div class="p sc-k"><span>Response target</span><b>'+m.target_min+' min</b><small><label class="sr" for="scT">Target minutes</label><input id="scT" type="number" min="5" max="10080" value="'+m.target_min+'"'+(can("settings.manage")?"":" disabled")+'> <button class="sm" data-act="scTgt"'+(can("settings.manage")?"":" disabled")+'>Save</button></small></div>'}
ACT.scTgt=()=>api("x/mttr","POST",{target_min:+$("scT").value}).then(m=>{scMttr(m);toast("ok","Target saved","")}).catch(er=>toast("bad","Not saved",er.message));
function scLoadD(l){const man=can("settings.manage");$("scLd").innerHTML='<p class="mu">'+e(l.note)+"</p>"+'<table class="t3"><thead><tr><th>Analyst</th><th>Open</th><th>Actions 8 h</th><th>Signed in</th><th>Load</th></tr></thead><tbody>'+
  l.analysts.map(a=>"<tr><td>"+e(a.name)+'</td><td>'+a.open+(a.critical?' <span class="ox-chip bad">'+a.critical+" critical</span>":"")+"</td><td>"+a.actions_8h+"</td><td>"+(a.minutes_on==null?"-":a.minutes_on+" min")+'</td><td><span class="sc-load '+a.state+'"><i style="--w:'+Math.min(100,a.load/20*100)+'%"></i>'+a.load+" "+a.state+"</span></td></tr>").join("")+"</tbody></table>"+
  '<p>'+l.unassigned+" open incident(s) have no owner. Next serious incident would go to <b>"+e(l.suggest||"-")+"</b>.</p>"+
  (man?'<label class="ck"><input type="checkbox" id="scAuto"'+(l.cfg.auto?" checked":"")+'><span>Route high and critical incidents automatically<small>To the least-loaded analyst under the limit of '+l.cfg.limit+". It assigns only; it never acts on the incident.</small></span></label>":"");
 const c=$("scAuto");if(c)c.onchange=()=>api("x/load","POST",{auto:c.checked}).then(scLoadD).then(()=>toast("ok",c.checked?"Automatic routing on":"Automatic routing off",""))}
function scKill(k,box){box=box||$("scKc");if(box===$("scKc"))$("scKcN").textContent=k.reached+" of 14 tactics · "+k.progress+"%";
 box.innerHTML='<div class="kcg">'+k.tactics.map((t,i)=>'<div class="kc-s'+(t.hits.length?" hit":"")+'" style="--i:'+i+'" title="'+e(t.name+(t.hits.length?": "+t.hits.map(h=>"#"+h.id+" "+h.title).join("; "):""))+'"><i></i><span>'+e(t.name)+"</span>"+(t.hits.length?"<b>"+t.hits.length+"</b>":"")+"</div>").join("")+"</div>"+
  '<div class="kc-f"><span><b>'+(k.furthest?e(k.furthest):"None")+'</b>furthest stage</span><span><b>'+(k.dwell_min?mins(k.dwell_min*60):"-")+'</b>'+(k.contained?"time from first to last incident":"dwell time so far")+'</span><span><b>'+k.decoy_touches+'</b>decoy touches</span></div><p class="mu">'+e(k.note)+"</p>"}
function scDrift(d){const C=d.counts;$("scDrN").innerHTML=OX.chip(C.blind?"bad":"",C.blind+" blind")+OX.chip(C["source quiet"]?"warn":"",C["source quiet"]+" source quiet")+OX.chip("",C.silent+" silent")+OX.chip("ok",C.healthy+" healthy");
 $("scDr").innerHTML='<p class="mu">'+e(d.note)+'</p><table class="t3"><thead><tr><th>Detection</th><th>State</th><th>Last fired</th><th>Data last arrived</th><th>Why</th></tr></thead><tbody>'+
  d.rules.map(r=>"<tr><td><b>"+e(r.name)+'</b><small class="mono"> '+e(r.mitre||"")+'</small></td><td><span class="dr '+e(r.state.replace(" ","-"))+'">'+e(r.state)+"</span></td><td>"+(r.last_fired?NX.ago(r.last_fired):"never")+"</td><td>"+(r.source_last?NX.ago(r.source_last):"never")+"</td><td>"+e(r.why)+"</td></tr>").join("")+"</tbody></table>"}
LIVE.on("incident",()=>{if(page==="socm"&&!document.hidden){clearTimeout(socLoad._t);socLoad._t=setTimeout(socLoad,4000)}});

/* ======================= Deception ======================= */
function dcOpen(){const v=$("v-dec");if(!v.dataset.built){v.dataset.built=1;OX.ph("dec",...PAGEINFO.dec);
 v.insertAdjacentHTML("beforeend",'<div class="dc-grid"><div class="p"><div class="ph"><h2>Honeypot</h2><span class="va" id="dcSt"></span></div><div id="dcCfg"></div></div><div class="p"><div class="ph"><h2>Honeytokens</h2></div><div id="dcTok"></div></div></div><div class="p"><div class="ph"><h2>Attacker tracker</h2><span class="va mu" id="dcTN"></span></div><div id="dcTr"></div></div>')}
 dcLoad()}
function dcLoad(){Promise.all([api("x/honey"),api("x/honey/tracker?days=30"),api("x/honeytokens")]).then(([h,t,k])=>{dcCfg(h);dcTr(t);dcTok(k)}).catch(er=>NX.error($("dcCfg"),er))}
function dcCfg(h){const c=h.cfg,man=can("settings.manage"),run=Object.keys(h.running||{});$("dcSt").innerHTML=OX.chip(run.length?"ok":"",run.length?run.length+" decoy(s) listening":"Off");
 $("dcCfg").innerHTML='<p class="mu">Decoy SSH, Telnet, web sign-in and TCP services on this computer. They never run a command or give a shell; they record who connected and what they tried. Ports 1024 and above. Reachable from the internet only if you forward a router port on purpose.</p>'+
  '<label class="ck"><input type="checkbox" id="dcOn"'+(c.on?" checked":"")+(man?"":" disabled")+'><span>Honeypot on</span></label><label class="fl" for="dcBind">Listen on</label><select id="dcBind"'+(man?"":" disabled")+'><option value="0.0.0.0"'+(c.bind==="0.0.0.0"?" selected":"")+'>Every network of this computer</option><option value="127.0.0.1"'+(c.bind==="127.0.0.1"?" selected":"")+'>This computer only (testing)</option></select>'+
  '<div class="dc-svcs">'+Object.entries(c.services).map(([k,s])=>'<div class="dc-s'+((h.running||{})[k]?" on":"")+'"><label class="ck"><input type="checkbox" data-svc="'+k+'"'+(s.on?" checked":"")+(man?"":" disabled")+"><span>"+e(h.labels?h.labels[k]:k)+'</span></label><input type="number" min="1024" max="65535" data-port="'+k+'" value="'+s.port+'" aria-label="'+e(k)+' port"'+(man?"":" disabled")+">"+((h.errors||{})[k]?'<small class="bd">'+e(h.errors[k])+"</small>":(h.running||{})[k]?"<small>listening</small>":"")+"</div>").join("")+"</div>"+
  (man?'<button class="sm go" data-act="dcSave">Save</button>':"")}
ACT.dcSave=()=>{const sv={};document.querySelectorAll("[data-svc]").forEach(i=>{sv[i.dataset.svc]={on:i.checked,port:+document.querySelector('[data-port="'+i.dataset.svc+'"]').value}});
 api("x/honey","POST",{on:$("dcOn").checked,bind:$("dcBind").value,services:sv}).then(h=>{dcCfg(h);toast("ok","Honeypot saved",Object.keys(h.running||{}).length+" decoy(s) listening")}).catch(er=>toast("bad","Not saved",er.message))};
function dcTr(t){$("dcTN").textContent=t.total+" touch(es) in "+t.days+" days";const mx=Math.max(1,...t.by_day.map(x=>x[1]));
 $("dcTr").innerHTML=(t.total?'<div class="dc-days">'+t.by_day.slice(-30).map(([d,n])=>'<i style="--h:'+(n/mx*100).toFixed(0)+'%" title="'+e(d)+": "+n+'"></i>').join("")+"</div>":"")+
  '<table class="t3"><thead><tr><th>Address</th><th>Place</th><th>Touches</th><th>Decoys</th><th>User names tried</th><th>Last</th><th></th></tr></thead><tbody>'+(t.attackers.slice(0,40).map(a=>'<tr><td class="mono">'+e(a.ip)+(a.internal?' <span class="ox-chip bad">inside</span>':"")+"</td><td>"+e(a.place||"-")+"</td><td>"+a.hits+"</td><td>"+e(a.services.join(", "))+"</td><td>"+e(a.users.join(", "))+"</td><td>"+NX.ago(a.last)+'</td><td><button class="lnk" data-act="huntFor" data-v="'+e(a.ip)+'">Hunt</button></td></tr>').join("")||'<tr><td colspan="7" class="mu">No one has touched the decoys yet.</td></tr>')+"</tbody></table>"+
  (t.top_passwords.length?'<p class="mu">Most tried passwords (masked): '+t.top_passwords.map(p=>e(p.mask)+" ×"+p.n).join(", ")+"</p>":"")+'<p class="mu">'+e(t.note)+'</p><button class="sm" data-act="dcCsv">Export outside attackers (CSV)</button>'}
ACT.dcCsv=()=>api("x/honey/iocs").then(r=>{const a=document.createElement("a");a.href=URL.createObjectURL(new Blob([r.csv],{type:"text/csv"}));a.download="avt-honeypot-iocs.csv";a.click();setTimeout(()=>URL.revokeObjectURL(a.href),2000)});
function dcTok(k){const man=can("settings.manage");$("dcTok").innerHTML='<p class="mu">'+e(k.note)+"</p>"+(man?'<div class="row"><select id="dcTk">'+Object.entries(k.kinds).map(([a,b])=>'<option value="'+a+'">'+e(b)+"</option>").join("")+'</select><input id="dcTl" placeholder="Label, e.g. Old deploy key" maxlength="80"><button class="sm go" data-act="dcTNew">Create</button></div><p class="mu" id="dcHow"></p>':"")+
  '<ol class="dc-tl">'+(k.items.map(t=>'<li class="'+(t.hits?"hit":"")+'"><div><b>'+e(t.label)+"</b><small>"+e(t.kind_label)+" · "+(t.hits?'<span class="bd">used '+t.hits+" time(s), last "+NX.ago(t.last)+"</span>":"never seen")+'</small><code class="mono" id="tk'+t.id+'">'+e(t.value)+"</code></div>"+copyBtn("tk"+t.id)+(man?'<button class="sm" data-act="dcTDel" data-id="'+t.id+'" aria-label="Delete '+e(t.label)+'">&times;</button>':"")+"</li>").join("")||'<li class="mu">No honeytokens yet.</li>')+"</ol>";
 const s=$("dcTk");if(s){const how=()=>{$("dcHow").textContent=k.how[s.value]||""};s.onchange=how;how()}}
ACT.dcTNew=()=>api("x/honeytokens","POST",{kind:$("dcTk").value,label:$("dcTl").value}).then(k=>{dcTok(k);toast("ok","Honeytoken created","Copy it and place it where only an intruder would look.")}).catch(er=>toast("bad","Not created",er.message));
ACT.dcTDel=d=>OX.ask("Delete this honeytoken?","AVT stops watching for it.","Delete","Keep").then(y=>{if(y)api("x/honeytokens","POST",{delete:+d.id}).then(dcTok)});

/* ======================= Windows rules ======================= */
function wpOpen(){const v=$("v-wpk");if(!v.dataset.built){v.dataset.built=1;OX.ph("wpk",...PAGEINFO.wpk);v.insertAdjacentHTML("beforeend",'<div id="wpS"></div><div class="wp-grid" id="wpL"></div><details class="p"><summary>Check your own Windows events</summary><p class="mu">Paste a JSON list of events (Winlogbeat, Wazuh or NXLog). Nothing is stored and no incident opens.</p><textarea id="wpJ" rows="6" spellcheck="false" placeholder="[{&quot;winlog&quot;:{&quot;event_id&quot;:4625, ...}}]"></textarea><button class="sm go" data-act="wpEval">Check</button><div id="wpE"></div></details>')}
 api("x/winpack").then(wpDraw).catch(er=>NX.error($("wpL"),er))}
function wpDraw(r){const man=can("lab.run");$("wpS").innerHTML='<p class="mu">'+e(r.note)+" "+(r.sources.length?"Sources: "+r.sources.map(s=>e(s.name)+" ("+e(s.state)+")").join(", "):'<b>No Windows events connector yet.</b> <button class="lnk" data-act="nav" data-v="intg">Add one in Integrations</button>')+"</p>";
 $("wpL").innerHTML=r.rules.map(x=>'<div class="p wp-r'+(x.cfg.on?"":" off")+'"><div class="ph"><h2>'+e(x.name)+'</h2><span class="va">'+OX.chip(x.sev==="critical"?"bad":x.sev==="high"?"warn":"",x.sev)+'</span></div><p class="mono mu">'+e(x.mitre)+" · Event ID "+x.eids.join(", ")+'</p><p><b>Tune:</b> '+e(x.tune)+'</p><p><b>False positives:</b> '+e(x.fp)+"</p>"+
  '<div class="wp-c"><label class="ck"><input type="checkbox" data-wp-on="'+x.id+'"'+(x.cfg.on?" checked":"")+(man?"":" disabled")+'><span>On</span></label>'+(x.cfg.threshold>1||x.cfg.window?'<label>Threshold <input type="number" min="1" data-wp-th="'+x.id+'" value="'+x.cfg.threshold+'"'+(man?"":" disabled")+'></label><label>Window s <input type="number" min="0" data-wp-wi="'+x.id+'" value="'+x.cfg.window+'"'+(man?"":" disabled")+"></label>":"")+
  '<button class="sm" data-act="wpTest" data-id="'+x.id+'">Test with sample</button>'+(man?'<button class="sm" data-act="wpSave" data-id="'+x.id+'">Save</button>':"")+'</div><p class="mu">'+(x.fired_30d?"Matched "+x.fired_30d+" time(s) in 30 days, last "+NX.ago(x.last):"No match in 30 days")+'</p><div id="wpT'+x.id+'" aria-live="polite"></div></div>').join("")}
ACT.wpTest=d=>api("x/winpack/test","POST",{rule:d.id}).then(r=>{$("wpT"+d.id).innerHTML='<p class="'+(r.fired?"ok":"bd")+'">'+(r.fired?"Fired on the sample: "+e(r.detections[0]):"Did not fire on the sample with the current settings.")+'</p><p class="mu">'+e(r.note)+"</p>"}).catch(er=>toast("bad","Test failed",er.message));
ACT.wpSave=d=>{const b={rule:d.id,on:document.querySelector('[data-wp-on="'+d.id+'"]').checked},th=document.querySelector('[data-wp-th="'+d.id+'"]'),wi=document.querySelector('[data-wp-wi="'+d.id+'"]');if(th)b.threshold=+th.value;if(wi)b.window=+wi.value;
 api("x/winpack","POST",b).then(r=>{wpDraw(r);toast("ok","Rule saved","")}).catch(er=>toast("bad","Not saved",er.message))};
ACT.wpEval=()=>{let j;try{j=JSON.parse($("wpJ").value)}catch(x){toast("bad","Not valid JSON","Paste a JSON list.");return}api("x/winpack/eval","POST",{records:Array.isArray(j)?j:[j]}).then(r=>{$("wpE").innerHTML="<p>"+r.parsed+" of "+r.records+" event(s) understood, "+r.detections+" detection(s).</p>"+r.results.filter(x=>x.detections.length).slice(0,40).map(x=>'<p><b>'+e(x.host||"?")+" · "+x.eid+"</b>: "+x.detections.map(d=>e(d.name)+" ("+e(d.mitre)+")").join(", ")+"</p>").join("")}).catch(er=>toast("bad","Check failed",er.message))};

/* ======================= Incident helpers: assign, blast radius, kill chain ======================= */
let ASG={},IDXC={id:0,html:""};
function idxKeep(){const o=$("idxOut");if(o)IDXC={id:sel,html:o.innerHTML}}
function asgLoad(){return api("x/assignments").then(r=>{ASG=r}).catch(()=>{})}
(function(){if(typeof rDet!=="function")return;const _r=rDet;rDet=function(){const out=_r.apply(this,arguments);try{nxIncTools()}catch(x){}return out}})();
function nxIncTools(){const box=$("idet"),i=S.incidents.find(x=>x.id===sel);if(!box||!i)return;let t=$("idx53");if(t&&t.dataset.id==i.id)return;if(t)t.remove();
 box.insertAdjacentHTML("beforeend",'<div class="idx53" id="idx53" data-id="'+i.id+'"><div class="row"><span class="mu">Owner: <b id="idxOwn">'+e((ASG[i.id]||{}).name||"nobody yet")+"</b></span>"+(can("incidents.investigate")?'<button class="sm" data-act="incAssign" data-id="'+i.id+'">Assign</button>':"")+(i.asset_id?'<button class="sm go" data-act="incBlast" data-aid="'+i.asset_id+'">Blast radius and dry-run</button><button class="sm" data-act="incChain" data-aid="'+i.asset_id+'">Kill chain</button>':"")+'</div><div id="idxOut">'+(IDXC.id===i.id?IDXC.html:"")+'</div></div>')}
ACT.incAssign=d=>api("x/load").then(l=>{$("idxOut").innerHTML='<div class="idx-a"><label class="fl" for="idxU">Assign to</label><select id="idxU">'+l.analysts.map(a=>'<option value="'+e(a.uid)+'">'+e(a.name)+" · load "+a.load+" ("+a.state+")</option>").join("")+'</select><button class="sm go" data-act="incAssignGo" data-id="'+d.id+'">Assign</button><p class="mu">Suggested: '+e(l.suggest||"-")+", the least loaded.</p></div>"});
ACT.incAssignGo=d=>api("x/assign","POST",{iid:+d.id,uid:$("idxU").value}).then(r=>{ASG[d.id]={name:r.assigned};$("idxOwn").textContent=r.assigned;$("idxOut").innerHTML="";toast("ok","Assigned",r.assigned)}).catch(er=>toast("bad","Not assigned",er.message));
ACT.incBlast=d=>{const o=$("idxOut");NX.loading(o,"Working out what this device touches...");api("x/blast?id="+d.aid+"&minutes=120").then(b=>{const o=$("idxOut");o.innerHTML=blastHtml(b);idxKeep()}).catch(er=>NX.error(o,er))};
ACT.incChain=d=>{const o=$("idxOut");NX.loading(o);api("x/killchain?id="+d.aid+"&hours=168").then(k=>{const o=$("idxOut");o.innerHTML='<div class="p idx-k"></div>';scKill(k,o.firstChild);idxKeep()}).catch(er=>NX.error(o,er))};
function blastHtml(b){const D=b.device,R=110,n=Math.min(14,b.talks.length),cx=150,cy=130;let svg="";
 const reach=[...(b.crown||[]).map(x=>Object.assign({k:"crown"},x)),...(b.same_zone||[]).filter(z=>!(b.crown||[]).some(c=>c.name===z.name)).map(x=>Object.assign({k:"zone"},x))].filter(x=>!b.talks.some(t=>t.name===x.name)).slice(0,12);
 reach.forEach((t,i)=>{const a=i/Math.max(1,reach.length)*Math.PI*2-Math.PI/2+.26,x=cx+Math.cos(a)*(R+18),y=cy+Math.sin(a)*(R+18)*.78,c=t.k==="crown"?"var(--orange)":"var(--mu)";
  svg+='<line x1="'+cx+'" y1="'+cy+'" x2="'+x.toFixed(0)+'" y2="'+y.toFixed(0)+'" class="bl-r" stroke="'+c+'"/><rect x="'+(x-5).toFixed(0)+'" y="'+(y-5).toFixed(0)+'" width="10" height="10" rx="2" fill="none" stroke="'+c+'" stroke-width="1.6" class="bl-n" style="--d:'+(300+i*60)+'ms"><title>'+e(t.name+" ("+(t.k==="crown"?"important device, one hop":"same zone")+")")+'</title></rect><text x="'+x.toFixed(0)+'" y="'+(y+17).toFixed(0)+'" class="bl-t">'+e(t.name.length>14?t.name.slice(0,13)+"…":t.name)+"</text>"});
 b.talks.slice(0,n).forEach((t,i)=>{const a=i/n*Math.PI*2-Math.PI/2,x=cx+Math.cos(a)*R,y=cy+Math.sin(a)*R*.8,c=t.crit==="critical"||t.crit==="high"?"var(--bad)":"var(--signal)";
  svg+='<line x1="'+cx+'" y1="'+cy+'" x2="'+x.toFixed(0)+'" y2="'+y.toFixed(0)+'" class="bl-l" stroke="'+c+'" style="--d:'+(i*80)+'ms"/><circle cx="'+x.toFixed(0)+'" cy="'+y.toFixed(0)+'" r="7" fill="'+c+'" class="bl-n" style="--d:'+(i*80)+'ms"><title>'+e(t.name+" · "+t.events+" event(s) "+t.ports.join(", "))+'</title></circle><text x="'+x.toFixed(0)+'" y="'+(y+18).toFixed(0)+'" class="bl-t">'+e(t.name.slice(0,16))+"</text>"});
 return'<div class="bl"><div class="bl-g"><svg viewBox="-20 -10 340 290" role="img" aria-label="What '+e(D.name)+' talked to">'+(OX.reduced()?"":'<circle cx="'+cx+'" cy="'+cy+'" r="20" class="bl-w"/><circle cx="'+cx+'" cy="'+cy+'" r="20" class="bl-w b"/>')+svg+'<circle cx="'+cx+'" cy="'+cy+'" r="12" class="bl-c"/><text x="'+cx+'" y="'+(cy+30)+'" class="bl-t b">'+e(D.name)+"</text></svg></div>"+
  '<div><h3>If you isolate '+e(D.name)+"</h3><ul>"+b.impact.map(x=>"<li>"+e(x)+"</li>").join("")+"</ul><h3>If you do nothing</h3><ul>"+b.if_ignored.map(x=>"<li>"+e(x)+"</li>").join("")+"</ul>"+
  (b.served.length?"<p><b>Services it gave others:</b> "+b.served.map(s=>e(s.service)+" ("+s.events+")").join(", ")+"</p>":"")+'<p class="mu">'+e(b.note)+'</p><p class="bl-k"><span><i class="c"></i>talked to it</span><span><i class="o"></i>important device in reach</span><span><i class="z"></i>same zone</span></p></div></div>'}
LIVE.on("incident",()=>asgLoad());asgLoad();

/* ======================= Crisis focus ======================= */
let FOC={on:false,dismissed:0};
function focCheck(){api("x/focus").then(f=>{let b=$("nxFoc");if(!f.suggest){if(b)b.remove();if(FOC.on)focSet(false);return}
 if(!b){b=document.createElement("div");b.id="nxFoc";b.setAttribute("role","status");const m=document.querySelector("main");m.insertBefore(b,m.firstChild)}
 b.className="nx-foc "+f.mood;b.innerHTML='<i aria-hidden="true"></i><div><b>'+e(f.label)+"</b><span>"+f.top.length+" serious incident(s) open"+(f.crisis_rules.length?": "+e(f.crisis_rules.join(", ")):"")+'.</span></div><button class="sm go" data-act="focToggle">'+(FOC.on?"Show everything":"Focus on containment")+"</button>";
 focWhere();if(FOC.on)focStrip(f)}).catch(()=>{})}
const FOC_PAGES=["ov","live","inc"];
function focWhere(){document.body.classList.toggle("foc-here",FOC.on||FOC_PAGES.includes(page))}
(function(){const _s=show;show=function(v){const r=_s.apply(this,arguments);try{focWhere()}catch(x){}return r}})();
function focSet(on){FOC.on=on;document.body.classList.toggle("nx-focus",on);focWhere();const s=$("nxFocS");if(!on&&s)s.remove();focCheck()}
ACT.focToggle=()=>focSet(!FOC.on);
function focStrip(f){let s=$("nxFocS");if(!s){s=document.createElement("div");s.id="nxFocS";s.className="nx-focs";$("nxFoc").after(s)}
 s.innerHTML=f.top.map(i=>'<div class="p"><span class="ox-chip '+(i.sev==="critical"?"bad":"warn")+'">'+e(i.sev)+"</span><b>#"+i.id+" "+e(i.title)+"</b><small>"+e(i.asset||"")+'</small><button class="sm go" data-act="openInc" data-id="'+i.id+'">Contain</button></div>').join("")}
LIVE.on("incident",()=>{clearTimeout(focCheck._t);focCheck._t=setTimeout(focCheck,1500)});setTimeout(focCheck,1500);

/* ======================= Maya's tone follows the real situation ======================= */
let MOOD=null;
function moodLoad(){return api("x/mood").then(m=>{MOOD=m;document.documentElement.dataset.mood=m.mood;const st=$("nxMood");if(st)st.textContent=m.label}).catch(()=>{})}
LIVE.on("incident",()=>{clearTimeout(moodLoad._t);moodLoad._t=setTimeout(moodLoad,1200)});moodLoad();setInterval(()=>{if(!document.hidden)moodLoad()},120000);
(function(){const _b=bspeak;bspeak=function(t){const m=MOOD,v=A&&A.settings&&A.settings.voice;if(!m||!v)return _b(t);const r0=v.rate,p0=v.pitch;try{v.rate=Math.max(.5,Math.min(2,r0*m.rate));v.pitch=Math.max(0,Math.min(2,p0*m.pitch));return _b(t)}finally{v.rate=r0;v.pitch=p0}}})();

/* ======================= Rename anything ======================= */
(function(){if(typeof scxBuild!=="function")return;const _b=scxBuild;scxBuild=function(){const first=!SCX_BUILT;const r=_b.apply(this,arguments);if(!first)return r;
 const look=document.querySelector("#scx-look .scx-grid"),ig=document.querySelector("#scx-integrations .scx-grid")||document.querySelector("#scx-int .scx-grid");
 if(look&&!$("scxNames"))look.insertAdjacentHTML("beforeend",'<div class="p" id="scxNames"><h2>Names <small>zones, sites, Wi-Fi, devices, connectors</small></h2><div id="scxNamesB"></div></div>');
 if(ig&&!$("scxEnr"))ig.insertAdjacentHTML("afterbegin",'<div class="p" id="scxEnr"><h2>Reputation lookups <small>VirusTotal, AbuseIPDB</small></h2><div id="scxEnrB"></div></div>');
 document.querySelectorAll(".scx-cat").forEach(c=>{const n=$("scxN_"+c.id.slice(4));if(n)n.textContent=c.querySelectorAll(".scx-grid > .p").length});return r}})();
(function(){if(typeof scxLoadAsync!=="function")return;const _l=scxLoadAsync;scxLoadAsync=function(){const r=_l.apply(this,arguments);nmLoadNames();enrLoad();return r}})();
let NMS=null,NMQ3="";
function nmLoadNames(){const b=$("scxNamesB");if(!b)return;api("x/names").then(r=>{NMS=r;nmsDraw()}).catch(er=>NX.error(b,er))}
function nmsDraw(){const b=$("scxNamesB"),r=NMS,man=can("assets.manage"),row=(kind,old,label,sub)=>'<li><span><b>'+e(label)+"</b>"+(sub?"<small>"+e(sub)+"</small>":"")+"</span>"+(man?'<button class="sm" data-act="nmEdit" data-k="'+kind+'" data-o="'+e(old)+'" data-n="'+e(label)+'" aria-label="Rename '+e(label)+'">Rename</button>':"")+"</li>";
 const q=NMQ3.toLowerCase(),f=x=>!q||String(x).toLowerCase().includes(q);
 b.innerHTML='<p class="mu">Every name you see in AVT can be changed here. Renaming a zone moves its devices and Wi-Fi users with it.</p><input id="nmQ3" type="search" placeholder="Find a name" aria-label="Find a name" value="'+e(NMQ3)+'">'+
  [["Zones (departments)","dept",r.zones.filter(z=>f(z.name)).map(z=>row("dept",z.name,z.name,z.devices+" device(s)"))],["Sites (buildings)","building",r.sites.filter(z=>f(z.name)).map(z=>row("building",z.name,z.name,z.devices+" device(s)"))],
   ["Wi-Fi access points","ap",r.aps.filter(z=>f(z.name)).map(z=>row("ap",z.name,z.name,z.users+" user(s)"))],["Devices","device",r.devices.filter(z=>f(z.name)||f(z.ip)).slice(0,q?200:25).map(d=>row("device",d.id,d.name,[d.ip,d.zone,d.type].filter(Boolean).join(" · ")+(d.sample?" · sample":"")))],
   ["Connectors","connector",r.connectors.filter(z=>f(z.name)).map(c=>row("connector",c.id,c.name,c.kind))]].map(([t,k,L])=>'<h3>'+t+'</h3><ul class="nm-l">'+(L.join("")||'<li class="mu">None</li>')+"</ul>").join("")+(q||r.devices.length<=25?"":'<p class="mu">Showing 25 devices. Search to find others.</p>');
 const i=$("nmQ3");i.oninput=()=>{NMQ3=i.value;const p=i.selectionStart;nmsDraw();const j=$("nmQ3");j.focus();j.setSelectionRange(p,p)}}
ACT.nmEdit=d=>{const li=document.querySelector('[data-act="nmEdit"][data-k="'+d.k+'"][data-o="'+CSS.escape(d.o)+'"]').closest("li");li.innerHTML='<input value="'+e(d.n)+'" maxlength="60" aria-label="New name"><button class="sm go">Save</button><button class="sm">Cancel</button>';
 const [inp,ok,no]=li.children;inp.focus();inp.select();const go=()=>api("x/names","POST",{kind:d.k,old:d.o,new:inp.value}).then(()=>{toast("ok","Renamed",inp.value);sync();nmLoadNames()}).catch(er=>toast("bad","Not renamed",er.message));ok.onclick=go;no.onclick=nmsDraw;inp.onkeydown=ev=>{if(ev.key==="Enter")go();if(ev.key==="Escape")nmsDraw()}};
function enrLoad(){const b=$("scxEnrB");if(!b)return;api("x/enrichcfg").then(r=>{const man=can("settings.manage");
 b.innerHTML='<p class="mu">'+e(r.note)+'</p><label class="ck"><input type="checkbox" id="enOn"'+(r.on?" checked":"")+(man?"":" disabled")+'><span>Look up indicators with outside services<small>Only addresses, domains, URLs and hashes you check are sent; never files, never internal addresses.</small></span></label>'+
  '<label class="fl" for="enVt">VirusTotal API key</label><input id="enVt" type="password" autocomplete="off" placeholder="'+(r.vt_key?"saved (leave empty to keep)":"paste your free key")+'"'+(man?"":" disabled")+'><label class="fl" for="enAb">AbuseIPDB API key</label><input id="enAb" type="password" autocomplete="off" placeholder="'+(r.abuse_key?"saved (leave empty to keep)":"paste your free key")+'"'+(man?"":" disabled")+'>'+
  (man?'<div class="row"><button class="sm go" data-act="enSave">Save</button>'+(r.vt_key?'<button class="sm" data-act="enDel" data-k="vt">Remove VirusTotal key</button>':"")+(r.abuse_key?'<button class="sm" data-act="enDel" data-k="abuse">Remove AbuseIPDB key</button>':"")+"</div>":"")}).catch(er=>NX.error(b,er))}
ACT.enSave=()=>{const d={on:$("enOn").checked},v=$("enVt").value.trim(),a=$("enAb").value.trim();if(v)d.vt_key=v;if(a)d.abuse_key=a;api("x/enrichcfg","POST",d).then(()=>{toast("ok","Saved","Keys are encrypted and never shown again.");enrLoad()}).catch(er=>toast("bad","Not saved",er.message))};
ACT.enDel=d=>api("x/enrichcfg","POST",{["forget_"+d.k]:true}).then(enrLoad);

/* ======================= Start: demo or real ======================= */
(function(){const w=$("w_demo");if(!w||$("wStart"))return;const lab=w.closest("label");lab.hidden=true;lab.style.display="none";
 const html='<div id="wStart" class="w-start" role="radiogroup" aria-label="How do you want to start?"><h2>How do you want to start?</h2>'+
  '<button type="button" role="radio" data-m="demo" aria-checked="false"><i aria-hidden="true"></i><b>Demo</b><span>Sample devices, Wi-Fi users and simulated attacks so you can explore every page. Everything sample is labelled.</span></button>'+
  '<button type="button" role="radio" data-m="real" aria-checked="true"><i aria-hidden="true"></i><b>My real network</b><span>Only real data from this computer and the tools you connect. Nothing invented.</span></button></div>';
 const perms=$("w_perms");(perms?perms.previousElementSibling:lab).insertAdjacentHTML("beforebegin",html);
 const set=m=>{w.checked=m==="demo";document.querySelectorAll("#wStart [role=radio]").forEach(b=>b.setAttribute("aria-checked",b.dataset.m===m));const go=document.querySelector('[data-act="wizDone"]');if(go)go.textContent=m==="demo"?"Start with demo data":"Start with my real network"};
 document.querySelectorAll("#wStart [role=radio]").forEach(b=>{b.onclick=()=>set(b.dataset.m);b.onkeydown=ev=>{if(/Arrow/.test(ev.key)){ev.preventDefault();const o=document.querySelector('#wStart [data-m="'+(b.dataset.m==="demo"?"real":"demo")+'"]');o.focus();set(o.dataset.m)}}});
 set(w.checked?"demo":"real")})();

/* ======================= Maya's opener for built-in answers (matches the real situation; facts unchanged) ======================= */
if(typeof askAv==="function")askAv=function(t){t=(t||"").trim();if(!t)return;lastTalk=Date.now();bubble("Thinking...");
 return api("x/assist","POST",{question:t}).then(r=>{const a=(r.lead?r.lead+" ":"")+r.answer;bubble(a);speak(a,true);return r}).catch(er=>bubble("I could not answer: "+er.message))};
