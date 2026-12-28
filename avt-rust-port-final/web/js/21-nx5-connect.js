/* ================= AVT 5.1: Integration Center =================
   Everything AVT connects to, on one page: security tools (Suricata, Zeek, Wazuh, MISP, osquery, JSON webhook) and the
   built-in channels (syslog, ingest API, connected systems, EVOLVE feeds, e-mail, AI, IP location).
   States come from the server (avt_connect.state_of). "Connected" appears only after a connection test passed here. */
let IC=null,ICT=0,ICLOAD=0;
const ICST={connected:["ok","Connected"],not_tested:["","Not connected yet"],degraded:["warn","Degraded"],failing:["bad","Failing"],disconnected:["","Disconnected"],revoked:["warn","Credentials revoked"],not_configured:["","Not set up"]};
const ICCAT=["Universal","Network detection","Endpoint and SIEM","Threat intelligence","Log intake","Monitoring","Notifications","AI","Enrichment"];
(function(){if(!GROUPS.some(g=>g[0]==="intg")){const i=GROUPS.findIndex(g=>g[0]==="evo");GROUPS.splice(i<0?GROUPS.length-1:i+1,0,["intg","Integrations",["intg"]])}
 Object.assign(PNAME,{intg:"Integration Center"});if(typeof GPERM!=="undefined")GPERM.intg="integrations.view";if(typeof PPERM!=="undefined")PPERM.intg="integrations.view";
 ICO.intg='<path d="M8 3v5M16 3v5M6 8h12v3a6 6 0 0 1-12 0z"/><path d="M12 17v4"/>';
 const after=document.querySelector('#side nav button[data-g="evo"]')||document.querySelector('#side nav button[data-g="ti"]');
 if(after&&!document.querySelector('#side nav button[data-g="intg"]'))after.insertAdjacentHTML("afterend",'<button data-act="grp" data-g="intg" aria-label="Integrations">'+SV(ICO.intg)+"<span>Integrations</span></button>");
 const main=document.querySelector("main");if(!$("v-intg")){const s=document.createElement("section");s.className="v";s.id="v-intg";main.appendChild(s)}
 PAGEINFO.intg=["Integration Center","Every system AVT connects to, in one place: security tools, threat intelligence, log intake and notifications. A tool shows Connected only after its connection test passes on this computer.","Source: AVT connectors and built-in channels"];
 if(typeof applyRole==="function")try{applyRole()}catch(x){}})();
(function(){const _s=show;show=function(v){_s(v);if(page==="intg")icOpen()}})();
LIVE.on("connector",()=>{if(page!=="intg"||document.hidden||ICT)return;ICT=setTimeout(()=>{ICT=0;if(page==="intg")icLoad(true)},Math.max(500,ICLOAD+4000-Date.now()))});
LIVE.onResync(()=>{if(page==="intg")icLoad(true)});

function icOpen(){const v=$("v-intg");if(!v.dataset.built){v.dataset.built=1;v.innerHTML='<div class="ic-sum" id="icSum"></div><div class="ic-find"><input id="icQ" type="search" placeholder="Find a tool: Defender, FortiGate, Elastic, pfSense, Okta..." aria-label="Find a tool"></div><section class="ic-sil" id="icSil" aria-label="Telemetry silence watch"></section><div id="icBody"></div>';OX.ph("intg",...PAGEINFO.intg);$("icQ").addEventListener("input",()=>icDraw())}icLoad()}
function icLoad(quiet){ICLOAD=Date.now();if(!quiet&&!IC)NX.loading($("icBody"),"Loading integrations...");api("x/silence").then(icSil).catch(()=>{$("icSil").innerHTML=""});return api("x/connect").then(d=>{IC=d;icDraw()}).catch(er=>NX.error($("icBody"),er,"icRe"))}
/* 5.2: telemetry silence watch - sources that stopped sending */
function icSil(r){const S=r.sources||[],q=S.filter(s=>s.state==="quiet"),man=can("settings.manage");
 $("icSil").innerHTML='<header><h2 class="ic-h">Silence watch</h2>'+OX.chip(q.length?"bad":S.length?"ok":"",q.length?q.length+" quiet":S.length?"All flowing":"No sources yet")+(man?'<label class="ck sm"><input type="checkbox" id="icSilOn"'+(r.cfg.on?" checked":"")+'><span>Open an incident when a source goes quiet</span></label>':"")+'</header>'+
  '<p class="ic-help">'+e(r.note)+" Minimum "+r.cfg.min_minutes+" minutes, factor "+r.cfg.factor+".</p>"+
  (S.length?'<div class="ic-sil-row">'+S.map(s=>'<div class="ic-sl '+e(s.state)+'"><i></i><b>'+e(s.name)+"</b><small>"+e(s.kind)+" · "+(s.state==="quiet"?"quiet for "+NX.ago(s.last).replace(" ago",""):s.state==="learning"?"learning ("+s.events+" events)":"last event "+NX.ago(s.last))+"</small></div>").join("")+"</div>":'<p class="mu">When connectors or syslog senders are working, AVT learns how often each one sends and warns you if one goes silent.</p>');
 const c=$("icSilOn");if(c)c.onchange=()=>api("x/silence","POST",{on:c.checked}).then(icSil).then(()=>toast("ok",c.checked?"Silence watch on":"Silence watch off","")).catch(er=>toast("bad","Not saved",er.message))}
ACT.icRe=()=>icLoad();
function icAgo(t){return t?NX.ago(t):"never"}
function icDraw(){const d=IC,man=can("integrations.manage"),qq=(($("icQ")||{}).value||"").trim().toLowerCase(),hit=t=>!qq||String(t).toLowerCase().includes(qq),all=[...d.items.filter(i=>hit(i.name+" "+i.kind_name)).map(i=>({c:i.cat,i})),...d.builtin.filter(b=>hit(b.name+" "+b.what)).map(b=>({c:b.cat,b}))];
 const st=x=>x.i?x.i.state:x.b.state,n=k=>all.filter(x=>st(x)===k).length;
 $("icSum").innerHTML=[["ok",n("connected"),"connected"],["warn",n("degraded")+n("failing")+n("revoked"),"need attention"],["",n("not_tested")+n("not_configured")+n("disconnected"),"not connected"]].map(([c,v,l])=>'<div class="ic-tile"><b class="ox-num '+c+'">'+v+"</b><span>"+l+"</span></div>").join("")+
  '<p class="ic-note">Security tools are read only: AVT never changes the other system. Their credentials are encrypted, never shown again and can be revoked here.</p>';
 let h="";ICCAT.forEach(cat=>{const items=all.filter(x=>x.c===cat),kinds=Object.entries(d.kinds).filter(([k,v])=>v.cat===cat);if(!items.length&&!kinds.length)return;
  const kv=kinds.filter(([k,v])=>hit(v.name+" "+v.what)),pre=cat==="Universal"?(d.presets||[]).filter(p=>hit(p.name+" "+p.what+" "+p.kind)):[];
  if(qq&&!items.length&&!kv.length&&!pre.length)return;
  h+='<section class="ic-cat"><h2 class="ic-h">'+e(cat==="Universal"?"Universal: connect any tool":cat)+'</h2><div class="ic-grid">'+items.map(x=>x.i?icCard(x.i,man):icBuiltin(x.b)).join("")+
   (man?kv.map(([k,v])=>'<button class="ic-add" data-act="icNew" data-k="'+k+'"><span class="ic-logo">'+e(v.logo)+'</span><span><b>Connect '+e(v.name)+"</b><small>"+e(v.what)+"</small></span></button>").join(""):"")+"</div>"+
   (man&&pre.length?'<h3 class="ic-sub">Templates for popular tools</h3><p class="ic-help">A template only fills in the fields from the vendor\'s documentation. You add your own address and key, then the connection test decides whether it is connected.</p><div class="ic-pre">'+pre.map(p=>'<button class="ic-pt" data-act="icPre" data-p="'+e(p.id)+'"><b>'+e(p.name)+"</b><small>"+e({rest:"API",syslog:"Syslog",logfile:"Log file"}[p.kind]||p.kind)+" · "+e(p.what)+"</small></button>").join("")+"</div>":"")+"</section>"});
 $("icBody").innerHTML=h||'<p class="mu">No tool matches that search. Use Any REST API, Syslog receiver or Any log file to connect it.</p>'}
ACT.icPre=d=>{const p=(IC.presets||[]).find(x=>x.id===d.p);if(p)icForm(p.kind,null,p)};
function icCard(i,man){const s=ICST[i.state]||["",i.state],k=IC.kinds[i.kind],st=i.stats||{},caps=i.caps||{};
 const facts=[i.verified_at?"tested "+icAgo(i.verified_at):"",i.push?"push: last event "+icAgo(st.last_event):"last sync "+icAgo(i.last_sync),st.events!=null?(st.events||0).toLocaleString()+" events":"",st.incidents?st.incidents+" incidents":"",st.indicators!=null?st.indicators.toLocaleString()+" indicators":"",st.agents!=null?st.agents_active+" of "+st.agents+" agents active":""].filter(Boolean);
 return'<article class="ic-card '+e(i.state)+'" aria-label="'+e(i.name)+'"><header><span class="ic-logo">'+e(k.logo)+'</span><div><h3>'+e(i.name)+"</h3><small>"+e(i.kind_name)+(i.push?" · push":"")+"</small></div>"+OX.chip(s[0],s[1])+"</header>"+
  '<p class="ic-st">'+e(i.state_text)+"</p>"+(facts.length?'<p class="ic-facts">'+facts.map(e).join(" · ")+"</p>":"")+
  (caps.can&&caps.can.length&&i.state!=="not_tested"?'<ul class="ic-can">'+caps.can.map(c=>"<li>"+e(c)+"</li>").join("")+"</ul>":"")+
  (caps.version?'<p class="ic-facts">Version '+e(caps.version)+(caps.org?", "+e(caps.org):"")+"</p>":"")+
  (i.cfg.verify_tls===false?'<p class="ic-warn">TLS certificate checks are off for this connector.</p>':"")+
  '<div class="ic-acts">'+(man?'<button class="sm go" data-act="icDo" data-a="test" data-id="'+i.id+'">'+(i.state==="connected"?"Test again":"Test connection")+"</button>":"")+
  (man&&!i.push&&i.state==="connected"?'<button class="sm" data-act="icDo" data-a="sync" data-id="'+i.id+'">Sync now</button>':"")+
  '<button class="sm" data-act="icEvents" data-id="'+i.id+'">Events</button>'+
  (man?'<button class="sm" data-act="icEdit" data-id="'+i.id+'">Settings</button>'+(i.push?'<button class="sm" data-act="icDo" data-a="token" data-id="'+i.id+'">New token</button>':"")+
   (i.enabled?'<button class="sm" data-act="icDo" data-a="disconnect" data-id="'+i.id+'">Disconnect</button>':'<button class="sm" data-act="icDo" data-a="enable" data-id="'+i.id+'"'+(i.state==="revoked"?" disabled":"")+'>Reconnect</button>')+
   '<button class="sm bad" data-act="icRevoke" data-id="'+i.id+'">Revoke credentials</button><button class="sm bad" data-act="icDelete" data-id="'+i.id+'">Remove</button>':"")+'</div><div class="ic-out" id="icOut'+i.id+'" aria-live="polite"></div></article>'}
function icBuiltin(b){const s=ICST[b.state]||["",b.state];return'<article class="ic-card built '+e(b.state)+'"><header><span class="ic-logo">AVT</span><div><h3>'+e(b.name)+"</h3><small>Built in</small></div>"+OX.chip(s[0],s[1])+'</header><p class="ic-st">'+e(b.text)+'</p><p class="ic-facts">'+e(b.what)+'</p><div class="ic-acts"><button class="sm" data-act="icGo" data-v="'+e(b.page)+'">Open</button></div></article>'}
ACT.icGo=d=>navTo(d.v);
ACT.icDo=(d,t)=>{t.disabled=true;const o=$("icOut"+d.id);if(o)o.innerHTML='<div class="nx-loading">'+({test:"Testing the connection...",sync:"Syncing...",token:"Making a new token..."}[d.a]||"Working...")+"</div>";
 api("x/connect","POST",{action:d.a,id:+d.id}).then(r=>{t.disabled=false;if(r.token)icToken(r.item,r.token);if(o)o.innerHTML=r.note?'<p class="'+(r.ok===false?"wn":"ok-t")+'">'+e(r.note)+"</p>":r.new!=null?'<p class="ok-t">'+r.new+" new event"+(r.new===1?"":"s")+".</p>":"";return icLoad(true).then(()=>{const o2=$("icOut"+d.id);if(o2&&o&&o.innerHTML)o2.innerHTML=o.innerHTML})})
 .catch(er=>{t.disabled=false;if(o)o.innerHTML='<div class="nx-err">'+e(er.message)+"</div>"})};
ACT.icRevoke=d=>OX.ask("Revoke the credentials?","AVT deletes the stored password, key or push token of this connector and stops it. To use it again you enter new credentials and test the connection.","Revoke","Cancel").then(y=>{if(y)api("x/connect","POST",{action:"revoke",id:+d.id}).then(()=>{toast("ok","Credentials revoked","Recorded in the audit log.");icLoad(true)}).catch(er=>toast("bad","Not revoked",er.message))});
ACT.icDelete=d=>OX.ask("Remove this connector?","Its settings, stored events and indicators are deleted. Incidents it opened stay.","Remove","Cancel").then(y=>{if(y)api("x/connect","POST",{action:"delete",id:+d.id}).then(()=>{toast("ok","Connector removed","");icLoad(true)}).catch(er=>toast("bad","Not removed",er.message))});

/* ---------- settings form (new or existing) ---------- */
function icForm(kind,item,pre){const k=IC.kinds[kind],cfg=item?item.cfg:(pre?pre.cfg:{});let m=$("icDlg");if(!m){m=document.createElement("div");m.id="icDlg";m.setAttribute("role","dialog");m.setAttribute("aria-modal","true");document.body.appendChild(m)}
 const val=f=>cfg[f.k]!=null?cfg[f.k]:f.default!=null?f.default:"";
 const field=f=>{const id="icf_"+f.k,show=f.show_if?' data-show-if="'+e(f.show_if)+'"':"";
  if(f.type==="checkbox")return'<label class="ck"'+show+'><input type="checkbox" id="'+id+'" data-k="'+f.k+'"'+(val(f)?" checked":"")+"><span>"+e(f.label)+"<small>"+e(f.help)+"</small></span></label>";
  const inp=f.type==="textarea"?'<textarea id="'+id+'" data-k="'+f.k+'" rows="4" spellcheck="false">'+e(val(f))+"</textarea>":f.type==="select"?'<select id="'+id+'" data-k="'+f.k+'">'+f.options.map(o=>'<option value="'+e(o[0])+'"'+(String(val(f))===o[0]?" selected":"")+">"+e(o[1])+"</option>").join("")+"</select>":
   '<input id="'+id+'" data-k="'+f.k+'" type="'+(f.type==="password"?"password":f.type==="number"?"number":"text")+'" autocomplete="off" value="'+(f.secret?"":e(val(f)))+'" placeholder="'+(f.secret&&cfg["has_"+f.k]?"Stored (encrypted). Type to replace it.":"")+'">';
  return'<div'+show+'><label class="fl" for="'+id+'">'+e(f.label)+"</label>"+inp+(f.help&&f.type!=="checkbox"?'<small class="ic-help">'+e(f.help)+"</small>":"")+"</div>"};
 m.innerHTML='<div class="ic-dlg"><header><span class="ic-logo">'+e(k.logo)+"</span><div><h2>"+(item?"Settings: "+e(item.name):"Connect "+e(k.name))+"</h2><p>"+e(k.what)+'</p></div></header><form id="icF"><label class="fl" for="icf__name">Name in AVT</label><input id="icf__name" value="'+e(item?item.name:pre?pre.name:k.name)+'">'+k.fields.map(field).join("")+
  '<p class="ic-help">Saving does not connect anything yet. Run the connection test next; only a passing test makes it Connected.</p><div class="row"><button type="submit" class="go">'+(item?"Save":"Save and continue")+'</button><button type="button" data-act="icClose">Cancel</button></div><div id="icFOut" aria-live="polite"></div></form></div>';
 m.classList.add("on");const sync=()=>m.querySelectorAll("[data-show-if]").forEach(n=>{const [a,b]=n.dataset.showIf.split("=");const s=$("icf_"+a);n.hidden=!!s&&!b.split("|").includes(s.value)});sync();m.querySelectorAll("select").forEach(s=>s.addEventListener("change",sync));
 $("icF").onsubmit=ev=>{ev.preventDefault();const c={};m.querySelectorAll("[data-k]").forEach(n=>{if(n.closest("[hidden]"))return;const f=k.fields.find(x=>x.k===n.dataset.k);if(f.secret&&!n.value)return;c[n.dataset.k]=n.type==="checkbox"?n.checked:n.value});
  api("x/connect","POST",item?{action:"update",id:item.id,name:$("icf__name").value,cfg:c}:{action:"create",kind,name:$("icf__name").value,cfg:c}).then(r=>{m.classList.remove("on");icLoad(true);if(r.token)icToken(r.item,r.token);else toast("ok",item?"Saved":"Added","Now run the connection test.")})
  .catch(er=>{$("icFOut").innerHTML='<div class="nx-err">'+e(er.message)+"</div>"})};
 setTimeout(()=>{const f=m.querySelector("#icf__name");if(f)f.focus()},40)}
ACT.icNew=d=>icForm(d.k,null);
ACT.icEdit=d=>{const i=IC.items.find(x=>x.id===+d.id);if(i)icForm(i.kind,i)};
ACT.icClose=()=>{const m=$("icDlg");if(m)m.classList.remove("on")};
document.addEventListener("keydown",ev=>{if(ev.key==="Escape"){const m=$("icDlg");if(m&&m.classList.contains("on"))m.classList.remove("on")}});
/* the push token is shown once */
function icToken(item,tok){let m=$("icDlg");if(!m){m=document.createElement("div");m.id="icDlg";m.setAttribute("role","dialog");document.body.appendChild(m)}
 const url=location.origin+item.push_path,ex=item.kind==="suricata"?'{"events":[ one or more EVE JSON objects ]}':'{"events":[{"severity":"high","title":"...","src_ip":"...","dst_ip":"..."}]}';
 m.innerHTML='<div class="ic-dlg"><header><span class="ic-logo">KEY</span><div><h2>Push token for '+e(item.name)+'</h2><p>Copy it now. AVT stores only a hash, so it cannot show it again. A new token replaces this one.</p></div></header>'+
  '<label class="fl" for="icTok">Token</label><div class="row" style="margin-top:0"><input id="icTok" readonly value="'+e(tok)+'" style="flex:1"><button class="sm" data-act="icCopy">Copy</button></div>'+
  '<label class="fl">Send events to</label><code class="ic-code">POST '+e(url)+'\nAuthorization: Bearer &lt;token&gt;\nContent-Type: application/json\n\n'+e(ex)+'</code><div class="row"><button class="go" data-act="icClose">Done</button></div></div>';m.classList.add("on")}
ACT.icCopy=()=>{const i=$("icTok");i.select();(navigator.clipboard?navigator.clipboard.writeText(i.value):Promise.reject()).then(()=>toast("ok","Copied","")).catch(()=>{try{document.execCommand("copy");toast("ok","Copied","")}catch(x){}})};
/* events viewer */
ACT.icEvents=d=>{let m=$("icDlg");if(!m){m=document.createElement("div");m.id="icDlg";m.setAttribute("role","dialog");document.body.appendChild(m)}m.innerHTML='<div class="ic-dlg wide"><div class="nx-loading">Loading events...</div></div>';m.classList.add("on");
 api("x/connect/"+d.id+"/events?limit=80").then(r=>{const i=r.item;m.innerHTML='<div class="ic-dlg wide"><header><span class="ic-logo">'+e(IC.kinds[i.kind].logo)+"</span><div><h2>"+e(i.name)+": latest events</h2><p>Normalised from the original format. Text from other systems is shown as text, never as markup.</p></div></header>"+
  (r.events.length?'<div class="scroll ic-tbl"><table><thead><tr><th>Time</th><th>Type</th><th>Severity</th><th>From</th><th>To</th><th>What</th><th>Incident</th></tr></thead><tbody>'+r.events.map(v=>"<tr><td>"+e(hms(v.ts))+"</td><td>"+e(v.kind)+"</td><td>"+e(v.sev)+"</td><td>"+e(v.src_ip||v.host||"")+(v.src_port?":"+v.src_port:"")+"</td><td>"+e(v.dst_ip||v.domain||"")+(v.dst_port?":"+v.dst_port:"")+"</td><td>"+e(v.sig)+(v.msg&&v.msg!==v.sig?'<small class="mu"> '+e(v.msg)+"</small>":"")+"</td><td>"+(v.incident?'<button class="lnk2" data-act="icInc">#'+v.incident+"</button>":"")+"</td></tr>").join("")+"</tbody></table></div>":'<p class="mu">No events yet.</p>')+
  (r.iocs.length?'<h3 class="scx-sub">Indicators</h3><div class="scroll ic-tbl"><table><thead><tr><th>Type</th><th>Value</th><th>MISP event</th></tr></thead><tbody>'+r.iocs.map(v=>"<tr><td>"+e(v.type)+"</td><td>"+e(v.value)+"</td><td>#"+e(v.event)+" "+e(v.info)+"</td></tr>").join("")+"</tbody></table></div>":"")+
  '<div class="row"><button class="go" data-act="icClose">Close</button></div></div>'}).catch(er=>{m.innerHTML='<div class="ic-dlg"><div class="nx-err">'+e(er.message)+'</div><div class="row"><button data-act="icClose">Close</button></div></div>'})};
ACT.icInc=()=>{ACT.icClose();navTo("inc")};
