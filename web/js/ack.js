(function(){var app=document.getElementById("app");
function qs(k){var m=new RegExp("[?&]"+k+"=([^&]+)").exec(location.search);return m?decodeURIComponent(m[1]):""}
var token=qs("t");
function esc(s){return String(s==null?"":s).replace(/[&<>"']/g,function(c){return{"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]})}
function api(path,body){return fetch(path,{method:body?"POST":"GET",headers:body?{"Content-Type":"application/json"}:{},body:body?JSON.stringify(body):undefined}).then(function(r){return r.json().then(function(j){if(!r.ok)throw new Error(j.error||("HTTP "+r.status));return j})})}
function load(){if(!token){return fail("This link is missing its code. Open the full link from your message.")}
 api("/api/oncall/brief?t="+encodeURIComponent(token)).then(draw).catch(function(e){fail(e.message)})}
function fail(m){app.innerHTML='<div class="card"><h1>Can’t open this alert</h1><p class="msg err">'+esc(m)+'</p><p class="note">If it was already handled, no action is needed.</p></div>'}
function draw(d){if(d.state&&d.state!=="pending"&&d.state!=="running"){return done("ok","Already handled","This alert is "+esc(d.state.replace("_"," "))+". Nothing more to do.")}
 app.innerHTML='<div class="card"><span class="sev '+esc(d.sev)+'">'+esc(d.sev)+'</span><h1>'+esc(d.title)+'</h1><p class="brief">'+esc(d.briefing)+'</p><p class="meta">Incident #'+esc(d.incident)+(d.asset?" · "+esc(d.asset):"")+'</p></div>'+
  '<div class="card"><div class="btns"><button class="ack" data-a="acknowledge">Acknowledge — I’ll take it</button><button class="esc" data-a="escalate">Escalate to the next person</button><button class="fp" data-a="false_positive">Mark as false positive</button></div><p class="note">Acknowledging assigns this incident to you. To isolate a device or block an address, open AVT and approve it there — this page never runs those actions.</p><p class="err" id="e"></p></div>';
 Array.prototype.forEach.call(app.querySelectorAll("button[data-a]"),function(b){b.onclick=function(){act(b.getAttribute("data-a"))}})}
function act(a){Array.prototype.forEach.call(app.querySelectorAll("button"),function(b){b.disabled=true});var e=document.getElementById("e");if(e)e.textContent="";
 api("/api/oncall/act",{token:token,action:a,who:""}).then(function(r){var warn=a==="false_positive"||a==="escalate";done(warn?"warn":"ok",a==="acknowledge"?"Acknowledged":a==="escalate"?"Escalated":"Flagged",r.say||"")}).catch(function(err){if(e)e.textContent=err.message;Array.prototype.forEach.call(app.querySelectorAll("button"),function(b){b.disabled=false})})}
function done(kind,title,msg){app.innerHTML='<div class="card done '+(kind==="warn"?"warn":"")+'"><div class="ic">'+(kind==="warn"?"⚑":"✓")+'</div><h1>'+esc(title)+'</h1><p class="msg">'+esc(msg)+'</p></div>'}
load()})();
