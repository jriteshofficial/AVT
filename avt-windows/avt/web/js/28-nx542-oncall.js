/* ================= AVT 5.4.2: unattended-alert escalation, Maya voice call, and the demo phone simulator =================
   The dashboard sends a quiet heartbeat so AVT knows an analyst is watching. When a High/Critical alert goes unattended,
   the backend walks the escalation ladder (Telegram, then a Maya voice call, then the next person). In demo mode a
   virtual phone pops up on screen: it shows the message, rings, speaks Maya's briefing, and its keypad drives the real
   escalation (acknowledge / escalate / false positive) — it never runs containment. Settings live under Security. */
(function(){
/* ---- presence heartbeat: tells AVT a responder is at the dashboard ---- */
function beat(){if(document.hidden)return;try{api("x/oncall/beat","POST",{}).catch(()=>{})}catch(x){}}
setTimeout(beat,3000);setInterval(beat,45000);document.addEventListener("visibilitychange",()=>{if(!document.hidden)beat()});

/* ---- demo simulator: an on-screen phone that rings when a critical alert is unattended ---- */
let SIM={shown:0,ring:null,poll:0};
function simPoll(){api("x/oncall/sim").then(d=>{if(d.active&&d.id!==SIM.shown)simShow(d)}).catch(()=>{})}
setTimeout(()=>{simPoll();SIM.poll=setInterval(simPoll,6000)},6000);
function simShow(d){SIM.shown=d.id;let m=$("simPhone");if(!m){m=document.createElement("div");m.id="simPhone";document.body.appendChild(m)}
 m.className="sim-wrap";m.innerHTML='<div class="sim-dim" data-act="simClose"></div><div class="sim-phone" role="dialog" aria-label="Incoming on-call alert (demo)">'+
  '<div class="sim-note">Demo on-call phone — drives the real escalation</div>'+
  '<div class="sim-screen"><div class="sim-sms"><div class="sim-app">AVT on-call · now</div><p>'+e(d.briefing)+'</p><span class="sim-link">tap a key below to respond</span></div>'+
   '<div class="sim-call" id="simCall"><div class="sim-av" aria-hidden="true"></div><b>Maya AI SOC</b><span>incoming call…</span>'+
   '<div class="sim-keys">'+[["1","Acknowledge","acknowledge","k1"],["2","Escalate","escalate","k2"],["3","Repeat","repeat","k3"],["9","False positive","false_positive","k9"]].map(k=>'<button class="sim-k '+k[3]+'" data-act="simKey" data-k="'+k[2]+'" aria-label="'+k[1]+'"><b>'+k[0]+'</b><small>'+k[1]+'</small></button>').join("")+"</div>"+
   '<button class="sim-end" data-act="simClose">Dismiss</button><p class="sim-said" id="simSaid" aria-live="polite"></p></div></div></div>';
 SIM.token=d.token;SIM.lastBrief=d.briefing;simRing();simSpeak("Incoming AVT alert. "+d.briefing)}
function simRing(){const el=$("simCall");if(!el)return;el.classList.add("ringing");if(!OX.reduced()){SIM.ring&&clearInterval(SIM.ring);let n=0;SIM.ring=setInterval(()=>{el.classList.toggle("buzz");if(++n>8){clearInterval(SIM.ring);el.classList.remove("buzz")}},700)}}
function simSpeak(t){try{if(!window.speechSynthesis)return;speechSynthesis.cancel();const u=new SpeechSynthesisUtterance(t);u.rate=1;u.pitch=1;speechSynthesis.speak(u)}catch(x){}}
ACT.simKey=d=>{const said=$("simSaid");if(d.k==="repeat"){simSpeak(SIM.lastBrief||"Repeating the alert.");return}
 said&&(said.textContent="Sending…");api("oncall/act","POST",{token:SIM.token,action:d.k}).then(r=>{simDone(d.k,r.say)}).catch(er=>{if(said)said.textContent=er.message})};
function simDone(action,say){SIM.ring&&clearInterval(SIM.ring);simSpeak(say||"Done.");const c=$("simCall");if(c)c.classList.remove("ringing","buzz");
 const said=$("simSaid");if(said)said.innerHTML='<b class="sim-ok">'+e(action==="acknowledge"?"Acknowledged":action==="escalate"?"Escalated":"Flagged")+"</b> "+e(say||"");
 toast(action==="acknowledge"?"ok":"medium","On-call: "+action.replace("_"," "),say||"");setTimeout(ACT.simClose,3500)}
ACT.simClose=()=>{const m=$("simPhone");if(m)m.remove();SIM.ring&&clearInterval(SIM.ring);try{speechSynthesis.cancel()}catch(x){}SIM.shown=0};
/* a global SSE nudge: refresh the simulator the moment an escalation opens */
if(typeof LIVE!=="undefined"&&LIVE.on)LIVE.on("incident",()=>setTimeout(simPoll,1500));

/* ---- settings panel (Security) ---- */
(function(){if(typeof scxBuild!=="function")return;const _b=scxBuild;scxBuild=function(){const first=!SCX_BUILT;const r=_b.apply(this,arguments);if(!first)return r;
 const sec=document.querySelector("#scx-sec .scx-grid")||document.querySelector("#scx-security .scx-grid")||document.querySelector("#scx-net .scx-grid");
 if(sec&&!$("scxOncall"))sec.insertAdjacentHTML("beforeend",'<div class="p" id="scxOncall"><h2>On-call escalation <small>unattended critical alerts → phone</small></h2><div id="scxOncallB"></div></div>');
 return r}})();
(function(){const _o=typeof ACT.scxOpen==="function"?ACT.scxOpen:null;if(_o)ACT.scxOpen=d=>{const r=_o(d);setTimeout(ocLoad,120);return r}})();
function ocLoad(){const b=$("scxOncallB");if(!b)return;api("x/oncall").then(d=>{OC=d;ocDraw()}).catch(er=>NX.error(b,er))}
let OC=null;
function ocDraw(){const b=$("scxOncallB");if(!b)return;const c=OC.config,man=can("settings.manage"),TST={connected:["ok","Connected"],failed:["bad","Failed"],not_tested:["warn","Not tested"]};
 const tg=TST[c.telegram.state]||["warn",c.telegram.state],tw=TST[c.twilio.state]||["warn",c.twilio.state];
 b.innerHTML='<p class="mu oc-lead">When a '+e(c.min_sev)+'-or-worse incident opens and nobody is watching the dashboard, AVT messages the on-call person, then calls them as Maya. They can acknowledge, escalate or flag a false positive. Containment is never run from the phone.</p>'+
  '<div class="oc-now">'+ (OC.attended?'<span class="chip ok">'+OC.watching.length+' watching now</span>':'<span class="chip warn">nobody watching</span>')+(OC.active.length?'<span class="chip bad">'+OC.active.length+' escalating</span>':'')+"</div>"+
  (man?'<label class="ck oc-on"><input type="checkbox" id="ocOn"'+(c.on?" checked":"")+'> Turn on on-call escalation</label>'+
   '<div class="oc-grid"><label class="fl">Alert severity<select id="ocSev">'+["critical","high","medium"].map(s=>'<option value="'+s+'"'+(c.min_sev===s?" selected":"")+">"+s+" or worse</option>").join("")+'</select></label>'+
   '<label class="fl">Wait before escalating<input id="ocTo" type="number" min="30" max="3600" value="'+c.timeout+'"> sec</label>'+
   '<label class="fl">Gap between steps<input id="ocStep" type="number" min="30" max="3600" value="'+c.step_delay+'"> sec</label>'+
   '<label class="fl">Quiet from<input id="ocQs" type="time" value="'+e(c.quiet_start||"")+'"></label>'+
   '<label class="fl">Quiet to<input id="ocQe" type="time" value="'+e(c.quiet_end||"")+'"></label>'+
   '<label class="ck"><input type="checkbox" id="ocQc"'+(c.quiet_critical_only?" checked":"")+'> Still send critical in quiet hours</label></div>'+
   '<h3>On-call people <small class="mu">tier 1 is tried first</small></h3><div id="ocPeople"></div><button class="sm" data-act="ocAdd">Add a person</button>'+
   '<h3>Telegram <span class="chip '+tg[0]+'">'+tg[1]+'</span></h3><p class="mu">Create a bot with @BotFather, paste its token, and put each person’s numeric chat ID in their row. The token is sealed on the server.</p>'+
   '<label class="fl">Bot token<input id="ocTgTok" type="password" autocomplete="off" placeholder="'+(c.telegram.token?"Saved — type to replace":"123456:ABC-…")+'"></label>'+(c.telegram.error?'<p class="bd">'+e(c.telegram.error)+"</p>":"")+
   '<h3>Voice call (Twilio) <span class="chip '+tw[0]+'">'+tw[1]+'</span></h3><p class="mu">Optional. Needs a Twilio account and a public address AVT can be reached at, so Twilio can fetch Maya’s script and send the keypad reply back. Without it, Telegram still works.</p>'+
   '<div class="oc-grid"><label class="fl">Account SID<input id="ocTwSid" placeholder="'+(c.twilio.sid?"Saved":"ACxxxx")+'"></label><label class="fl">Auth token<input id="ocTwTok" type="password" autocomplete="off" placeholder="'+(c.twilio.token?"Saved":"")+'"></label>'+
   '<label class="fl">Twilio number<input id="ocTwFrom" value="'+e(c.twilio.from_||"")+'" placeholder="+1…"></label><label class="fl">AVT public address<input id="ocTwUrl" value="'+e(c.twilio.public_url||"")+'" placeholder="https://avt.example.com"></label></div>'+
   '<div class="row oc-save"><button class="go" data-act="ocSave">Save</button><button class="sm" data-act="ocTgTest">Send a Telegram test</button>'+(OC && OC.config && OC.config._demo?'<button class="sm" data-act="ocSimDemo">Preview the demo phone</button>':"")+"</div>"
   :'<p class="mu">Only an administrator can change on-call settings.</p>')+
  (OC.escalations.length?'<h3>Recent escalations</h3><ol class="oc-hist">'+OC.escalations.slice(0,6).map(x=>'<li><span class="oc-st '+e(x.state)+'">'+e(x.state)+'</span><b>#'+x.incident_id+" "+e(x.title)+'</b><small>'+e(x.sev)+" · "+(x.acked_by?("by "+e(x.acked_by)+" ("+e(x.acked_via)+")"):NX.ago(x.started))+"</small></li>").join("")+"</ol>":"");
 ocPeople()}
function ocPeople(){const w=$("ocPeople");if(!w)return;const ppl=(OC.config.contacts||[]);if(!ppl.length)OC.config.contacts=[{name:"",tier:1,telegram:"",phone:""}];
 w.innerHTML=(OC.config.contacts).map((p,i)=>'<div class="oc-p" data-i="'+i+'"><input class="ocn" placeholder="Name" value="'+e(p.name||"")+'"><select class="oct" aria-label="Tier">'+[1,2,3,4].map(t=>'<option value="'+t+'"'+(+p.tier===t?" selected":"")+">tier "+t+"</option>").join("")+'</select><input class="ocg" placeholder="Telegram chat ID" value="'+e(p.telegram||"")+'"><input class="ocph" placeholder="Phone +1…" value="'+e(p.phone||"")+'"><button class="sm" data-act="ocDel" data-i="'+i+'" aria-label="Remove">✕</button></div>').join("")}
function ocCollect(){const ppl=[...document.querySelectorAll("#ocPeople .oc-p")].map(r=>({name:r.querySelector(".ocn").value,tier:+r.querySelector(".oct").value,telegram:r.querySelector(".ocg").value,phone:r.querySelector(".ocph").value})).filter(p=>p.name.trim());
 const b={on:$("ocOn").checked,min_sev:$("ocSev").value,timeout:+$("ocTo").value,step_delay:+$("ocStep").value,quiet_start:$("ocQs").value,quiet_end:$("ocQe").value,quiet_critical_only:$("ocQc").checked,contacts:ppl,
  telegram:{},twilio:{sid:$("ocTwSid").value,from_:$("ocTwFrom").value,public_url:$("ocTwUrl").value}};
 if($("ocTgTok").value)b.telegram.token=$("ocTgTok").value;if($("ocTwTok").value)b.twilio.token=$("ocTwTok").value;return b}
ACT.ocAdd=()=>{OC.config.contacts=[...document.querySelectorAll("#ocPeople .oc-p")].map(r=>({name:r.querySelector(".ocn").value,tier:+r.querySelector(".oct").value,telegram:r.querySelector(".ocg").value,phone:r.querySelector(".ocph").value}));OC.config.contacts.push({name:"",tier:OC.config.contacts.length?2:1,telegram:"",phone:""});ocPeople()};
ACT.ocDel=d=>{OC.config.contacts=[...document.querySelectorAll("#ocPeople .oc-p")].map(r=>({name:r.querySelector(".ocn").value,tier:+r.querySelector(".oct").value,telegram:r.querySelector(".ocg").value,phone:r.querySelector(".ocph").value}));OC.config.contacts.splice(+d.i,1);ocPeople()};
ACT.ocSave=()=>api("x/oncall/save","POST",ocCollect()).then(d=>{OC.config=d;toast("ok","On-call saved","");ocLoad()}).catch(er=>toast("high","Not saved",er.message));
ACT.ocTgTest=()=>{const b=ocCollect();api("x/oncall/save","POST",b).then(()=>api("x/oncall/telegram_test","POST",{})).then(d=>{toast(d.telegram.state==="connected"?"ok":"high",d.telegram.state==="connected"?"Telegram reached":"Telegram failed",d.telegram.error||"Check the chat.");ocLoad()}).catch(er=>toast("high","Test failed",er.message))};
ACT.ocSimDemo=()=>api("x/oncall/sim_trigger","POST",{scenario:"ransom"}).then(()=>{toast("medium","Demo alert fired","The on-call phone will ring in a moment.");setTimeout(simPoll,1500)}).catch(er=>toast("high","Could not start",er.message));
})();
