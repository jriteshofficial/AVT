/* AVT phone page: pair with a one-time code, then see serious incidents and approve or reject waiting work orders.
   The phone keeps only an HttpOnly cookie that scripts cannot read. It cannot start any action on its own. */
(function(){const $=id=>document.getElementById(id),app=$("app");
const esc=s=>String(s==null?"":s).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const ago=t=>{const s=Math.max(0,Date.now()/1000-t);return s<90?Math.round(s)+"s ago":s<5400?Math.round(s/60)+" min ago":Math.round(s/3600)+" h ago"};
function api(p,body){return fetch(p,{method:body?"POST":"GET",credentials:"same-origin",headers:Object.assign({"X-AVT-Phone":"1"},body?{"Content-Type":"application/json"}:{}),body:body?JSON.stringify(body):undefined})
 .then(r=>r.json().then(j=>{if(!r.ok)throw new Error(j.error||("HTTP "+r.status));return j}))}
function pair(msg){app.innerHTML='<div class="card"><b>Pair this phone</b><p class="mu">In AVT on your computer open Settings, Phone, and press <i>Pair a phone</i>. Type the 8-character code here.</p>'+
 '<form id="pf"><input id="code" maxlength="9" autocomplete="one-time-code" aria-label="Pairing code" placeholder="CODE"><input id="nm" class="name" maxlength="40" aria-label="Name for this phone" placeholder="Name for this phone (e.g. My phone)"><p class="err" id="pe">'+esc(msg||"")+'</p><div class="row"><button class="ok"><em>Pair</em></button></div></form></div>';
 $("pf").onsubmit=ev=>{ev.preventDefault();$("pe").textContent="";api("/api/m/pair",{code:$("code").value,name:$("nm").value}).then(load).catch(e=>$("pe").textContent=e.message)}}
let busy=false;
function load(){if(busy)return;api("/api/m/feed").then(draw).catch(e=>/not paired|pairing|header/i.test(e.message)?pair():app.innerHTML='<div class="card"><b>Cannot reach AVT</b><p class="mu">'+esc(e.message)+'</p></div>')}
function draw(d){$("who").textContent=d.device+" · "+d.user;
 let h='<div class="mood '+esc(d.mood)+'"><i></i><div><b>'+esc(d.label||d.mood)+'</b><small class="mu">Updated '+new Date(d.now*1000).toLocaleTimeString()+'</small></div></div>';
 h+='<h2>Waiting for your decision ('+d.orders.length+')</h2>';
 if(!d.can_approve)h+='<p class="mu">This phone\'s account may see alerts but not approve work orders.</p>';
 else if(!d.orders.length)h+='<p class="mu">Nothing waits for approval.</p>';
 d.orders.forEach(o=>{h+='<div class="card" data-o="'+esc(o.id)+'"><b>#'+esc(o.id)+' '+esc(o.title)+'</b><small>'+esc(o.team)+' · '+ago(o.ts)+'</small><ol>'+o.steps.map((s,k)=>'<li>'+esc(s.text)+(s.choices?'<select data-k="'+k+'" aria-label="Choice for step '+(k+1)+'">'+s.choices.map(c=>'<option>'+esc(c)+'</option>').join("")+'</select>':"")+'</li>').join("")+
  '</ol><div class="row"><button class="no" data-no="'+esc(o.oid)+'">Reject</button><button class="ok" data-ok="'+esc(o.oid)+'"><span class="fill"></span><em>Hold to approve</em></button></div><p class="err"></p></div>'});
 h+='<h2>Serious incidents ('+d.incidents.length+')</h2>'+(d.incidents.length?d.incidents.map(i=>'<div class="card"><span class="sev '+esc(i.sev)+'">'+esc(i.sev)+'</span><b>#'+i.id+' '+esc(i.title)+'</b><small>'+esc(i.asset||"")+' · '+esc(i.status)+' · '+ago(i.ts)+'</small></div>').join(""):'<p class="mu">No open critical or high incidents.</p>');
 h+='<footer><button id="forget">Unpair this phone</button></footer>';app.innerHTML=h;
 $("forget").onclick=()=>{if(confirm("Unpair this phone? You will need a new code to pair it again."))api("/api/m/forget",{}).then(()=>pair())};
 app.querySelectorAll("[data-no]").forEach(b=>b.onclick=()=>decide(b,b.dataset.no,false));
 app.querySelectorAll("[data-ok]").forEach(b=>{let t=null;const go=ev=>{ev.preventDefault();busy=true;b.classList.add("hold");t=setTimeout(()=>{b.classList.remove("hold");decide(b,b.dataset.ok,true)},1200)},
  stop=()=>{if(t){clearTimeout(t);t=null;b.classList.remove("hold");busy=false}};
  b.addEventListener("pointerdown",go);["pointerup","pointerleave","pointercancel"].forEach(k=>b.addEventListener(k,stop));
  b.addEventListener("keydown",ev=>{if(ev.key==="Enter"||ev.key===" ")go(ev)});b.addEventListener("keyup",stop)})}
function decide(b,oid,ok){const card=b.closest(".card"),pick={};card.querySelectorAll("select[data-k]").forEach(s=>pick[s.dataset.k]=s.value);busy=true;
 card.querySelectorAll("button").forEach(x=>x.disabled=true);
 api("/api/m/decide",{id:oid,ok:ok,pick:pick}).then(r=>{card.innerHTML='<b class="done">'+(ok?"Approved":"Rejected")+'</b><p class="mu">'+esc(r.say||"")+'</p>';busy=false;setTimeout(load,2500)})
  .catch(e=>{card.querySelector(".err").textContent=e.message;card.querySelectorAll("button").forEach(x=>x.disabled=false);busy=false})}
load();setInterval(load,15000);document.addEventListener("visibilitychange",()=>{if(!document.hidden)load()})})();
