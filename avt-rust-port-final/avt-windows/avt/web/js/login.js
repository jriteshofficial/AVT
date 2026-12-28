const $=id=>document.getElementById(id);let TICKET="",TOKEN="",TKIND="",ST={};
function say(t,ok){const m=$("msg");m.textContent=t;m.className="msg on "+(ok?"ok":"err")}
function hush(){$("msg").className="msg"}
function view(v){document.querySelectorAll("form[data-view]").forEach(f=>f.hidden=f.dataset.view!==v);const f=document.querySelector('form[data-view="'+v+'"] input');if(f)setTimeout(()=>{const a=document.activeElement;if(!(a&&a.matches("input,select,textarea")&&a.closest('form[data-view="'+v+'"]')))f.focus()},30)}   /* never pull focus away from a field the person is already typing in (5.1) */
async function post(p,b){const r=await fetch("/api/auth/"+p,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(b),credentials:"same-origin"});let j={};try{j=await r.json()}catch(e){}if(!r.ok||j.error)throw new Error(j.error||("Request failed ("+r.status+")"));return j}
function busy(form,on){const b=form.querySelector("button[type=submit]");if(b)b.disabled=on}
function handle(id,fn){$(id).addEventListener("submit",async ev=>{ev.preventDefault();hush();const f=ev.currentTarget;busy(f,true);try{await fn()}catch(e){say(e.message)}finally{busy(f,false)}})}
let MOVED=false;document.querySelectorAll("[data-go]").forEach(b=>b.addEventListener("click",()=>{MOVED=true;hush();view(b.dataset.go)}));
handle("f-login",async()=>{const r=await post("login",{login:$("l_login").value.trim(),password:$("l_pw").value});if(r.mfa){TICKET=r.ticket;view("mfa");return}location.href="/"});
let RC=false;$("useRc").addEventListener("click",()=>{RC=!RC;$("mCodeBox").hidden=RC;$("mRcBox").hidden=!RC;$("useRc").textContent=RC?"Use the code from my app":"Use a recovery code instead";(RC?$("m_rc"):$("m_code")).focus()});
handle("f-mfa",async()=>{const r=await post("mfa_login",RC?{ticket:TICKET,recovery_code:$("m_rc").value.trim()}:{ticket:TICKET,code:$("m_code").value.trim()});
 if(r.recovery_left!==undefined){say("Signed in with a recovery code. "+r.recovery_left+" left. Make new ones under My account.",true);setTimeout(()=>location.href="/",2200);return}location.href="/"});
handle("f-register",async()=>{if($("r_pw").value!==$("r_pw2").value)throw new Error("The two passwords are not the same.");if(!$("r_terms").checked)throw new Error("Please accept the terms of use.");
 const r=await post("register",{name:$("r_name").value,username:$("r_user").value.trim(),email:$("r_email").value.trim(),org:$("r_org").value,requested_role:$("r_role").value,password:$("r_pw").value,confirm:$("r_pw2").value,terms:true});
 view("login");say(r.message,true)});
handle("f-forgot",async()=>{const r=await post("forgot",{email:$("fg_email").value.trim()});view("login");say(r.message,true)});
handle("f-resend",async()=>{const r=await post("resend",{email:$("rs_email").value.trim()});view("login");say(r.message,true)});
handle("f-reset",async()=>{if($("n_pw").value!==$("n_pw2").value)throw new Error("The two passwords are not the same.");const r=await post(TKIND,{token:TOKEN,password:$("n_pw").value,confirm:$("n_pw2").value});history.replaceState(null,"","/login");view("login");say(r.message,true)});
handle("f-setup",async()=>{if($("s_pw").value!==$("s_pw2").value)throw new Error("The two passwords are not the same.");const r=await post("setup",{code:$("s_code").value,name:$("s_name").value,username:$("s_user").value.trim(),email:$("s_email").value.trim(),password:$("s_pw").value});await refresh();view("login");$("l_login").value=$("s_email").value.trim();say(r.message,true)});
window.addEventListener("hashchange",()=>{if(/^#(owner|verify|reset|invite|recover|setup)=/.test(location.hash))location.reload()});
async function refresh(){try{ST=await (await fetch("/api/auth/status",{credentials:"same-origin"})).json()}catch(e){ST={}}
 $("r_role").innerHTML=Object.entries(ST.requestable||{}).map(([k,v])=>'<option value="'+k+'"'+(k==="viewer"?" selected":"")+">"+v+"</option>").join("");
 $("toReg").hidden=!ST.registration_open;$("noAcc").hidden=ST.login_required!==false;
 $("mailNote").textContent=ST.mail==="outbox"?"E-mail is not configured on this AVT server yet: messages are saved in the outbox folder on the AVT computer, where an administrator can open them.":ST.mail?"Messages are sent by e-mail.":""}
(async()=>{await refresh();
 const h=new URLSearchParams(location.hash.slice(1));
 if(h.get("owner")||h.get("verify")){
  history.replaceState(null,"","/login");view("login");
  try{const r=await post("verify",{token:h.get("owner")||h.get("verify"),owner:!!h.get("owner")});say(r.message,true)}
  catch(e){say(e.message)}
  if(ST.signed_in){const a=document.createElement("a");a.href="/";a.textContent=" Return to AVT";$("msg").append(a)}
  return
 }
 if(ST.signed_in){location.href="/";return}
 for(const k of ["reset","invite","recover"])if(h.get(k)){TOKEN=h.get(k);TKIND=k;if(k==="recover"){$("pwTitle").textContent="Recover the Super Administrator";$("pwLead").textContent="This link came from the AVT computer. Choose a new password; two-step sign-in is reset and set up again at the next sign-in. Every administrator was told by e-mail.";$("pwBtn").textContent="Recover the account"}if(k==="invite"){$("pwTitle").textContent="Accept your invitation";$("pwLead").textContent="Choose the password for your new account.";$("pwBtn").textContent="Create my password"}view("reset");return}
 if(h.get("setup")){$("s_code").value=h.get("setup");history.replaceState(null,"","/login")}
 if(!MOVED)view(ST.setup_needed?"setup":"login")})();     /* a slow status answer must not pull the person away from a form they already opened */
