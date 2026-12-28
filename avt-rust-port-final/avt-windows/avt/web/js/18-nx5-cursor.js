/* ================= AVT 5.0: reactive cursor =================
   States: default (ring and dot), interactive (wide ring), scan (target brackets on map nodes), ai (pulse ring on Maya),
   danger (sharp warning reticle on isolate / block / delete), text (thin beam on fields).
   Off by default (5.0.1): the system pointer is used unless a person turns this on in Settings.
   Only for a fine pointer (mouse, trackpad). Off on touch screens, with the system's reduced-motion setting, in calm mode,
   with the per-user "reduce motion" preference, or when the user switches it off. The page never depends on it. */
(function(){
 const fine=matchMedia("(pointer: fine)"),root=document.documentElement;
 let el=null,on=false,x=-100,y=-100,rx=-100,ry=-100,raf=0,state="default",shown=false,lerp=.28;
 const DANGER=/\b(isolate|quarantine|block|estop|emergency|delete|remove|revoke|kill|wipe|reset|disconnect|forget|stop)\b/i;
 function make(){el=document.createElement("div");el.id="oxc";el.setAttribute("aria-hidden","true");
  el.innerHTML='<div class="oxc-ring"><i class="b1"></i><i class="b2"></i><i class="b3"></i><i class="b4"></i></div><div class="oxc-dot"></div><div class="oxc-beam"></div><div class="oxc-tag"></div>';document.body.appendChild(el)}
 function classify(t){if(!t||!t.closest)return"default";
  const tagged=t.closest("[data-cursor]");if(tagged)return tagged.dataset.cursor;
  if(t.closest("#copQ,#avq,#q,#ccq,.ox-maya"))return"ai";                 /* prompts to Maya */
  if(t.closest('input:not([type=checkbox]):not([type=radio]):not([type=range]):not([type=color]):not([type=file]):not([type=button]):not([type=submit]),textarea,[contenteditable="true"]'))return"text";
  const act=t.closest("button,a,[role=button],[data-act]");
  if(act){const a=(act.dataset&&act.dataset.act)||"",txt=(act.getAttribute("aria-label")||act.textContent||"").slice(0,60);
   if(act.classList.contains("bad")||act.classList.contains("dn")||act.classList.contains("danger")||DANGER.test(a.replace(/([A-Z])/g," $1"))||DANGER.test(txt))return"danger"}
  if(t.closest("#cop,#avb,#v-ask,#oxAvatarDock,.ox-maya,[data-act^=cop],[data-act*=maya],[data-act*=Maya]"))return"ai";
  if(t.closest(".dot,#topoC svg g,#opsMap circle,.oxn,.oxr-blip,.oxt-scan"))return"scan";
  if(act||t.closest("select,label,summary,[role=tab],[role=option],input[type=checkbox],input[type=radio],input[type=range],input[type=file],.lnk"))return"interactive";
  return"default"}
 function set(s){if(s===state)return;state=s;el.dataset.s=s}
 function loop(){rx+=(x-rx)*lerp;ry+=(y-ry)*lerp;
  el.firstChild.style.transform="translate3d("+rx+"px,"+ry+"px,0)";el.children[1].style.transform=el.children[2].style.transform="translate3d("+x+"px,"+y+"px,0)";
  raf=Math.abs(x-rx)+Math.abs(y-ry)>.1?requestAnimationFrame(loop):0}
 function kick(){if(!raf)raf=requestAnimationFrame(loop)}
 function move(ev){if(ev.pointerType&&ev.pointerType!=="mouse"&&ev.pointerType!=="pen"){hide();return}x=ev.clientX;y=ev.clientY;if(!shown){shown=true;rx=x;ry=y;el.classList.add("on")}set(classify(ev.target));kick()}
 function hide(){shown=false;if(el)el.classList.remove("on")}
 function down(){if(el)el.classList.add("press")}function up(){if(el)el.classList.remove("press")}
 function enable(){if(on)return;on=true;if(!el)make();root.classList.add("oxc-on");addEventListener("pointermove",move,{passive:true});addEventListener("pointerdown",down,{passive:true});addEventListener("pointerup",up,{passive:true});document.addEventListener("pointerleave",hide);addEventListener("blur",hide)}
 function disable(){if(!on)return;on=false;root.classList.remove("oxc-on");removeEventListener("pointermove",move);removeEventListener("pointerdown",down);removeEventListener("pointerup",up);document.removeEventListener("pointerleave",hide);removeEventListener("blur",hide);hide()}
 function apply(){const p=OX.prefs&&OX.prefs.cursor,want=p&&p.on&&p.style!=="off"&&fine.matches&&!OX.reduced();
  if(want){const k=Math.max(0,Math.min(100,p.intensity))/100;root.style.setProperty("--oxc-int",k);lerp=1;enable();el.dataset.style=p.style}else disable()}   /* 5.0.1: no trailing lag */
 OX.on(apply);fine.addEventListener("change",apply);matchMedia("(prefers-reduced-motion: reduce)").addEventListener("change",apply);
 new MutationObserver(apply).observe(document.body,{attributes:true,attributeFilter:["class"]});
 window.OXC={state:()=>on?state:"off",classify}})();
