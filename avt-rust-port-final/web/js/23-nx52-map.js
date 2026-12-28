/* A single projection and interaction loop for both views. The world mask
   is served with AVT. Coordinates never leave this page. */
(()=>{
 const rad=Math.PI/180,clamp=(x,min,max)=>Math.min(max,Math.max(min,x));
 const color={critical:"#ff657f",high:"#ff9a5e",medium:"#ffd163",low:"#67f4dc"};
 const valid=p=>p&&Number.isFinite(p.lat)&&Number.isFinite(p.lon)&&Math.abs(p.lat)<=90&&Math.abs(p.lon)<=180;
 const place=p=>[p.city,p.region,p.country].filter(Boolean).join(", ")||p.place||p.label||"Location";
 let canvas,ctx,land=[],points=[],home,selected=null,hits=[],view=LS("avt_globe")==="flat"?"flat":"globe",samples=false;
 let lon=18,lat=24,zoom=1,x=0,y=0,width=0,height=0,radius=0,drag=null,last=0,frame=0,play=true;
 const resolution=288;
 function prepare(){
  if(land.length)return;
  const mask=document.createElement("canvas");
  mask.width=resolution;mask.height=resolution/2;
  const pen=mask.getContext("2d"),factor=resolution/360;
  for(const poly of ATLAS_LAND){
   pen.beginPath();
   for(const ring of poly){
    ring.forEach(([a,b],i)=>pen[i?"lineTo":"moveTo"]((a+180)*factor,(90-b)*factor));
    pen.closePath();
   }
   pen.fill("evenodd");
  }
  const alpha=pen.getImageData(0,0,resolution,resolution/2).data;
  for(let j=0;j<resolution/2;j++)for(let i=0;i<resolution;i++){
   const px=j*resolution+i;
   if(alpha[4*px+3]<91)continue;
   const edge=[-1,1,-resolution,resolution].some(delta=>alpha[4*(px+delta)+3]<91);
   land.push([(i+.5)/factor-180,90-(j+.5)/factor,edge]);
  }
 }
 function controls(){
  for(const b of $("atlas").querySelectorAll("[data-view]"))b.setAttribute("aria-pressed",b.dataset.view===view);
  $("atlasSpin").hidden=view==="flat"||OX.reduced();$("atlasSpin").textContent=play?"Pause":"Rotate";
  $("atlasMode").textContent=view==="flat"?"EQUIRECTANGULAR":"ORTHOGRAPHIC";
 }
 function homeView(p){
  lon=p?.lon??18;lat=clamp(p?.lat??24,-88,88);x=y=0;zoom=1;selected=null;
 }
 function select(i){
  const p=points[i];if(!p)return;
  selected=p;play=false;lon=p.lon;lat=p.lat;
  if(view==="flat"){zoom=Math.max(1.5,zoom);x=-p.lon/180;y=p.lat/180}
  controls();renderFeed();draw();
 }
 function renderFeed(){
  const list=$("atlasFeed"),p=selected;
  if(p){
   list.innerHTML='<button class="lnk" data-back>All locations</button><h3>'+e(place(p))+'</h3><small>'+e(p.real===false?"Sample":p.source||"Approximate IP location")+'</small>'+
    '<p>'+e((p.ips||[]).join(", "))+'</p>'+(p.incidents||[]).map(i=>'<button data-act="openInc" data-id="'+e(i.id)+'">'+e(i.title||i.kind)+'<small>'+e(i.sev)+' / '+e(NX.ago(i.ts))+'</small></button>').join("");return;
  }
  list.innerHTML=points.length?points.map((p,i)=>'<button data-point="'+i+'"><i style="background:'+color[p.sev]+'"></i><span>'+e(place(p))+'<small>'+e(p.real===false?"Sample":p.source||"Approximate IP location")+'</small></span><b>'+(p.incidents||[]).length+'</b></button>').join(""):
   '<p>No located incidents in this time range.</p><small>AVT uses cached IP locations and your offline database. Private addresses stay off the map.</small><button class="lnk" data-act="scxOpen" data-v="set" data-t="scxGeoDb">Location settings</button>';
 }
 let sensorRead=0;
 function sensors(){
  if(Date.now()-sensorRead<30000)return;
  sensorRead=Date.now();
  const root=$("sensorList");root.textContent="Reading sensor history...";
  api("x/silence").then(r=>{
   const sorted=(r.sources||[]).sort((a,b)=>(b.state==="quiet")-(a.state==="quiet"));
   root.innerHTML=sorted.length?sorted.map(s=>{
    const gap=Number(s.quiet_for),limit=Number(s.limit);
    const fill=limit>0&&Number.isFinite(gap)?clamp(100*gap/limit,0,100):0;
    return '<div class="sensor"><b>'+e(s.name)+'</b><small>'+e(s.kind)+" / "+e(s.state)+'</small><div class="meter"><i style="width:'+fill+'%;background:'+(s.state==="quiet"?"var(--warn)":"var(--calm)")+'"></i></div><small>'+e(s.last?"Last event "+NX.ago(s.last):"Learning cadence")+(limit>0?" / quiet after "+Math.round(limit/60)+" min":"")+'</small></div>';
   }).join(""):'<p class="mu">No sensor history yet. Connect a log source to track gaps in reporting.</p><button class="sm" data-act="nav" data-v="con">Manage integrations</button>';
  }).catch(()=>{root.textContent="Sensor status unavailable."});
 }
 function update(d){
  sensors();
  const map=d.map||{},all=(map.points||[]).filter(valid),real=all.filter(p=>p.real===true);
  points=samples?all:real;
  home=valid(map.home)&&(!d.demo||samples)?map.home:null;
  if(selected)selected=points.find(p=>p.lat===selected.lat&&p.lon===selected.lon)||null;
  $("atlasSamples").hidden=all.length===real.length&&!d.demo;
  $("atlasSamples").textContent=samples?"Hide samples":"Show samples";
  $("atlasCount").textContent=points.length;
  $("atlasMissing").textContent=map.unlocated??0;
  $("atlasStatus").textContent=(d.demo?"Demo mode / ":"")+(samples?"Samples included": "Recorded locations")+
   (d.now?"  /  "+new Date(d.now*1000).toLocaleTimeString():"");
  if(!$("atlas").dataset.ready){homeView(home||points[0]);$("atlas").dataset.ready="1"}
  controls();renderFeed();draw();
 }
 function draw(t=performance.now()){
  cancelAnimationFrame(frame);
  if(!canvas||page!=="ov"||document.hidden||!canvas.clientWidth)return;
  const c=ctx,w=width=canvas.clientWidth,h=height=canvas.clientHeight,dpr=Math.min(2,window.devicePixelRatio||1);
  if(canvas.width!==Math.round(w*dpr)||canvas.height!==Math.round(h*dpr)){canvas.width=Math.round(w*dpr);canvas.height=Math.round(h*dpr)}
  c.setTransform(dpr,0,0,dpr,0,0);c.clearRect(0,0,w,h);
  const globe=view==="globe",motion=!OX.reduced();
  if(globe&&play&&!drag&&motion)lon+=Math.min(90,t-last)*.0023;
  last=t;
  const cx=w/2,cy=h/2,R=radius=(globe?Math.min(h*.435,w*.45):Math.min(w*.48,h*.87))*zoom;
  const st=Math.sin(lat*rad),ct=Math.cos(lat*rad);
  if(!globe){x=clamp(x,-Math.max(0,1-cx/R),Math.max(0,1-cx/R));y=clamp(y,-Math.max(0,.5-cy/R),Math.max(0,.5-cy/R))}
  function project(a,b){
   if(!globe)return [cx+R*(x+a/180),cy+R*(y-b/180),1];
   const q=(a-lon)*rad,s=Math.sin(b*rad),r=Math.cos(b*rad),z=r*Math.cos(q);
   return [cx+R*r*Math.sin(q),cy-R*(s*ct-z*st),s*st+z*ct];
  }
  function ring(a,b,r,fill,stroke){
   c.beginPath();c.arc(a,b,r,0,2*Math.PI);
   if(fill){c.fillStyle=fill;c.fill()}if(stroke){c.strokeStyle=stroke;c.stroke()}
  }
  function path(coords,tint){
   c.beginPath();let up=true;
   for(const [a,b] of coords){
    const [u,v,z]=project(a,b);if(z<0){up=true;continue}
    if(up)c.moveTo(u,v);else c.lineTo(u,v);up=false;
   }
   c.strokeStyle=tint;c.stroke();
  }
  c.lineWidth=1;
  if(globe){
   const halo=c.createRadialGradient(cx,cy,R*.92,cx,cy,R*1.22);
   halo.addColorStop(0,"#60dff03a");halo.addColorStop(1,"#64caff00");
   ring(cx,cy,R*1.22,halo);
   for(const f of [1.07,1.13,1.36])ring(cx,cy,R*f,null,"#629bb732");
   c.setLineDash([1,8]);c.lineWidth=4;ring(cx,cy,R*1.1,null,"#83ccdb7a");c.setLineDash([]);c.lineWidth=1;
   const ocean=c.createRadialGradient(cx-R*.32,cy-R*.44,R*.03,cx,cy,R);
   ocean.addColorStop(0,"#154459");ocean.addColorStop(.78,"#092035");ocean.addColorStop(.97,"#0b304b");ocean.addColorStop(1,"#226578");
   ring(cx,cy,R,ocean,"#98fff4");
  }
  for(let a=-180;a<=180;a+=20)path(Array.from({length:91},(_,i)=>[a,i*2-90]),"#94dff51f");
  for(let b=-80;b<=80;b+=20)path(Array.from({length:181},(_,i)=>[2*i-180,b]),b?"#94dff51f":"#90fff854");
  c.lineWidth=.8;
  for(const poly of ATLAS_LAND)for(const ring of poly)path(ring,"#74e2ef94");
  const size=clamp(R*(globe?3.55:1.23)/resolution,1,5);
  for(const [a,b,edge] of land){
   const [u,v,z]=project(a,b);if(z<=0)continue;
   c.fillStyle=edge?"#90ffea":b>10?"#50cfcb":"#77b3ec";c.globalAlpha=(edge?1:.78)*(.23+.77*z);
   const r=size*(edge?.57:.47)*(globe?Math.sqrt(z):1);c.beginPath();c.arc(u,v,r,0,Math.PI*2);c.fill();
  }
  c.globalAlpha=1;hits=[];
  function marker(p,i){
   const [u,v,z]=project(p.lon,p.lat);if(z<=0)return;
   const tint=i<0?"#d9b6ff":p.real===false?"#b6c4d3":color[p.sev]||color.low;
   const phase=motion?((t/1950+i*.19+1)%1):.4;
   c.globalAlpha=1-phase;ring(u,v,7+phase*13,null,tint);c.globalAlpha=1;
   ring(u,v,6,"#051921",tint);ring(u,v,3.5,tint);
   if(i>=0)hits.push({u,v,i});
   if((p===selected||i<0&&!selected)&&v>28){
    c.font="600 12px system-ui";const label=(i<0?"AVT / ":"")+place(p).slice(0,28);
    const l=c.measureText(label).width+16,left=clamp(u-l/2,1,w-l-1);
    c.fillStyle="#071528ed";c.fillRect(left,v-36,l,21);c.fillStyle=tint;c.fillText(label,left+8,v-21);
   }
  }
  if(home)marker(home,-1);points.forEach(marker);
  if(motion&&(globe&&play||points.length||home))frame=requestAnimationFrame(function tick(now){if(now-last>=32)draw(now);else frame=requestAnimationFrame(tick)});
 }
 function mount(){
  $("kpis").insertAdjacentHTML("afterend",'<section class="p" id="atlas"><header><div><small>GEOSPATIAL INTELLIGENCE</small><h2>Incident atlas</h2></div><div class="atSwitch"><button data-view="globe">Globe</button><button data-view="flat">Flat map</button></div></header>'+
   '<div class="atLayout"><div class="atStage"><canvas id="earthScene" tabindex="0" aria-label="Incident locations. Use arrow keys to move, plus or minus to zoom. Locations are listed alongside."></canvas><small id="atlasMode"></small><div class="atTools"><button id="atlasSpin">Pause</button><button data-zoom="0">Reset</button><button aria-label="Zoom out" data-zoom="-1">&#8722;</button><button aria-label="Zoom in" data-zoom="1">+</button></div></div>'+
   '<div class="atPanel"><div class="atStats"><span><b id="atlasCount"></b>Locations</span><span><b id="atlasMissing"></b>Unlocated hits</span></div><div id="atlasFeed"></div></div></div>'+
   '<footer><small id="atlasStatus"></small><button class="sm" id="atlasSamples" hidden>Show samples</button><span>Approximate IP locations</span></footer></section>');
  $("atlas").insertAdjacentHTML("afterend",'<section class="p" id="telemetry"><div class="ph"><h2>Sensor continuity</h2><button class="lnk" data-act="nav" data-v="hunt">Rehearse source loss</button></div><div id="sensorList"></div></section>');
  $("atlas").querySelector("header").append($("tlT"));
  canvas=$("earthScene");ctx=canvas.getContext("2d");
  const scale=amount=>{zoom=clamp(zoom*1.25**amount,1,4);draw()};
  $("atlas").addEventListener("click",ev=>{
   const b=ev.target.closest("button");if(!b)return;
   const d=b.dataset;
   if(d.view){view=d.view;LS("avt_globe",view);homeView(home||points[0]);renderFeed()}
   else if(b.id==="atlasSamples"){samples=!samples;update(OV);return}
   else if(b.id==="atlasSpin")play=!play;
   else if(d.zoom==="0") {homeView(home||points[0]);renderFeed()}
   else if(d.zoom)return scale(+d.zoom);
   else if(d.point!==undefined)return select(+d.point);
   else if(d.back!==undefined){selected=null;renderFeed()}
   else return;
   controls();draw();
  });
  const move=(dx,dy)=>{
   if(view==="globe"){lon-=dx*63/radius;lat=clamp(lat+dy*63/radius,-89,89);play=false}
   else{x+=dx/radius;y+=dy/radius}
   controls();draw()
  };
  canvas.onkeydown=ev=>{
   const v={ArrowLeft:[24,0],ArrowRight:[-24,0],ArrowUp:[0,24],ArrowDown:[0,-24]}[ev.key];
   if(v)move(...v);else if(["+","=","-"].includes(ev.key))scale(ev.key==="-"?-1:1);else return;ev.preventDefault()
  };
  canvas.onpointerdown=ev=>{canvas.setPointerCapture(ev.pointerId);drag={u:ev.clientX,v:ev.clientY,m:0}};
  const hit=ev=>{const b=canvas.getBoundingClientRect();return hits.find(q=>Math.hypot(ev.clientX-b.left-q.u,ev.clientY-b.top-q.v)<13)};
  canvas.onpointermove=ev=>{
   if(!drag){const q=hit(ev);canvas.title=q?place(points[q.i]):"Drag to explore";canvas.style.cursor=q?"pointer":"grab";return}
   const dx=ev.clientX-drag.u,dy=ev.clientY-drag.v;
   drag.m+=Math.hypot(dx,dy);drag.u=ev.clientX;drag.v=ev.clientY;move(dx,dy)
  };
  canvas.onpointerup=ev=>{const q=hit(ev);if(q&&drag?.m<5)select(q.i);drag=null};
  canvas.onlostpointercapture=()=>{drag=null};
  canvas.addEventListener("wheel",ev=>{if(ev.ctrlKey||ev.shiftKey){ev.preventDefault();scale(ev.deltaY>0?-1:1)}},{passive:false});
  new ResizeObserver(()=>draw()).observe(canvas);
  document.addEventListener("visibilitychange",()=>draw());
 }
 const previous=ovDraw;
 ovDraw=function(){
  const r=previous.apply(this,arguments);
  if(OV&&typeof ATLAS_LAND!=="undefined"){prepare();if(!$("atlas"))mount();update(OV)}
  return r;
 };
})();