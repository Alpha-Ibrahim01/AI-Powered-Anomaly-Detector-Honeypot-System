const $ = (id) => document.getElementById(id);
const API = "http://127.0.0.1:5000";

let packets = [], alerts = [], charts, stats = {counts:{},history:Array(60).fill(0),learning:0,devices:0}, running = false, startedAt = 0;
const esc = v => String(v ?? "—").replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);
function pill(protocol){let c=protocol==="UDP"?"udp-pill":protocol==="DNS"?"dns-pill":protocol==="ICMP"?"icmp-pill":"";return `<span class="protocol-pill ${c}">${esc(protocol)}</span>`}
function renderRows(rows,target,detail=false){$(target).innerHTML=rows.map(p=>`<tr ${detail?`data-no="${esc(p.no)}"`:''}>${detail?`<td>${esc(p.no)}</td>`:''}<td>${esc(p.time)}</td><td>${esc(p.src)}</td><td>${esc(p.dst)}</td><td>${pill(p.protocol)}</td>${detail?`<td>${esc(p.sport)}</td><td>${esc(p.dport)}</td>`:''}<td>${esc(p.len)} B</td>${detail?`<td>${esc(p.info)}</td>`:''}</tr>`).join('')}
function renderPackets(){let q=($("packet-search")?.value||"").toLowerCase(),f=$("protocol-filter")?.value||"all";let rows=packets.filter(p=>(f==="all"||p.protocol===f)&&[p.src,p.dst,p.protocol,p.info].join(" ").toLowerCase().includes(q));renderRows(rows,"packet-table",true);$("record-count").textContent=`${rows.length} records`;document.querySelectorAll("#packet-table tr").forEach(tr=>tr.addEventListener("click",()=>showPacket(packets.find(p=>p.no==tr.dataset.no))))}
function showPacket(p){$("packet-detail-content").innerHTML=`<div class="detail-grid"><span>Source IP<b>${esc(p.src)}</b></span><span>Destination IP<b>${esc(p.dst)}</b></span><span>Protocol<b>${esc(p.protocol)}</b></span><span>Source port<b>${esc(p.sport)}</b></span><span>Destination port<b>${esc(p.dport)}</b></span><span>Packet length<b>${esc(p.len)} bytes</b></span><span>Information<b>${esc(p.info)}</b></span></div>`}
function setupCharts(){
 if(!window.Chart||charts)return;
 Chart.defaults.color="#8491a6";Chart.defaults.font.family="'DM Sans', sans-serif";Chart.defaults.font.size=10;
 const grid="#202a3a";
 charts=[new Chart($("trafficChart"),{type:"line",data:{labels:Array.from({length:60},(_,i)=>`-${59-i}s`),datasets:[{data:stats.history,borderColor:"#55d5e5",backgroundColor:"rgba(85,213,229,.10)",fill:true,tension:.4,pointRadius:2,pointBackgroundColor:"#55d5e5",borderWidth:2}]},options:{maintainAspectRatio:false,plugins:{legend:{display:false}},scales:{x:{grid:{display:false},border:{display:false}},y:{grid:{color:grid},border:{display:false},ticks:{maxTicksLimit:5}}}}})
 ,new Chart($("protocolChart"),{type:"doughnut",data:{labels:["TCP","UDP","DNS","Other"],datasets:[{data:[0,0,0,0],backgroundColor:["#55d5e5","#9b82ff","#55b993","#e4a65f"],borderWidth:0,hoverOffset:4}]},options:{maintainAspectRatio:false,cutout:"76%",plugins:{legend:{display:false}}}})
 ,new Chart($("protocolBarChart"),{type:"bar",data:{labels:["TCP","UDP","DNS","ICMP","HTTP","Other"],datasets:[{data:[0,0,0,0,0,0],backgroundColor:["#55d5e5","#9b82ff","#55b993","#e4a65f","#6387df","#536178"],borderRadius:5,maxBarThickness:38}]},options:{maintainAspectRatio:false,plugins:{legend:{display:false}},scales:{x:{grid:{display:false},border:{display:false}},y:{grid:{color:grid},border:{display:false},beginAtZero:true}}}})];
 update();
}
function goPage(name){document.querySelectorAll(".page").forEach(p=>p.classList.remove("active-page"));$("page-"+name).classList.add("active-page");document.querySelectorAll(".nav-item").forEach(n=>n.classList.toggle("active",n.dataset.page===name));let label=document.querySelector(`[data-page="${name}"]`).textContent.trim();$("page-breadcrumb").textContent=label;window.scrollTo(0,0)}
$("login-form").addEventListener("submit",e=>{e.preventDefault();if($("username").value.trim()==="admin"&&$("password").value==="sentinel123"){$("login-screen").classList.add("hidden");$("app").classList.remove("hidden");$("current-date").textContent=new Date().toLocaleDateString(undefined,{day:"2-digit",month:"short",year:"numeric"});setupCharts();renderAll()}else{$("login-error").textContent="Incorrect demo username or password."}});
$("logout-btn").addEventListener("click",()=>{$("app").classList.add("hidden");$("login-screen").classList.remove("hidden")});
$("navigation").addEventListener("click",e=>{let b=e.target.closest("[data-page]");if(b)goPage(b.dataset.page)});
document.querySelectorAll("[data-goto]").forEach(b=>b.addEventListener("click",()=>goPage(b.dataset.goto)));
$("packet-search").addEventListener("input",renderPackets);$("protocol-filter").addEventListener("change",renderPackets);
$("clear-alerts").addEventListener("click",()=>{alerts.forEach(a=>a.reviewed=true);renderAlerts()});
function update(){
  const c=stats.counts, n=k=>c[k]||0, total=n("total");
  const set=(id,v)=>$(id).textContent=v.toLocaleString();
  const protos=["TCP","UDP","DNS","ICMP","HTTP","OTHER"], vals=protos.map(n);
  const donut=[n("TCP"),n("UDP"),n("DNS"),total-n("TCP")-n("UDP")-n("DNS")];
  set("total-packets",total);set("donut-total",total);set("active-protocols",vals.filter(Boolean).length);
  set("threat-count",n("alerts"));set("finding-count",n("alerts"));set("device-count",stats.devices);
  set("dns-count",n("DNS"));set("icmp-count",n("t_ICMP"));
  $("transport-share").textContent=(total?Math.round(100*(n("t_TCP")+n("t_UDP"))/total):0)+"%";
  document.querySelectorAll(".share").forEach((b,i)=>b.textContent=(total?Math.round(100*donut[i]/total):0)+"%");
  $("model-state").textContent="ISOLATION FOREST • "+(stats.learning===100?"ACTIVE":total?`LEARNING ${stats.learning}%`:"NOT TRAINED");
  if(charts)[stats.history,donut,vals].forEach((d,i)=>{charts[i].data.datasets[0].data=d;charts[i].update("none")});
  if(running&&!total&&Date.now()-startedAt>8000)notice("No packets yet","Check that the selected interface is the one carrying traffic.");
  else if(running)notice("Live capture running",`${total.toLocaleString()} real packets captured.`);
}
function renderPacketViews(){renderPackets();renderRows(packets.slice(-5).reverse(),"recent-packets")}
function renderAlerts(){
  const card=a=>`<article class="alert-card ${a.reviewed?"reviewed":""}"><div class="alert-severity ${a.severity.toLowerCase()}-bg">!</div><div class="alert-body"><div class="alert-title"><b>${esc(a.title)}</b><span class="risk ${a.severity.toLowerCase()}">${a.severity}</span></div><p>${esc(a.description)}</p><div class="alert-meta">SOURCE ${esc(a.source)} • ${esc(a.time)} • ${esc(a.evidence)}</div></div><span class="alert-status">${a.reviewed?"Reviewed":"New"}</span></article>`;
  $("alert-list").innerHTML=alerts.map(card).join("")||"<p>No alerts.</p>";
  $("detection-list").innerHTML=alerts.map(card).join("")||"<p>No findings.</p>";
  document.querySelector(".alert-count").textContent=alerts.filter(a=>!a.reviewed).length;
  $("insight-title").textContent=alerts[0]?.title||"No findings yet";
  $("insight-text").textContent=alerts[0]?`${alerts[0].source}: ${alerts[0].evidence}`:"Alerts from captured traffic appear here.";
}
function renderAll(){renderPacketViews();renderAlerts();update()}
function notice(title,text){$("notice-title").textContent=title;$("notice-text").textContent=text}
function showStatus(s){
  running=s.running;
  $("capture-state").classList.toggle("running",running);
  $("capture-state").innerHTML="<i></i> "+(running?esc(s.message):"Capture stopped");
  $("start-capture").disabled=running;$("stop-capture").disabled=!running;$("interface-select").disabled=running;
  if(!running)notice(s.error?"Capture failed":"Capture stopped",s.error?s.message:"Press Start capture to monitor traffic.");
  if(s.error)alert("Capture error: "+s.message);
}
async function api(path,body){
  const r=await fetch(API+path,body===undefined?{}:{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(body)});
  const d=await r.json();if(!r.ok)throw new Error(d.error);return d;
}
async function sync(){
  const list=await api("/api/interfaces"), s=await api("/api/status");
  $("interface-select").innerHTML=list.interfaces.map(i=>`<option value="${esc(i.id)}">${esc(i.id)}. ${esc(i.name)}</option>`).join("");
  const pick=list.interfaces.find(i=>i.name===(s.capture.interface||"Wi-Fi 2"))||list.interfaces.find(i=>/wi-?fi/i.test(i.name));
  if(pick)$("interface-select").value=pick.id;
  packets=(await api("/api/packets")).packets;alerts=(await api("/api/alerts")).alerts;stats=s.stats;
  showStatus({...s.capture,error:false});renderAll();
  if(list.error)notice("Interface problem",list.error);
}
$("start-capture").addEventListener("click",async()=>{
  packets=[];alerts=[];stats={counts:{},history:Array(60).fill(0),learning:0,devices:0};startedAt=Date.now();renderAll();
  try{await api("/api/start",{interface:$("interface-select").value})}
  catch(e){notice("Capture failed",e.message);alert("Capture error: "+e.message)}
});
$("stop-capture").addEventListener("click",()=>api("/api/stop",{}).catch(e=>alert("Could not stop: "+e.message)));
if(window.io){
  const socket=io(API);
  socket.on("connect",()=>{$("system-text").textContent="Backend connected";sync().catch(e=>notice("Backend error",e.message))});
  socket.on("disconnect",()=>{$("system-text").textContent="Backend offline";showStatus({running:false,message:""})});
  socket.on("connect_error",()=>notice("Backend offline","Run start.bat in the backend folder."));
  socket.on("capture_status",showStatus);
  socket.on("packets",b=>{packets=packets.concat(b).slice(-500);renderPacketViews()});
  socket.on("stats",s=>{stats=s;update()});
  socket.on("alert",a=>{alerts=[a,...alerts].slice(0,100);renderAlerts()});
}else notice("Socket.IO not loaded","An internet connection is needed to load it, then refresh.");
