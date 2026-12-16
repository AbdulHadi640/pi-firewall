const $=id=>document.getElementById(id);
const key=()=>$("apiKey").value.trim();
async function call(path,opts={}){const r=await fetch(path,{...opts,headers:{"Content-Type":"application/json","X-API-Key":key(),...(opts.headers||{})}});
 const data=await r.json().catch(()=>({}));return {status:r.status,data};}
function show(id,obj){$(id).textContent=JSON.stringify(obj,null,2);}
function preset(t){$("msg").value=t;}
async function checkInput(){$("chatReply").textContent="Checking...";const r=await call("/v1/check-input",{method:"POST",body:JSON.stringify({text:$("msg").value})});show("out",r);
 $("chatReply").textContent=r.status===429?"Rate limit: wait 1 minute.":("Decision: "+(r.data.action||r.status)+"  score="+(r.data.score??""));}
async function chatDemo(){
 const on=$("fwToggle").checked;
 $("chatReply").textContent="ShopBot is thinking... (first reply can take a minute on free hosting)";
 const r=await call("/v1/chat",{method:"POST",body:JSON.stringify({message:$("msg").value,demo_llm:true,firewall_on:on})});
 show("out",r);
 if(r.status===429)$("chatReply").textContent="Rate limit: too many requests this minute. Wait 1 minute and try again.";
 else if(r.data&&r.data.reply)$("chatReply").textContent="ShopBot ("+(on?"Firewall ON":"Firewall OFF")+"): "+r.data.reply;
 else $("chatReply").textContent="Error "+r.status+": "+JSON.stringify(r.data);
}
function selectPlan(p){$("plan").value=p;document.querySelector(".checkout").scrollIntoView({behavior:"smooth"});}
async function checkout(){const r=await fetch("/v1/demo-checkout",{method:"POST",headers:{"Content-Type":"application/json"},
 body:JSON.stringify({business_name:$("bizName").value,email:$("bizEmail").value,plan:$("plan").value,card_number:$("card").value})});
 const data=await r.json();show("checkoutOut",{status:r.status,...data});
 if(data.api_key)$("apiKey").value=data.api_key;}
async function loadStats(){show("statsOut",await call("/v1/stats"));}
async function addDoc(){show("docOut",await call("/v1/documents",{method:"POST",body:JSON.stringify({title:$("docTitle").value,text:$("docText").value})}));}
async function searchDocs(){show("docOut",await call("/v1/documents/search",{method:"POST",body:JSON.stringify({query:$("searchQ").value,top_k:3})}));}
