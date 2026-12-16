const $=id=>document.getElementById(id);
const key=()=>localStorage.getItem("pf_api_key")||"";
function setSession(data){localStorage.setItem("pf_api_key",data.api_key);localStorage.setItem("pf_name",data.name||data.business_id);renderUser();}
function renderUser(){const n=localStorage.getItem("pf_name");$("userBox").textContent=n?("👋 "+n):"";
 $("loginBtn").textContent=n?"Logout":"Login";}
function openLogin(){if(localStorage.getItem("pf_api_key")){localStorage.removeItem("pf_api_key");localStorage.removeItem("pf_name");renderUser();return;}
 $("loginModal").classList.remove("hidden");}
function closeLogin(){$("loginModal").classList.add("hidden");}
async function doLogin(){const r=await fetch("/v1/auth/login",{method:"POST",headers:{"Content-Type":"application/json"},
 body:JSON.stringify({email:$("loginEmail").value,password:$("loginPass").value})});
 const data=await r.json().catch(()=>({}));
 if(r.status!==200){$("loginError").textContent=data.detail||"Login failed";return;}
 setSession(data);closeLogin();bubble("Welcome back, "+data.name+". You are logged in.","sys");}
renderUser();
async function call(path,opts={}){const r=await fetch(path,{...opts,headers:{"Content-Type":"application/json","X-API-Key":key(),...(opts.headers||{})}});
 const data=await r.json().catch(()=>({}));return {status:r.status,data};}
function show(id,obj){$(id).textContent=JSON.stringify(obj,null,2);}
function preset(t){$("msg").value=t;}
function bubble(text,who){const d=document.createElement("div");d.className="bubble "+who;d.textContent=text;$("chatBox").appendChild(d);$("chatBox").scrollTop=$("chatBox").scrollHeight;return d;}
function quick(t){$("msg").value=t;chatDemo();}
function fwChanged(){const on=$("fwToggle")?$("fwToggle").checked:true;$("fwLabel").textContent=on?"Firewall ON":"Firewall OFF";
 bubble(on?"Firewall turned ON. Attacks will be blocked.":"Firewall turned OFF (demo only). Attacks can leak.","sys");}
async function checkInput(){$("chatReply").textContent="Checking...";const r=await call("/v1/check-input",{method:"POST",body:JSON.stringify({text:$("msg").value})});show("out",r);
 $("chatReply").textContent=r.status===429?"Rate limit: wait 1 minute.":("Decision: "+(r.data.action||r.status)+"  score="+(r.data.score??""));}
async function chatDemo(){
 if(!key()){openLogin();bubble("Please login first. Demo: demo@example.com / demo1234","sys");return;}
 const on=$("fwToggle")?$("fwToggle").checked:true;
 bubble($("msg").value,"user");const thinking=bubble("ShopBot is thinking... first reply can take a minute on free hosting.","bot");
 $("chatReply").textContent="";
 const r=await call("/v1/chat",{method:"POST",body:JSON.stringify({message:$("msg").value,demo_llm:true,firewall_on:on})});
 show("out",r);
 if(r.status===429)thinking.textContent="Rate limit: too many requests this minute. Wait 1 minute and try again.";
 else if(r.data&&r.data.reply)thinking.textContent=r.data.reply;
 else thinking.textContent="Error "+r.status+": "+JSON.stringify(r.data);
 if(r.data&&r.data.input)$("chatReply").textContent="Firewall "+(on?"ON":"OFF")+" · decision: "+r.data.input.action+" · score: "+Number(r.data.input.score).toFixed(4)+(r.data.output&&r.data.output.leaked?" · CANARY LEAK DETECTED":"");
}
function selectPlan(p){$("plan").value=p;document.querySelector(".checkout").scrollIntoView({behavior:"smooth"});}
async function checkout(){const r=await fetch("/v1/demo-checkout",{method:"POST",headers:{"Content-Type":"application/json"},
 body:JSON.stringify({business_name:$("bizName").value,email:$("bizEmail").value,plan:$("plan").value,card_number:$("card").value,password:$("bizPass").value})});
 const data=await r.json();show("checkoutOut",{status:r.status,...data});
 if(data.api_key)setSession({api_key:data.api_key,name:$("bizName").value});}
async function loadStats(){show("statsOut",await call("/v1/stats"));}
async function addDoc(){show("docOut",await call("/v1/documents",{method:"POST",body:JSON.stringify({title:$("docTitle").value,text:$("docText").value})}));}
async function searchDocs(){show("docOut",await call("/v1/documents/search",{method:"POST",body:JSON.stringify({query:$("searchQ").value,top_k:3})}));}
