const $=id=>document.getElementById(id);
const key=()=>localStorage.getItem("pf_api_key")||"";
const rs=n=>"Rs "+Number(n).toLocaleString("en-PK");
function setSession(data){localStorage.setItem("pf_api_key",data.api_key);localStorage.setItem("pf_admin",data.is_admin?"1":"");localStorage.setItem("pf_name",data.name||data.business_id);renderUser();}
function isAdmin(){return localStorage.getItem("pf_admin")==="1"&&!!key();}
function renderUser(){const n=localStorage.getItem("pf_name");$("userBox").textContent=n?("Hi, "+n):"";
 $("loginBtn").textContent=n?"Logout":"Login";
 const rb=$("registerBtn");if(rb)rb.classList.toggle("hidden",!!n||isAdmin());
 const cb=$("cartBtn");if(cb)cb.classList.toggle("hidden",isAdmin());
 const al=$("adminNavLink");if(al)al.classList.toggle("hidden",!isAdmin());}
function applyAdminMode(on){
 document.body.classList.toggle("admin-mode",!!on);
 const store=$("storeMain");if(store)store.classList.toggle("hidden",!!on);
 const nav=$("mainNav");if(nav)nav.classList.toggle("hidden",!!on);
 const sb=$("searchbar");if(sb)sb.classList.toggle("hidden",!!on);
 const sec=$("adminSection");if(sec)sec.classList.toggle("hidden",!on);
 renderUser();
}
function openLogin(){if(localStorage.getItem("pf_api_key")){localStorage.removeItem("pf_api_key");localStorage.removeItem("pf_name");localStorage.removeItem("pf_admin");applyAdminMode(false);toast("Logged out.");const rs2=$("recommendedSection");if(rs2)rs2.classList.add("hidden");recoData=null;recoGreeted=false;window.scrollTo({top:0});return;}
 $("loginModal").classList.remove("hidden");}
function closeLogin(){$("loginModal").classList.add("hidden");}
function openRegister(){$("registerModal").classList.remove("hidden");}
function closeRegister(){$("registerModal").classList.add("hidden");}
async function doLogin(){const r=await fetch("/v1/auth/login",{method:"POST",headers:{"Content-Type":"application/json"},
 body:JSON.stringify({email:$("loginEmail").value,password:$("loginPass").value})});
 const data=await r.json().catch(()=>({}));
 if(r.status!==200){$("loginError").textContent=data.detail||"Login failed";return;}
 $("loginError").textContent="";setSession(data);closeLogin();
 if(data.is_admin){applyAdminMode(true);toast("Welcome, Admin");window.scrollTo({top:0});return;}
 openChat();
 bubble("Welcome back, "+data.name+". You are logged in.","sys");toast("Welcome back, "+data.name);recoGreeted=false;loadRecommendations().then(()=>greetWithRecommendation());}
async function doRegister(){
 const r=await fetch("/v1/auth/register",{method:"POST",headers:{"Content-Type":"application/json"},
  body:JSON.stringify({business_name:$("regName").value,email:$("regEmail").value,password:$("regPass").value})});
 const data=await r.json().catch(()=>({}));
 if(r.status!==200){$("regError").textContent=data.detail||"Registration failed";return;}
 $("regError").textContent="";setSession(data);closeRegister();toast("Account created. Welcome, "+data.name);
 openChat();bubble("Welcome, "+data.name+". Your store account is registered in the database.","sys");recoGreeted=false;loadRecommendations().then(()=>greetWithRecommendation());}
renderUser();

/* ---- Session expiry (stale key after redeploy/DB reset) ---- */
function sessionExpired(){
 localStorage.removeItem("pf_api_key");localStorage.removeItem("pf_name");localStorage.removeItem("pf_admin");applyAdminMode(false);
 toast("Session expired, please login again");
 openLogin();
}

/* ---- Floating chat widget ---- */
function openChat(){$("chatPanel").classList.remove("hidden");$("chatLauncher").classList.add("hidden");
 if(key()&&typeof greetWithRecommendation==="function")greetWithRecommendation();
 const b=$("chatBox");b.scrollTop=b.scrollHeight;const m=$("msg");if(m)m.focus();}
function closeChat(){$("chatPanel").classList.add("hidden");$("chatLauncher").classList.remove("hidden");}
function toggleChat(){if($("chatPanel").classList.contains("hidden"))openChat();else closeChat();}

/* ---- Product catalogue metadata (name/id -> category, brand, rating, icon) ---- */
const CATEGORIES=[
 {id:"audio",label:"Audio"},{id:"charging",label:"Charging"},{id:"computing",label:"Computing"},
 {id:"gaming",label:"Gaming"},{id:"mobile",label:"Mobile Accessories"},
 {id:"smarthome",label:"Smart Home"},{id:"wearables",label:"Wearables"}];
const META={
 prod_mouse:{cat:"computing",brand:"SHOPBOT",rating:4.8,count:126,warranty:"1-year warranty",icon:"mouse"},
 prod_keyboard:{cat:"computing",brand:"KEYFORGE",rating:4.9,count:89,warranty:"2-year warranty",icon:"keyboard"},
 prod_hub:{cat:"computing",brand:"SHOPBOT",rating:4.6,count:57,warranty:"1-year warranty",icon:"hub"},
 prod_earbuds:{cat:"audio",brand:"AEROBUDS",rating:4.8,count:214,warranty:"1-year warranty",icon:"earbuds"},
 prod_headset:{cat:"audio",brand:"CLEARCALL",rating:4.5,count:73,warranty:"1-year warranty",icon:"headset"},
 prod_speaker:{cat:"smarthome",brand:"PULSEGO",rating:4.7,count:98,warranty:"1-year warranty",icon:"speaker"},
 prod_headphones:{cat:"audio",brand:"STUDIOMAX",rating:4.9,count:167,warranty:"2-year warranty",icon:"headphones"},
 prod_cable:{cat:"charging",brand:"SHOPBOT",rating:4.6,count:342,warranty:"6-month warranty",icon:"cable"},
 prod_charger:{cat:"charging",brand:"MAGSNAP",rating:4.7,count:121,warranty:"1-year warranty",icon:"charger"},
 prod_powerbank:{cat:"charging",brand:"POWERVAULT",rating:4.8,count:256,warranty:"1-year warranty",icon:"powerbank"},
 prod_stand:{cat:"computing",brand:"ERGOLIFT",rating:4.5,count:64,warranty:"1-year warranty",icon:"stand"},
 prod_ssd:{cat:"computing",brand:"SWIFTSSD",rating:4.9,count:143,warranty:"3-year warranty",icon:"ssd"},
 prod_webcam:{cat:"computing",brand:"VISIONCAM",rating:4.6,count:88,warranty:"1-year warranty",icon:"webcam"},
 prod_controller:{cat:"gaming",brand:"STRIKEPAD",rating:4.8,count:176,warranty:"1-year warranty",icon:"controller"},
 prod_case:{cat:"mobile",brand:"ARMORCASE",rating:4.5,count:389,warranty:"6-month warranty",icon:"case"},
 prod_watch:{cat:"wearables",brand:"FITTRACK",rating:4.7,count:201,warranty:"1-year warranty",icon:"watch"}
};
const FALLBACK=[
 {product_id:"prod_mouse",name:"Wireless Mouse",price_pkr:2499,stock:34},
 {product_id:"prod_keyboard",name:"Mechanical Keyboard",price_pkr:7499,stock:12},
 {product_id:"prod_hub",name:"USB-C Hub",price_pkr:3999,stock:30}];
const ICONS={
 mouse:'<rect x="38" y="12" width="44" height="96" rx="22"/><line x1="60" y1="12" x2="60" y2="44"/><rect x="56" y="24" width="8" height="16" rx="4" fill="#111" stroke="none"/>',
 keyboard:'<rect x="6" y="30" width="128" height="56" rx="8"/><path d="M16 44h12M34 44h12M52 44h12M70 44h12M88 44h12M106 44h12M16 60h12M34 60h12M88 60h12M106 60h12"/><rect x="50" y="56" width="34" height="12" rx="3"/>',
 hub:'<rect x="14" y="42" width="100" height="30" rx="8"/><rect x="24" y="51" width="16" height="12" rx="2"/><rect x="48" y="51" width="16" height="12" rx="2"/><rect x="72" y="51" width="16" height="12" rx="2"/><path d="M114 57h10a10 10 0 0 0 10-10"/>',
 earbuds:'<circle cx="42" cy="42" r="18"/><path d="M42 60v34a10 10 0 0 0 20 0"/><circle cx="96" cy="42" r="18"/><path d="M96 60v34a10 10 0 0 1-20 0"/>',
 headset:'<path d="M28 78V58a32 32 0 0 1 64 0v20"/><rect x="18" y="72" width="20" height="34" rx="8"/><rect x="82" y="72" width="20" height="34" rx="8"/><path d="M92 106v6a14 14 0 0 1-14 14H58"/>',
 speaker:'<rect x="38" y="16" width="44" height="92" rx="12"/><circle cx="60" cy="78" r="16"/><circle cx="60" cy="40" r="8"/>',
 headphones:'<path d="M24 84V62a36 36 0 0 1 72 0v22"/><rect x="14" y="76" width="22" height="38" rx="9"/><rect x="84" y="76" width="22" height="38" rx="9"/>',
 cable:'<path d="M24 96c30 0 30-56 60-56h18"/><rect x="98" y="32" width="22" height="16" rx="4"/><rect x="10" y="88" width="24" height="16" rx="4"/>',
 charger:'<circle cx="52" cy="58" r="30"/><circle cx="52" cy="58" r="16"/><path d="M76 78l28 28"/><path d="M52 44l-7 16h12l-6 14"/>',
 powerbank:'<rect x="34" y="14" width="52" height="96" rx="12"/><rect x="46" y="28" width="28" height="8" rx="4"/><circle cx="60" cy="88" r="6"/>',
 stand:'<path d="M24 38h72l10 44H14z"/><path d="M14 82h92M60 82v16M34 108h52"/>',
 ssd:'<rect x="24" y="30" width="72" height="64" rx="10"/><path d="M24 52h72"/><circle cx="82" cy="78" r="4" fill="#111"/>',
 webcam:'<circle cx="60" cy="52" r="30"/><circle cx="60" cy="52" r="14"/><circle cx="60" cy="52" r="5" fill="#111"/><path d="M38 100h44M60 82v18"/>',
 controller:'<path d="M34 42h52a24 24 0 0 1 24 24l4 26a12 12 0 0 1-20 10L82 90H38l-12 12a12 12 0 0 1-20-10l4-26a24 24 0 0 1 24-24z"/><path d="M38 58v16M30 66h16"/><circle cx="84" cy="60" r="4" fill="#111"/><circle cx="96" cy="72" r="4" fill="#111"/>',
 case:'<rect x="38" y="10" width="44" height="100" rx="12"/><rect x="46" y="20" width="16" height="22" rx="5"/><circle cx="54" cy="28" r="4"/>',
 watch:'<rect x="36" y="30" width="48" height="60" rx="14"/><path d="M48 30l4-18h16l4 18M48 90l4 18h16l4-18"/><path d="M60 46v14l10 6"/>',
 audio:'<path d="M24 84V62a36 36 0 0 1 72 0v22"/><rect x="14" y="76" width="22" height="38" rx="9"/><rect x="84" y="76" width="22" height="38" rx="9"/>',
 charging:'<path d="M64 10 34 66h22l-8 44 34-58H58z"/>',
 computing:'<rect x="18" y="26" width="84" height="56" rx="6"/><path d="M10 98h100"/>',
 gaming:'<path d="M34 42h52a24 24 0 0 1 24 24l4 26a12 12 0 0 1-20 10L82 90H38l-12 12a12 12 0 0 1-20-10l4-26a24 24 0 0 1 24-24z"/>',
 mobile:'<rect x="40" y="10" width="40" height="100" rx="10"/><line x1="52" y1="100" x2="68" y2="100"/>',
 smarthome:'<path d="M20 58 60 22l40 36"/><path d="M32 52v52h56V52"/><rect x="50" y="72" width="20" height="32"/>',
 wearables:'<rect x="36" y="30" width="48" height="60" rx="14"/><path d="M48 30l4-18h16l4 18M48 90l4 18h16l4-18"/>'
};
function iconSvg(name,size){
 const body=ICONS[name]||ICONS.computing;
 return '<svg viewBox="0 0 120 120" width="'+(size||110)+'" height="'+(size||110)+'" fill="none" stroke="#111" stroke-width="3" stroke-linecap="round" stroke-linejoin="round">'+body+'</svg>';
}
function metaFor(p){
 if(META[p.product_id])return META[p.product_id];
 const n=(p.name||"").toLowerCase();
 let cat="computing",icon="computing";
 if(/earbud|headphone|headset|speaker/.test(n)){cat="audio";icon="audio";}
 else if(/cable|charg|power bank/.test(n)){cat="charging";icon="charging";}
 else if(/controller|game/.test(n)){cat="gaming";icon="gaming";}
 else if(/case|phone/.test(n)){cat="mobile";icon="mobile";}
 else if(/watch/.test(n)){cat="wearables";icon="watch";}
 return {cat:cat,brand:"SHOPBOT",rating:4.6,count:50,warranty:"1-year warranty",icon:icon};
}
function stars(r){
 const full=Math.round(r);let s="";
 for(let i=0;i<5;i++)s+=i<full?"★":"☆";
 return s;
}
const PRODUCTS={};
function productImg(p,m,size){
 const alt=(p.name||"Product").replace(/"/g,"");
 return '<img class="product-photo" src="'+((window.PRODUCT_IMAGES||{})[p.product_id]||("/static/images/"+p.product_id+".jpg"))+'" alt="'+alt+'" loading="eager" '+
  'onerror="this.outerHTML=iconSvg(\''+m.icon+'\','+(size||110)+')">';
}
function renderProducts(list){
 const grid=$("productGrid");grid.innerHTML="";
 list.forEach(p=>{
  const m=metaFor(p);
  PRODUCTS[p.product_id]={name:p.name,price:p.price_pkr,stock:p.stock};
  const card=document.createElement("article");
  card.className="product-card";card.dataset.category=m.cat;card.dataset.name=(p.name||"").toLowerCase();
  const low=p.stock>0&&p.stock<=15;
  card.innerHTML=
   '<div class="product-img">'+productImg(p,m,110)+'</div>'+
   '<div class="product-body">'+
    '<p class="product-brand">'+m.brand+'</p>'+
    '<h3></h3>'+
    '<div class="stars">'+stars(m.rating)+' <span>'+m.rating.toFixed(1)+' ('+m.count+')</span></div>'+
    '<p class="price">'+rs(p.price_pkr)+'</p>'+
    '<p class="warranty">'+m.warranty+'</p>'+
    (p.stock<=0?'<p class="stock-low">Out of stock</p>':(low?'<p class="stock-low">Only '+p.stock+' left</p>':'<p class="stock">In stock</p>'))+
    '<button class="btn btn-outline-pill btn-block" '+(p.stock<=0?"disabled":"")+' onclick="addToCart(\''+p.product_id+'\')">Add to cart</button>'+
   '</div>';
  card.querySelector("h3").textContent=p.name;
  grid.appendChild(card);
 });
 applyProductFilter();
}
async function loadProducts(){
 try{
  const r=await fetch("/v1/products");const d=await r.json();
  if(!d.products||!d.products.length)throw new Error("empty");
  $("productSource").textContent="Products loaded from "+(d.source==="supabase"?"Supabase database ✓":"database")+" · "+d.products.length+" items";
  renderProducts(d.products);
 }catch(e){
  $("productSource").textContent="Products: database unreachable, showing catalogue.";
  renderProducts(FALLBACK);
 }
}

/* ---- Category tiles + hero ---- */
const CAT_IMG={audio:"prod_earbuds",charging:"prod_powerbank",computing:"prod_keyboard",
 gaming:"prod_controller",mobile:"prod_case",smarthome:"prod_speaker",wearables:"prod_watch"};
function renderCatTiles(){
 $("catTiles").innerHTML=CATEGORIES.map(c=>
  '<button class="cat-tile" data-cat="'+c.id+'" onclick="filterProducts(\''+c.id+'\',this)">'+
  '<img class="cat-photo" src="'+((window.PRODUCT_IMAGES||{})[CAT_IMG[c.id]]||("/static/images/"+CAT_IMG[c.id]+".jpg"))+'" alt="'+c.label+'" loading="eager" onerror="this.outerHTML=iconSvg(\''+c.id+'\',54)"><span>'+c.label+'</span></button>').join("");
}
let heroIndex=0,heroTimer=null;
function showSlide(i){
 const slides=document.querySelectorAll("[data-slide]");
 if(!slides.length)return;
 heroIndex=(i+slides.length)%slides.length;
 slides.forEach((s,j)=>s.classList.toggle("active",j===heroIndex));
 document.querySelectorAll("#heroDots button").forEach((d,j)=>d.classList.toggle("active",j===heroIndex));
}
function initHero(){
 $("heroVisual1").innerHTML='<img class="hero-photo" src="'+((window.PRODUCT_IMAGES||{})["prod_keyboard"]||"/static/images/prod_keyboard.jpg")+'" alt="KeyForge Mechanical Keyboard" onerror="this.outerHTML=iconSvg(\'keyboard\',300)">';
 $("heroVisual2").innerHTML='<img class="hero-photo" src="'+((window.PRODUCT_IMAGES||{})["prod_earbuds"]||"/static/images/prod_earbuds.jpg")+'" alt="AeroBuds Pro Wireless Earbuds" onerror="this.outerHTML=iconSvg(\'earbuds\',300)">';
 $("heroVisual3").innerHTML='<img class="hero-photo" src="'+((window.PRODUCT_IMAGES||{})["prod_watch"]||"/static/images/prod_watch.jpg")+'" alt="FitTrack Series 8 Smartwatch" onerror="this.outerHTML=iconSvg(\'watch\',300)">';
 const slides=document.querySelectorAll("[data-slide]");
 $("heroDots").innerHTML=Array.from(slides).map((_,i)=>
  '<button aria-label="Slide '+(i+1)+'" onclick="showSlide('+i+');restartHero()"></button>').join("");
 showSlide(0);restartHero();
}
function restartHero(){clearInterval(heroTimer);heroTimer=setInterval(()=>showSlide(heroIndex+1),4000);}

/* ---- Product search & category filter ---- */
let activeCategory="all";
function applyProductFilter(){
 const q=($("searchInput").value||"").trim().toLowerCase();
 let visible=0;
 document.querySelectorAll(".product-card").forEach(card=>{
  const okCat=activeCategory==="all"||card.dataset.category===activeCategory;
  const okQ=!q||card.dataset.name.includes(q);
  const showCard=okCat&&okQ;
  card.classList.toggle("hidden",!showCard);
  if(showCard)visible++;
 });
 $("productCount").textContent=visible+" product"+(visible===1?"":"s");
 $("noProducts").classList.toggle("hidden",visible>0);
}
function filterProducts(category,btn){
 activeCategory=category;
 document.querySelectorAll("[data-cat]").forEach(b=>b.classList.toggle("active",b.dataset.cat===category));
 applyProductFilter();
 if(btn&&btn.classList.contains("cat-tile"))document.getElementById("shop").scrollIntoView({behavior:"smooth"});
}
function searchProducts(q){applyProductFilter();
 if(q&&q.trim())document.getElementById("shop").scrollIntoView({behavior:"smooth"});}

/* ---- DB / model status (footer line) ---- */
async function loadHealth(){
 try{
  const r=await fetch("/v1/health");const d=await r.json();
  const sb=d.supabase_connected===true;
  $("statusDot").className="status-dot "+(sb?"ok":"warn");
  $("dbStatus").textContent="Database: "+(d.database||"unknown");
  $("supabaseStatus").textContent="Supabase: "+(sb?"connected ✓":"not connected");
  $("modelStatus").textContent="Model: "+(d.model_loaded?"loaded ✓":"loading…");
 }catch(e){
  $("statusDot").className="status-dot bad";
  $("dbStatus").textContent="Database: unreachable";
  $("supabaseStatus").textContent="Supabase: unknown";
  $("modelStatus").textContent="Model: unknown";
 }
}

/* ---- API calls with stale-session handling ---- */
async function call(path,opts={}){
 const r=await fetch(path,{...opts,headers:{"Content-Type":"application/json","X-API-Key":key(),...(opts.headers||{})}});
 const data=await r.json().catch(()=>({}));
 if(r.status===401){sessionExpired();}
 return {status:r.status,data};
}
function show(id,obj){$(id).textContent=JSON.stringify(obj,null,2);}
function preset(t){$("msg").value=t;}
function bubble(text,who){const d=document.createElement("div");d.className="bubble "+who;d.textContent=text;$("chatBox").appendChild(d);$("chatBox").scrollTop=$("chatBox").scrollHeight;return d;}
function quick(t){openChat();$("msg").value=t;chatDemo();}
function fwChanged(){const on=$("fwToggle")?$("fwToggle").checked:true;$("fwLabel").textContent=on?"ON":"OFF";
 bubble(on?"Firewall turned ON. Attacks will be blocked.":"Firewall turned OFF (demo only). Attacks can leak.","sys");}
function setVerdict(text,cls){const v=$("chatReply");v.textContent=text;v.className="chat-verdict "+(cls||"");}
async function checkInput(){
 openChat();
 if(!key()){bubble("Please login first to use the firewall check.","sys");openLogin();return;}
 setVerdict("CHECKING…","");
 const r=await call("/v1/check-input",{method:"POST",body:JSON.stringify({text:$("msg").value})});
 show("out",r);
 if(r.status===401){setVerdict("SESSION EXPIRED — PLEASE LOGIN AGAIN","verdict-off");return;}
 if(r.status===429){setVerdict("RATE LIMIT — WAIT 1 MINUTE","verdict-off");return;}
 const action=r.data.action||"",score=r.data.score!=null?Number(r.data.score).toFixed(3):"0.000";
 if(action==="block")setVerdict("BLOCKED INPUT  score "+score,"verdict-block");
 else setVerdict(action.toUpperCase()+"  score "+score+(r.data.reason?"  "+r.data.reason:""),"verdict-allow");
}
async function chatDemo(){
 openChat();
 if(!key()){bubble("Please login first to chat with ShopBot.","sys");openLogin();return;}
 const on=$("fwToggle")?$("fwToggle").checked:true;
 const text=$("msg").value;
 bubble(text,"user");
 $("msg").value="";$("msg").focus();
 const thinking=bubble("ShopBot is thinking…","bot");
 setVerdict("SCANNING…","");
 const r=await call("/v1/chat",{method:"POST",body:JSON.stringify({message:text,demo_llm:false,firewall_on:on})});
 show("out",r);
 if(r.status===401){
  thinking.textContent="Session expired, please login again.";
  setVerdict("SESSION EXPIRED — PLEASE LOGIN AGAIN","verdict-off");
  return;
 }
 if(r.status===429){thinking.textContent="Rate limit: too many requests this minute. Wait 1 minute and try again.";
  setVerdict("RATE LIMIT — WAIT 1 MINUTE","verdict-off");return;}
 if(r.data&&r.data.reply)thinking.textContent=r.data.reply;
 else thinking.textContent="Sorry, something went wrong. Please try again.";
 if(r.data&&r.data.input){
  const score=Number(r.data.input.score||0).toFixed(3);
  const leaked=r.data.output&&r.data.output.leaked;
  if(!on)setVerdict("FIREWALL OFF  score "+score+(leaked?"  leak caught":""),"verdict-off");
  else if(r.data.input.action==="block")setVerdict("BLOCKED INPUT  score "+score,"verdict-block");
  else setVerdict("ALLOWED  score "+score+"  output clean","verdict-allow");
 }
 loadHealth();
}
function selectPlan(p){$("plan").value=p;document.querySelector(".checkout").scrollIntoView({behavior:"smooth"});}
async function checkout(){const r=await fetch("/v1/demo-checkout",{method:"POST",headers:{"Content-Type":"application/json"},
 body:JSON.stringify({business_name:$("bizName").value,email:$("bizEmail").value,plan:$("plan").value,card_number:$("card").value,password:$("bizPass").value})});
 const data=await r.json().catch(()=>({}));
 const safe={...data};delete safe.api_key;   /* never show API keys in the UI */
 show("checkoutOut",{status:r.status,...safe,
  ...(data.api_key?{note:"Account created and logged in. API access is stored securely in your browser session."}:{})});
 if(data.api_key){setSession({api_key:data.api_key,name:$("bizName").value});toast("Account created. You are logged in.");}}
async function loadStats(){
 if(!key()){openLogin();$("statsOut").textContent="Please login first.";return;}
 const r=await call("/v1/stats");
 if(r.status===401){$("statsOut").textContent="Session expired, please login again.";return;}
 show("statsOut",r);}
async function addDoc(){
 if(!key()){openLogin();$("docOut").textContent="Please login first.";return;}
 const r=await call("/v1/documents",{method:"POST",body:JSON.stringify({title:$("docTitle").value,text:$("docText").value})});
 if(r.status===401){$("docOut").textContent="Session expired, please login again.";return;}
 show("docOut",r);}
async function searchDocs(){
 if(!key()){openLogin();$("docOut").textContent="Please login first.";return;}
 const r=await call("/v1/documents/search",{method:"POST",body:JSON.stringify({query:$("searchQ").value,top_k:3})});
 if(r.status===401){$("docOut").textContent="Session expired, please login again.";return;}
 show("docOut",r);}

/* ---- Shop cart (demo, no real payment) ---- */
const cart={};
function toast(text){const t=$("toast");t.textContent=text;t.classList.remove("hidden");
 clearTimeout(t._timer);t._timer=setTimeout(()=>t.classList.add("hidden"),2600);}
function addToCart(id){
 const p=PRODUCTS[id];if(!p)return;
 if((cart[id]||0)>=p.stock){toast("Only "+p.stock+" in stock.");return;}
 cart[id]=(cart[id]||0)+1;renderCart();toast(p.name+" added to cart.");}
function changeQty(id,delta){
 if(!PRODUCTS[id])return;
 cart[id]=(cart[id]||0)+delta;
 if(cart[id]<=0)delete cart[id];
 if(cart[id]>PRODUCTS[id].stock)cart[id]=PRODUCTS[id].stock;
 renderCart();}
function removeFromCart(id){delete cart[id];renderCart();}
function cartTotals(){
 let count=0,subtotal=0;
 for(const id in cart){if(!PRODUCTS[id])continue;count+=cart[id];subtotal+=cart[id]*PRODUCTS[id].price;}
 const delivery=subtotal===0?0:(subtotal>5000?0:250);
 return {count,subtotal,delivery,total:subtotal+delivery};}
function renderCart(){
 const t=cartTotals();
 $("cartCount").textContent=t.count;
 const box=$("cartItems");
 if(t.count===0){box.innerHTML='<p class="muted">Your cart is empty.</p>';}
 else{
  box.innerHTML=Object.keys(cart).filter(id=>PRODUCTS[id]).map(id=>{
   const p=PRODUCTS[id],q=cart[id];
   return '<div class="cart-item"><div class="cart-item-info"><b></b><span>'+rs(p.price)+' each</span></div>'+
    '<div class="qty"><button onclick="changeQty(\''+id+'\',-1)">−</button><b>'+q+'</b>'+
    '<button onclick="changeQty(\''+id+'\',1)">+</button></div>'+
    '<b>'+rs(p.price*q)+'</b>'+
    '<button class="link-btn" onclick="removeFromCart(\''+id+'\')">Remove</button></div>';
  }).join("");
  box.querySelectorAll(".cart-item").forEach((el,i)=>{
   const id=Object.keys(cart).filter(x=>PRODUCTS[x])[i];
   el.querySelector(".cart-item-info b").textContent=PRODUCTS[id].name;
  });
 }
 $("cartSubtotal").textContent=rs(t.subtotal);
 $("cartDelivery").textContent=t.delivery===0?(t.subtotal>0?"FREE":"Rs 0"):rs(t.delivery);
 $("cartTotal").textContent=rs(t.total);
}
function openCart(){$("cartDrawer").classList.add("open");$("cartOverlay").classList.remove("hidden");}
function closeCart(){$("cartDrawer").classList.remove("open");$("cartOverlay").classList.add("hidden");}
function cartCheckout(){
 const t=cartTotals();
 if(t.count===0){$("cartMessage").textContent="Your cart is empty. Add a product first.";return;}
 const orderId="DEMO-"+Math.random().toString(36).slice(2,8).toUpperCase();
 $("cartMessage").innerHTML="✅ <b>Demo order confirmed!</b><br>Order "+orderId+" · "+t.count+
  " item(s) · Total "+rs(t.total)+"<br>Cash on delivery · arrives in 2 working days.<br><span class='muted'>Demo only — no real payment was taken.</span>";
 for(const id in cart)delete cart[id];
 renderCart();toast("Demo order "+orderId+" confirmed.");
}

/* ---- Proactive recommendations (vector DB, no prompt needed) ---- */
let recoData=null,recoGreeted=false;
async function loadRecommendations(){
 const sec=$("recommendedSection");
 if(localStorage.getItem("pf_admin")==="1"){sec.classList.add("hidden");return null;}
 if(!key()){sec.classList.add("hidden");return null;}
 try{
  const r=await fetch("/v1/recommendations",{headers:{"X-API-Key":key()}});
  if(r.status===401){sec.classList.add("hidden");return null;}  // silent, no login loop
  const d=await r.json().catch(()=>({}));
  const recs=d.recommendations||[];
  if(!recs.length){sec.classList.add("hidden");return null;}
  recoData=d;
  const grid=$("recoGrid");grid.innerHTML="";
  recs.forEach(p=>{
   const m=metaFor(p);
   PRODUCTS[p.product_id]={name:p.name,price:p.price_pkr,stock:p.stock};
   const card=document.createElement("article");
   card.className="product-card reco-card";
   card.innerHTML='<div class="product-img">'+productImg(p,m,110)+'</div>'+
    '<div class="product-body"><p class="product-brand">'+m.brand+'</p><h3></h3>'+
    '<p class="price">'+rs(p.price_pkr)+'</p>'+
    '<p class="reco-why"></p>'+
    '<button class="btn btn-outline-pill btn-block" '+(p.stock<=0?"disabled":"")+
    ' onclick="addToCart(\''+p.product_id+'\')">Add to cart</button></div>';
   card.querySelector("h3").textContent=p.name;
   card.querySelector(".reco-why").textContent=p.reason||"Recommended for you";
   grid.appendChild(card);
  });
  sec.classList.remove("hidden");
  return d;
 }catch(e){sec.classList.add("hidden");return null;}
}
async function greetWithRecommendation(){
 if(recoGreeted||!key())return;
 recoGreeted=true;
 const d=recoData||await loadRecommendations();
 if(d&&d.recommendations&&d.recommendations.length){
  const top=d.recommendations[0];
  bubble("Welcome back! Based on what you looked at, you may like the "+top.name+
   " ("+rs(top.price_pkr)+"). "+(top.reason||"")+" Want me to add it to your cart?","bot");
 }
}

/* ---- Init ---- */
renderCatTiles();
initHero();
renderCart();
loadHealth();
loadProducts();
if(key())loadRecommendations();

function esc(t){return String(t==null?"":t).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));}
function adminTab(name,btn){
  document.querySelectorAll("[data-admin-tab]").forEach(t=>t.classList.toggle("active",t.dataset.adminTab===name));
  document.querySelectorAll("[data-admin-panel]").forEach(pn=>pn.classList.toggle("active",pn.dataset.adminPanel===name));
}
function adminEmpty(msg){return '<div class="admin-empty">'+esc(msg)+'</div>';}
function adminTime(t){
  if(!t)return "";
  const d=new Date(String(t).replace(" ","T"));
  if(isNaN(d))return String(t);
  return d.toLocaleDateString("en-GB",{day:"2-digit",month:"short"})+" "+
         d.toLocaleTimeString("en-GB",{hour:"2-digit",minute:"2-digit"});
}
function adminScore(score){
  if(score==null||score==="")return '<span class="muted">—</span>';
  const v=Math.max(0,Math.min(1,Number(score)||0));
  const cls=v>=0.7?"score-high":(v>=0.3?"score-mid":"score-low");
  return '<span class="score-cell"><span class="score-track"><span class="score-fill '+cls+'" style="width:'+Math.round(v*100)+'%"></span></span><b>'+v.toFixed(3)+'</b></span>';
}
function adminLogRows(logs){
  if(!logs.length)return adminEmpty("No firewall logs yet. Run a chat or API check and it will appear here.");
  return '<table class="admin-table logs-table"><thead><tr><th>Time</th><th>Action</th><th>Score</th><th>Endpoint</th><th>Business</th><th>Reason / rules</th><th>ms</th></tr></thead><tbody>'+
    logs.map(l=>{
      const cls=l.action==="block"?"log-block":(l.action==="allow"?"log-allow":"log-other");
      const rules=Array.isArray(l.matched_rules)?l.matched_rules.join(", "):(l.matched_rules||"");
      const detail=[l.reason,rules].filter(Boolean).join(" · ");
      return '<tr><td class="nowrap muted">'+esc(adminTime(l.created_at))+'</td>'+
        '<td><span class="log-action '+cls+'">'+esc(l.action||"")+'</span></td>'+
        '<td>'+adminScore(l.score)+'</td>'+
        '<td><code class="endpoint-code">'+esc(l.endpoint||"")+'</code></td>'+
        '<td class="muted">'+esc(l.business_id||"")+'</td>'+
        '<td class="muted">'+esc(detail)+'</td>'+
        '<td class="muted">'+(l.latency_ms==null?"—":Math.round(l.latency_ms))+'</td></tr>';
    }).join("")+'</tbody></table>';
}
async function loadAdminProducts(){
  const box=$("adminProducts");if(!box)return;
  try{
    const r=await fetch("/v1/products");const d=await r.json();
    const list=d.products||[];
    if(!list.length){box.innerHTML=adminEmpty("No products in the database yet.");return;}
    box.innerHTML='<table class="admin-table products-table"><thead><tr><th>Product</th><th>Price</th><th>Stock</th><th>Status</th><th></th></tr></thead><tbody>'+
      list.map(pr=>{
        const img=(window.PRODUCT_IMAGES||{})[pr.product_id]||("/static/images/"+pr.product_id+".jpg");
        const stock=Number(pr.stock)||0;
        const status=stock<=0?'<span class="stock-pill stock-out">Out of stock</span>'
          :(stock<=15?'<span class="stock-pill stock-low-pill">Low · '+stock+' left</span>'
          :'<span class="stock-pill stock-ok">In stock</span>');
        return '<tr><td><div class="admin-product-cell"><img class="admin-thumb" src="'+img+'" alt="">'+
          '<div><b>'+esc(pr.name)+'</b><span class="muted small">'+esc(pr.product_id)+'</span></div></div></td>'+
        '<td><span class="price-input"><span>Rs</span><input class="admin-input" type="number" min="0" id="price-'+pr.product_id+'" value="'+pr.price_pkr+'"></span></td>'+
        '<td><input class="admin-input admin-input-sm" type="number" min="0" id="stock-'+pr.product_id+'" value="'+pr.stock+'"></td>'+
        '<td>'+status+'</td>'+
        '<td class="admin-save-cell"><button class="btn btn-black btn-sm btn-pill" onclick="saveAdminProduct(\''+pr.product_id+'\')">Save</button></td></tr>';
      }).join("")+'</tbody></table>';
  }catch(e){box.innerHTML=adminEmpty("Products could not be loaded.");}
}
async function saveAdminProduct(id){
  const price=Number($("price-"+id).value), stock=Number($("stock-"+id).value);
  if(!(price>=0)||!(stock>=0)){toast("Price and stock must be 0 or more");return;}
  const r=await call("/v1/admin/products/"+encodeURIComponent(id),
    {method:"PATCH",body:JSON.stringify({price_pkr:price,stock:stock})});
  if(r.status===200){toast("Saved: "+id+" — "+rs(price)+", stock "+stock);loadAdminProducts();loadProducts();}
  else toast("Save failed ("+r.status+"): "+((r.data&&r.data.detail)||"error"));
}
async function loadAdmin(){
  const sec=$("adminSection"); if(!sec) return;
  if(!key()){applyAdminMode(false);return;}
  if(isAdmin())applyAdminMode(true);
  const btn=$("adminRefreshBtn");
  if(btn){btn.disabled=true;btn.classList.add("spinning");}
  try{
    const r=await call("/v1/admin/overview");
    if(r.status!==200){localStorage.removeItem("pf_admin");applyAdminMode(false);return;}
    const d=r.data; localStorage.setItem("pf_admin","1"); applyAdminMode(true);
    const c=d.counts||{}, logs=d.logs||[];
    const stats=[
      ["businesses","Businesses","API accounts"],
      ["products","Products","In catalogue"],
      ["chunks","Vector chunks","Indexed knowledge"],
      ["logs","Total logs","Latest decisions"],
      ["blocked","Blocked","Attacks stopped"],
      ["allowed","Allowed","Safe requests"]
    ];
    $("adminCounts").innerHTML=stats.map(([k,label,sub])=>
      '<div class="admin-stat stat-'+k+'"><span class="admin-stat-label">'+label+'</span>'+
      '<b>'+esc(c[k]==null?0:c[k])+'</b><span class="admin-stat-sub">'+sub+'</span></div>').join("");
    const blocked=Number(c.blocked)||0, allowed=Number(c.allowed)||0;
    const other=Math.max(0,logs.length-blocked-allowed), total=Math.max(1,blocked+allowed+other);
    const pct=n=>Math.round(n/total*100);
    $("adminVerdict").innerHTML=
      '<div class="verdict-bar" role="img" aria-label="'+allowed+' allowed, '+blocked+' blocked">'+
      '<span class="verdict-seg seg-allow" style="width:'+pct(allowed)+'%"></span>'+
      '<span class="verdict-seg seg-other" style="width:'+pct(other)+'%"></span>'+
      '<span class="verdict-seg seg-block" style="width:'+pct(blocked)+'%"></span></div>'+
      '<div class="verdict-legend">'+
      '<span><i class="legend-dot dot-allow"></i>Allowed <b>'+allowed+'</b> ('+pct(allowed)+'%)</span>'+
      '<span><i class="legend-dot dot-other"></i>Other <b>'+other+'</b> ('+pct(other)+'%)</span>'+
      '<span><i class="legend-dot dot-block"></i>Blocked <b>'+blocked+'</b> ('+pct(blocked)+'%)</span></div>';
    $("adminRecentLogs").innerHTML=adminLogRows(logs.slice(0,6));
    loadAdminProducts();
    const biz=d.businesses||[];
    $("adminBusinesses").innerHTML=!biz.length?adminEmpty("No businesses yet."):
      '<table class="admin-table"><thead><tr><th>Business</th><th>Email</th><th>Plan</th><th>Role</th></tr></thead><tbody>'+
      biz.map(b=>{
        const initials=String(b.name||"?").trim().split(/\s+/).slice(0,2).map(w=>w[0]).join("").toUpperCase();
        return '<tr><td><div class="admin-product-cell"><span class="biz-avatar">'+esc(initials)+'</span><b>'+esc(b.name)+'</b></div></td>'+
        '<td class="muted">'+esc(b.email)+'</td>'+
        '<td><span class="plan-pill">'+esc(b.plan||"starter")+'</span></td>'+
        '<td>'+(b.is_admin?'<span class="plan-pill plan-admin">Admin</span>':'<span class="muted">Business</span>')+'</td></tr>';
      }).join("")+'</tbody></table>';
    $("adminLogs").innerHTML=adminLogRows(logs);
    const usage=d.usage||[], maxCalls=Math.max(1,...usage.map(u=>Number(u.calls)||0));
    $("adminUsage").innerHTML=!usage.length?adminEmpty("No API usage recorded yet."):
      '<table class="admin-table"><thead><tr><th>Business</th><th>Endpoint</th><th>Calls</th></tr></thead><tbody>'+
      usage.map(u=>'<tr><td class="muted">'+esc(u.business_id)+'</td>'+
        '<td><code class="endpoint-code">'+esc(u.endpoint)+'</code></td>'+
        '<td><span class="usage-cell"><span class="usage-track"><span class="usage-fill" style="width:'+Math.round((Number(u.calls)||0)/maxCalls*100)+'%"></span></span><b>'+esc(u.calls)+'</b></span></td></tr>').join("")+
      '</tbody></table>';
  }catch(e){if(!isAdmin())applyAdminMode(false);}
  finally{if(btn){btn.disabled=false;btn.classList.remove("spinning");}}
}
const _origSetSession=setSession;
setSession=function(data){_origSetSession(data);loadAdmin();};
if(isAdmin())applyAdminMode(true);
loadAdmin();

async function chatUpload(input){
 const f=input.files[0]; if(!f)return;
 openChat();
 if(!key()){bubble("Please login first to upload a document.","sys");openLogin();input.value="";return;}
 bubble("Uploaded: "+f.name,"user");
 const thinking=bubble("Scanning document for indirect injection…","bot");
 const fd=new FormData(); fd.append("file",f);
 try{
  const r=await fetch("/v1/check-document",{method:"POST",headers:{"X-API-Key":key()},body:fd});
  const d=await r.json().catch(()=>({}));
  if(r.status!==200){thinking.textContent="Upload error: "+(d.detail||r.status);input.value="";return;}
  const removed=(d.removed_summary||[]).length;
  if(d.document_suspicious||removed){
    thinking.textContent="Indirect injection detected in "+f.name+". "+removed+" malicious chunk(s) removed before reaching the chatbot. Safe text: "+(d.sanitized_text||"").slice(0,300);
    setVerdict("INDIRECT INJECTION BLOCKED  removed "+removed,"verdict-block");
  }else{
    thinking.textContent="Document clean. "+(d.chunks||[]).length+" chunk(s) scanned, no injection found. Safe text: "+(d.sanitized_text||"").slice(0,300);
    setVerdict("DOCUMENT ALLOWED  chunks "+(d.chunks||[]).length,"verdict-allow");
  }
 }catch(e){thinking.textContent="Upload failed, try again.";}
 input.value="";
}
