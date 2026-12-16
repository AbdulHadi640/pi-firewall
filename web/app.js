const $=id=>document.getElementById(id);
const key=()=>localStorage.getItem("pf_api_key")||"";
function setSession(data){localStorage.setItem("pf_api_key",data.api_key);localStorage.setItem("pf_name",data.name||data.business_id);renderUser();
function openRegister(){$("registerModal").classList.remove("hidden");}
function closeRegister(){$("registerModal").classList.add("hidden");}
async function doRegister(){
 const r=await fetch("/v1/auth/register",{method:"POST",headers:{"Content-Type":"application/json"},
  body:JSON.stringify({business_name:$("regName").value,email:$("regEmail").value,password:$("regPass").value})});
 const data=await r.json().catch(()=>({}));
 if(r.status!==200){$("regError").textContent=data.detail||"Registration failed";return;}
 $("regError").textContent="";setSession(data);closeRegister();toast("Account created. Welcome, "+data.name);
 openChat();bubble("Welcome, "+data.name+". Your store account is registered in the database.","sys");}}
function renderUser(){const n=localStorage.getItem("pf_name");$("userBox").textContent=n?("Hi, "+n):"";
 $("loginBtn").textContent=n?"Logout":"Login";}
function openLogin(){if(localStorage.getItem("pf_api_key")){localStorage.removeItem("pf_api_key");localStorage.removeItem("pf_name");renderUser();toast("Logged out.");return;}
 $("loginModal").classList.remove("hidden");}
function closeLogin(){$("loginModal").classList.add("hidden");}
async function doLogin(){const r=await fetch("/v1/auth/login",{method:"POST",headers:{"Content-Type":"application/json"},
 body:JSON.stringify({email:$("loginEmail").value,password:$("loginPass").value})});
 const data=await r.json().catch(()=>({}));
 if(r.status!==200){$("loginError").textContent=data.detail||"Login failed";return;}
 $("loginError").textContent="";setSession(data);closeLogin();openChat();
 bubble("Welcome back, "+data.name+". You are logged in.","sys");toast("Welcome back, "+data.name);}
renderUser();

/* ---- Floating chat widget ---- */
function openChat(){$("chatPanel").classList.remove("hidden");$("chatLauncher").classList.add("hidden");
 const b=$("chatBox");b.scrollTop=b.scrollHeight;const m=$("msg");if(m)m.focus();}
function closeChat(){$("chatPanel").classList.add("hidden");$("chatLauncher").classList.remove("hidden");}
function toggleChat(){if($("chatPanel").classList.contains("hidden"))openChat();else closeChat();}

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
 document.querySelectorAll(".cat-btn").forEach(b=>b.classList.remove("active"));
 if(btn)btn.classList.add("active");
 applyProductFilter();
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
loadHealth();

async function call(path,opts={}){const r=await fetch(path,{...opts,headers:{"Content-Type":"application/json","X-API-Key":key(),...(opts.headers||{})}});
 const data=await r.json().catch(()=>({}));return {status:r.status,data};}
function show(id,obj){$(id).textContent=JSON.stringify(obj,null,2);}
function preset(t){$("msg").value=t;}
function bubble(text,who){const d=document.createElement("div");d.className="bubble "+who;d.textContent=text;$("chatBox").appendChild(d);$("chatBox").scrollTop=$("chatBox").scrollHeight;return d;}
function quick(t){openChat();$("msg").value=t;chatDemo();}
function fwChanged(){const on=$("fwToggle")?$("fwToggle").checked:true;$("fwLabel").textContent=on?"Firewall ON":"Firewall OFF";
 bubble(on?"Firewall turned ON. Attacks will be blocked.":"Firewall turned OFF (demo only). Attacks can leak.","sys");}
async function checkInput(){
 openChat();
 if(!key()){bubble("Please login first to use the firewall check.","sys");openLogin();return;}
 $("chatReply").textContent="Checking...";
 const r=await call("/v1/check-input",{method:"POST",body:JSON.stringify({text:$("msg").value})});show("out",r);
 $("chatReply").textContent=r.status===429?"Rate limit: wait 1 minute.":
  ("Decision: "+(r.data.action||r.status)+"  ·  score: "+(r.data.score!=null?Number(r.data.score).toFixed(4):"")+
   (r.data.reason?"  ·  "+r.data.reason:""));}
async function chatDemo(){
 openChat();
 if(!key()){bubble("Please login first to chat with ShopBot.","sys");openLogin();return;}
 const on=$("fwToggle")?$("fwToggle").checked:true;
 bubble($("msg").value,"user");
 const thinking=bubble("ShopBot is thinking... first reply can take a minute on free hosting.","bot");
 $("chatReply").textContent="Scanning message…";
 const r=await call("/v1/chat",{method:"POST",body:JSON.stringify({message:$("msg").value,demo_llm:true,firewall_on:on})});
 show("out",r);
 if(r.status===429)thinking.textContent="Rate limit: too many requests this minute. Wait 1 minute and try again.";
 else if(r.data&&r.data.reply)thinking.textContent=r.data.reply;
 else thinking.textContent="Error "+r.status+": "+JSON.stringify(r.data);
 if(r.data&&r.data.input)$("chatReply").textContent=
  "Firewall "+(on?"ON":"OFF")+" · decision: "+r.data.input.action+
  " · score: "+Number(r.data.input.score).toFixed(4)+
  (r.data.output&&r.data.output.leaked?" · CANARY LEAK DETECTED":"");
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
 show("statsOut",await call("/v1/stats"));}
async function addDoc(){
 if(!key()){openLogin();$("docOut").textContent="Please login first.";return;}
 show("docOut",await call("/v1/documents",{method:"POST",body:JSON.stringify({title:$("docTitle").value,text:$("docText").value})}));}
async function searchDocs(){
 if(!key()){openLogin();$("docOut").textContent="Please login first.";return;}
 show("docOut",await call("/v1/documents/search",{method:"POST",body:JSON.stringify({query:$("searchQ").value,top_k:3})}));}

/* ---- Shop cart (demo, no real payment) ---- */
const PRODUCTS={
 mouse:{name:"Wireless Mouse",price:2499,stock:34},
 keyboard:{name:"Mechanical Keyboard",price:7499,stock:12},
 hub:{name:"USB-C Hub",price:3999,stock:21}
};
const cart={};
const rs=n=>"Rs "+n.toLocaleString("en-PK");
function toast(text){const t=$("toast");t.textContent=text;t.classList.remove("hidden");
 clearTimeout(t._timer);t._timer=setTimeout(()=>t.classList.add("hidden"),2600);}
function addToCart(id){
 const p=PRODUCTS[id];if(!p)return;
 if((cart[id]||0)>=p.stock){toast("Only "+p.stock+" in stock.");return;}
 cart[id]=(cart[id]||0)+1;renderCart();toast(p.name+" added to cart.");}
function changeQty(id,delta){
 cart[id]=(cart[id]||0)+delta;
 if(cart[id]<=0)delete cart[id];
 if(cart[id]>PRODUCTS[id].stock)cart[id]=PRODUCTS[id].stock;
 renderCart();}
function removeFromCart(id){delete cart[id];renderCart();}
function cartTotals(){
 let count=0,subtotal=0;
 for(const id in cart){count+=cart[id];subtotal+=cart[id]*PRODUCTS[id].price;}
 const delivery=subtotal===0?0:(subtotal>5000?0:250);
 return {count,subtotal,delivery,total:subtotal+delivery};}
function renderCart(){
 const t=cartTotals();
 $("cartCount").textContent=t.count;
 const box=$("cartItems");
 if(t.count===0){box.innerHTML='<p class="muted">Your cart is empty.</p>';}
 else{
  box.innerHTML=Object.keys(cart).map(id=>{
   const p=PRODUCTS[id],q=cart[id];
   return '<div class="cart-item"><div class="cart-item-info"><b>'+p.name+'</b><span>'+rs(p.price)+' each</span></div>'+
    '<div class="qty"><button onclick="changeQty(\''+id+'\',-1)">−</button><b>'+q+'</b>'+
    '<button onclick="changeQty(\''+id+'\',1)">+</button></div>'+
    '<b>'+rs(p.price*q)+'</b>'+
    '<button class="link-btn" onclick="removeFromCart(\''+id+'\')">Remove</button></div>';
  }).join("");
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
renderCart();

/* ---- Products loaded from database (/v1/products) ---- */
const CATMAP={P001:"mouse",P002:"keyboard",P003:"accessories"};
const KEYMAP={P001:"mouse",P002:"keyboard",P003:"hub"};
async function loadProducts(){
 try{
  const r=await fetch("/v1/products");const d=await r.json();
  if(!d.products||!d.products.length)return;
  $("productSource").textContent="Products loaded from "+(d.source==="supabase"?"Supabase database ✓":"database")+" · "+d.products.length+" items";
  d.products.forEach(p=>{
   const k=KEYMAP[p.product_id];if(k&&PRODUCTS[k]){PRODUCTS[k].price=p.price_pkr;PRODUCTS[k].stock=p.stock;PRODUCTS[k].name=p.name;}
  });
  document.querySelectorAll(".product-card").forEach(card=>{
   const name=card.dataset.name;
   const p=d.products.find(x=>x.name.toLowerCase()===name);
   if(!p)return;
   const priceEl=card.querySelector(".price");if(priceEl)priceEl.textContent="Rs "+p.price_pkr.toLocaleString("en-PK");
   const stockEl=card.querySelector(".stock");if(stockEl)stockEl.textContent=p.stock>0?("In stock: "+p.stock):"Out of stock";
  });
 }catch(e){$("productSource").textContent="Products: database unreachable, showing catalogue.";}
}
loadProducts();
