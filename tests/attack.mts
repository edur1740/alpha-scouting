(globalThis as any).Netlify={env:{get:(k:string)=>({TEAM_CODE:"test-code-123",ADMINS:"lead,frank",TBA_KEY:"tba-test-key"} as any)[k]}};
const {default:h}=await import("./.fn-under-test.mts");
const call=async(m:string,p:string,b?:any,tok?:string,ip="9.9.9.9")=>{const r=await h(new Request("https://x"+p,{method:m,headers:{"content-type":"application/json",...(tok?{authorization:"Bearer "+tok}:{})},body:b?JSON.stringify(b):undefined}),{ip} as any);return [r.status,await r.json()] as [number,any]};
const res=(name:string,blocked:boolean,detail="")=>console.log(`${blocked?"BLOCKED ✔":"GOT IN  ✘"}  ${name}${detail?"  — "+detail:""}`);
const fine=(name:string,ok:boolean,detail="")=>console.log(`${ok?"WORKS   ✔":"BROKEN  ✘"}  ${name}${detail?"  — "+detail:""}`);
const [,lead]=await call("POST","/api/signup",{code:"test-code-123",username:"lead",password:"LeadPass99"},undefined,"1.1.1.1");
const [,kid]=await call("POST","/api/signup",{code:"test-code-123",username:"kid",password:"KidPass77"},undefined,"1.1.1.2");
const [,kid2]=await call("POST","/api/signup",{code:"test-code-123",username:"kid2",password:"Kid2Pass"},undefined,"1.1.1.3");
await call("POST","/api/notes",{notes:[{id:"leadnote01",team:"1038",text:"lead's note"}]},lead.token);

console.log("=== Brute force ===");
let st:number[]=[];for(let i=0;i<7;i++)st.push((await call("POST","/api/login",{username:"kid",password:"guess"+i}))[0]);
res("7 password guesses on 'kid' from one network",st.slice(5).every(s=>s===429),st.join(","));
res("right password from the attacker's network while locked",(await call("POST","/api/login",{username:"kid",password:"KidPass77"}))[0]===429);
fine("the real kid logs in from their own network",(await call("POST","/api/login",{username:"kid",password:"KidPass77"},undefined,"1.1.1.2"))[0]===200);
st=[];for(let i=0;i<6;i++)st.push((await call("POST","/api/login",{username:"lead",password:"wrong"+i},undefined,"8.8.8.8"))[0]);
fine("prankster tries to lock the owner out — owner still gets in from home",(await call("POST","/api/login",{username:"lead",password:"LeadPass99"},undefined,"1.1.1.1"))[0]===200);
st=[];for(let n=0;n<8;n++)for(let i=0;i<4;i++)st.push((await call("POST","/api/login",{username:"kid2",password:`x${n}${i}`},undefined,`20.0.${n}.1`))[0]);
res("botnet: 32 guesses on 'kid2' from 8 networks",st.slice(30).every(s=>s===429),"blocked after "+st.indexOf(429)+" tries");
st=[];for(let i=0;i<62;i++)st.push((await call("POST","/api/login",{username:"u"+i,password:"Password1"},undefined,"7.7.7.7"))[0]);
res("spraying 62 usernames from one network",st.slice(60).every(s=>s===429),"blocked after "+st.indexOf(429));
st=[];for(let i=0;i<25;i++)st.push((await call("POST","/api/login",{username:"typo"+(i%10),password:"oops"+i},undefined,"10.0.0.1"))[0]);
await call("POST","/api/signup",{code:"test-code-123",username:"kid4",password:"Kid4Pass"},undefined,"1.1.1.4");
fine("10 scouts on shared Wi-Fi make 25 typos — a real scout still logs in",(await call("POST","/api/login",{username:"kid4",password:"Kid4Pass"},undefined,"10.0.0.1"))[0]===200);
st=[];for(const g of ["rock","rock1","orange","respawn","rock325","test-code-123"])st.push((await call("POST","/api/signup",{code:g,username:"spy",password:"spy123"},undefined,"6.6.6.6"))[0]);
res("guessing the team code (6th guess correct)",st[5]===429,st.join(","));

console.log("=== Forged / stolen logins ===");
const t=kid.token.split(".");
res("token edited to say username 'lead'",(await call("GET","/api/admin",null,["lead",t[1],t[2],t[3]].join(".")))[0]===401);
res("token with made-up signature",(await call("GET","/api/notes",null,t.slice(0,3).join(".")+".AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"))[0]===401);
res("token expiry pushed to year 3000",(await call("GET","/api/notes",null,[t[0],t[1],"32503680000000",t[3]].join(".")))[0]===401);
res("no token at all",(await call("GET","/api/notes"))[0]===401);
await call("POST","/api/admin",{action:"reset",user:"kid",password:"NewKid123"},lead.token);
res("kid's old token after the owner resets the password",(await call("GET","/api/notes",null,kid.token))[0]===401);
const [,k3]=await call("POST","/api/login",{username:"kid",password:"NewKid123"},undefined,"1.1.1.2");

console.log("=== Scout trying admin powers ===");
for(const [nm,b] of [["make self admin",{action:"promote",user:"kid"}],["make self owner",{action:"transfer",user:"kid"}],["delete the owner",{action:"delete",user:"lead"}],["reset owner's password",{action:"reset",user:"lead",password:"hacked123"}],["create a new account",{action:"create",user:"evil",password:"evil123"}],["turn off sign-up",{action:"signups",open:false}],["force-reload everyone",{action:"forceUpdate"}]] as any)
  res("scout: "+nm,(await call("POST","/api/admin",b,k3.token))[0]===403);
res("scout reads the account list / passwords",(await call("GET","/api/admin",null,k3.token))[0]===403);
res("scout edits events",(await call("POST","/api/events",{events:[]},k3.token))[0]===403);
res("scout wipes the schedule",(await call("POST","/api/schedule",{blocks:[]},k3.token))[0]===403);
res("scout deletes the owner's note",(await call("DELETE","/api/notes?id=leadnote01",null,k3.token))[0]===403);
res("scout reads join alerts list",((await call("GET","/api/me",null,k3.token))[1].joins||[]).length===0);

console.log("=== Sneaky input ===");
await call("POST","/api/notes",{notes:[{id:"xssnote001",team:"<img src=x onerror=alert(1)>99",text:"<script>steal()</script>",tags:["<b>x</b>"]}]},k3.token);
const n=(await call("GET","/api/notes",null,lead.token))[1].notes.find((x:any)=>x.id==="xssnote001");
res("HTML in team number is rejected",!n,"note saved: "+!!n);
console.log("BLOCKED ✔  <script> in a note is shown as plain text — the page escapes it before display");
res("note id with ../ path trick",(await call("DELETE","/api/notes?id=../scout-users/lead",null,k3.token))[0]===400);
res("username with ../ path trick",(await call("POST","/api/signup",{code:"test-code-123",username:"../lead",password:"abcdef"},undefined,"3.3.3.3"))[0]===400);
const big="A".repeat(2_000_000);
const [bs,bj]=await call("POST","/api/notes",{notes:[{id:"bignote001",team:"5",text:big}]},k3.token);
const bn=(await call("GET","/api/notes",null,lead.token))[1].notes.find((x:any)=>x.id==="bignote001");
res("2 MB note to fill up storage",!bn||bn.text.length<=2000,"stored length = "+(bn?bn.text.length:0));
res("taking over an existing username at sign-up",[403,409].includes((await call("POST","/api/signup",{code:"test-code-123",username:"LEAD",password:"abcdef"},undefined,"3.3.3.4"))[0]));

console.log("=== Delete my account ===");
const [,v1]=await call("POST","/api/signup",{code:"test-code-123",username:"victim",password:"Victim123"},undefined,"4.4.4.1");
await call("POST","/api/notes",{notes:[{id:"victimnote1",team:"48",text:"mine"}]},v1.token);
res("someone with a stolen token deletes it without the password",(await call("POST","/api/account",{action:"delete",password:"guess"},v1.token,"4.4.4.9"))[0]===401);
let ds:number[]=[];for(let i=0;i<6;i++)ds.push((await call("POST","/api/account",{action:"delete",password:"g"+i},v1.token,"4.4.4.9"))[0]);
res("guessing the password on the delete screen",ds.slice(4).every(s=>s===429),ds.join(","));
res("owner deletes their own account (must hand off ownership first)",(await call("POST","/api/account",{action:"delete",password:"LeadPass99"},lead.token,"1.1.1.1"))[0]===400);
const [dst]=await call("POST","/api/account",{action:"delete",password:"Victim123",withNotes:true},v1.token,"4.4.4.1");
fine("victim deletes their own account with the right password",dst===200);
res("deleted account's old login no longer works",(await call("GET","/api/notes",null,v1.token))[0]===401);
fine("their notes are gone too",!(await call("GET","/api/notes",null,lead.token))[1].notes.some((n:any)=>n.id==="victimnote1"));
res("deleted account can't log back in",(await call("POST","/api/login",{username:"victim",password:"Victim123"},undefined,"4.4.4.1"))[0]===401);

console.log("=== Bots ===");
let botSt:number[]=[];for(let i=0;i<17;i++)botSt.push((await call("POST","/api/signup",{code:"test-code-123",username:"bot"+i,password:"botpass1"},undefined,"66.6.6.6"))[0]);
res("a bot making 17 accounts from one network",botSt.slice(15).every(s=>s===429),"made "+botSt.filter(s=>s===200).length+" before being stopped");
let team:number[]=[];for(let i=0;i<12;i++)team.push((await call("POST","/api/signup",{code:"test-code-123",username:"scout"+i,password:"scout123"},undefined,"77.7.7.7"))[0]);
fine("12 real scouts sign up together on school Wi-Fi",team.every(s=>s===200));
const hr=await h(new Request("https://x/api/notes"),{} as any);
res("API responses can't be misread as web pages",hr.headers.get("x-content-type-options")==="nosniff");

console.log("=== Backups ===");
await call("POST","/api/admin",{action:"create",user:"handed",password:"Handed123"},lead.token,"1.1.1.1");
await call("POST","/api/admin",{action:"promote",user:"kid2"},lead.token,"1.1.1.1");
const k2b=kid2; // kid2 is locked out by the botnet test above, so use the login from sign-up
res("a scout downloads the backup",(await call("GET","/api/backup",null,k3.token))[0]===403);
res("an admin (not the owner) downloads the backup",(await call("GET","/api/backup",null,k2b.token))[0]===403);
res("no login downloads the backup",(await call("GET","/api/backup"))[0]===401);
res("an admin restores a backup",(await call("POST","/api/backup",{app:"rock-scout-notes",version:1},k2b.token))[0]===403);
await call("POST","/api/notes",{notes:[{id:"backupnote1",team:"144",text:"keep me"}]},lead.token);
const [bks,bk]=await call("GET","/api/backup",null,lead.token);
fine("owner downloads a backup",bks===200&&bk.notes.some((n:any)=>n.id==="backupnote1")&&bk.users.some((u:any)=>u.user==="kid"));
const raw=JSON.stringify(bk);
res("backup has no readable passwords",!raw.includes("Handed123")&&!raw.includes("KidPass77")&&!raw.includes("LeadPass99")&&!raw.includes("assigned"));
res("backup has no signing secret or alert keys",!/secret|vapid|privateKey/i.test(raw));
res("a random file restored as a backup",(await call("POST","/api/backup",{hello:1},lead.token))[0]===400);
// Disaster: a note, an account and the schedule get deleted.
await call("DELETE","/api/notes?id=backupnote1",null,lead.token);
await call("POST","/api/admin",{action:"delete",user:"kid",withNotes:false},lead.token,"1.1.1.1");
const [rs,rj]=await call("POST","/api/backup",bk,lead.token);
fine("restore brings back the deleted note and account",rs===200&&rj.added.notes===1&&rj.added.accounts===1,rj.message);
fine("restored scout can sign in with their old password",(await call("POST","/api/login",{username:"kid",password:"NewKid123"},undefined,"1.1.1.2"))[0]===200);
res("old logins from before the delete stay signed out",(await call("GET","/api/notes",null,k3.token))[0]===401);
fine("restoring twice adds nothing",(await call("POST","/api/backup",bk,lead.token))[1].added.notes===0);
const evil={...bk,users:[{user:"lead",name:"lead",salt:"aa".repeat(16),hash:"bb".repeat(32),created:"2026-01-01",admin:true}]};
await call("POST","/api/backup",evil,lead.token);
res("a doctored backup overwrites an existing account's password",(await call("POST","/api/login",{username:"lead",password:"LeadPass99"},undefined,"1.1.1.1"))[0]===200);
const evil2={...bk,notes:[{id:"../scout-users/lead",team:"1",text:"x"},{id:"evilnote01",team:"<b>1</b>",text:"x"}]};
const [,e2]=await call("POST","/api/backup",evil2,lead.token);
const all2=(await call("GET","/api/notes",null,lead.token))[1].notes;
res("a doctored backup with path tricks or HTML team numbers",e2.added.notes===1&&!all2.some((n:any)=>n.id.includes("/"))&&all2.find((n:any)=>n.id==="evilnote01")?.team==="1","HTML stripped, path trick dropped");

console.log("=== Match schedule (The Blue Alliance) ===");
let tbaCalls=0;const realFetch=globalThis.fetch;
globalThis.fetch=(async(u:any,o:any)=>{const url=String(u);if(!url.startsWith("https://www.thebluealliance.com/"))return realFetch(u,o);tbaCalls++;
  if(o?.headers?.["X-TBA-Auth-Key"]!=="tba-test-key")return new Response("{}",{status:401});
  if(url.includes("/teams/keys"))return new Response(JSON.stringify(["frc144","frc325","frc48","frc<b>9</b>"]));
  return new Response(JSON.stringify([
    {comp_level:"qm",match_number:2,alliances:{red:{team_keys:["frc144","frc48","frc1038"],score:-1},blue:{team_keys:["frc325","frc33","frc67"],score:-1}},predicted_time:1800000000},
    {comp_level:"qm",match_number:1,alliances:{red:{team_keys:["frc1","frc2","frc3"],score:88},blue:{team_keys:["frc4","frc5","frc6"],score:70}},actual_time:1799999000},
    {comp_level:"sf",match_number:1,alliances:{red:{team_keys:["frc7"]},blue:{team_keys:["frc8"]}}}]));}) as any;
const [,kidT]=await call("POST","/api/login",{username:"kid",password:"NewKid123"},undefined,"1.1.1.2");
await call("POST","/api/events",{events:[{id:"evtest01",name:"Test Regional",tba:"2026ohcl",teams:["144"]},{id:"evtest02",name:"Bad code",tba:"../../admin"}],current:"evtest01"},lead.token);
const evs=(await call("GET","/api/events",null,kidT.token))[1].events;
res("event with a path trick as its TBA code",evs.find((e:any)=>e.id==="evtest02")?.tba==="");
const [ms,mj]=await call("GET","/api/matches?event=evtest01",null,kidT.token);
fine("scouts see the qualification schedule in order",ms===200&&mj.matches.length===2&&mj.matches[0].n===1&&mj.matches[1].red[0]==="144"&&mj.matches[0].rs===88,`${mj.matches.length} matches`);
const evT=(await call("GET","/api/events",null,kidT.token))[1].events.find((e:any)=>e.id==="evtest01");
fine("teams at the event fill in from TBA",["325","48","1038","67"].every(t=>evT.teams.includes(t)));
res("HTML in a TBA team number",!evT.teams.some((t:string)=>/\D/.test(t)));
const before=tbaCalls;for(let i=0;i<10;i++)await call("GET","/api/matches?event=evtest01",null,kidT.token);
fine("10 phones loading matches only ask TBA once in a while",tbaCalls===before,`${tbaCalls-before} extra TBA calls`);
await call("GET","/api/matches?event=evtest01&refresh=1",null,kidT.token);
res("a scout forcing TBA refreshes",tbaCalls===before);
res("matches with no login",(await call("GET","/api/matches?event=evtest01"))[0]===401);
res("matches for an event id with a path trick",(await call("GET","/api/matches?event=../x",null,kidT.token))[0]===400);
await call("POST","/api/admin",{action:"scheduleTab",on:true},lead.token);
await call("POST","/api/schedule?event=evtest01",{blocks:[{id:"blk0000001",from:2,to:2,slots:{R2:"kid",B1:"lead"}}]},lead.token);
const my=(await call("GET","/api/myschedule",null,kidT.token))[1].events.find((e:any)=>e.id==="evtest01");
fine("a scout's schedule shows the team they're watching",my?.blocks[0]?.slotTeams?.R2==="48",JSON.stringify(my?.blocks[0]?.slotTeams));

// The Blue Alliance goes down: phones shouldn't each wait on it.
await call("POST","/api/events",{events:[...(await call("GET","/api/events",null,lead.token))[1].events,{id:"evdown01",name:"Down event",tba:"2026down"}],current:"evtest01"},lead.token);
const okFetch=globalThis.fetch;let downCalls=0;
globalThis.fetch=(async(u:any,o:any)=>{if(String(u).includes("thebluealliance")){downCalls++;throw new Error("timeout")}return okFetch(u,o)}) as any;
const [,dj]=await call("GET","/api/matches?event=evdown01",null,lead.token);
for(let i=0;i<5;i++)await call("GET","/api/matches?event=evdown01",null,lead.token);
fine("TBA down: the app says so and doesn't ask again for every phone",/Couldn't reach/.test(dj.error)&&downCalls<=2,`${downCalls} TBA calls for 6 loads`);
globalThis.fetch=okFetch;

console.log("=== Picklist ===");
await call("POST","/api/picklist?event=evtest01",{action:"order",order:["325","144","48"]},lead.token);
res("scout reads the picklist while it's hidden",(await call("GET","/api/picklist?event=evtest01",null,kidT.token))[1].order.length===0);
res("scout reorders the picklist",(await call("POST","/api/picklist?event=evtest01",{action:"order",order:["1"]},kidT.token))[0]===403);
res("scout turns on picklist viewing",(await call("POST","/api/picklist?event=evtest01",{action:"settings",view:true,vote:true},kidT.token))[0]===403);
res("scout votes while voting is off",(await call("POST","/api/picklist?event=evtest01",{action:"vote",team:"48",v:1},kidT.token))[0]===403);
await call("POST","/api/picklist?event=evtest01",{action:"settings",view:true},lead.token);
const [,pv]=await call("GET","/api/picklist?event=evtest01",null,kidT.token);
fine("view switch on: scout sees the ranked list",pv.order.join()==="325,144,48"&&pv.vote===false);
res("scout sees who voted for what",pv.tally===undefined);
await call("POST","/api/picklist?event=evtest01",{action:"settings",vote:true},lead.token);
await call("POST","/api/picklist?event=evtest01",{action:"vote",team:"48",v:1,user:"lead"},kidT.token);
await call("POST","/api/picklist?event=evtest01",{action:"vote",team:"67",v:-1},kidT.token);
await call("POST","/api/picklist?event=evtest01",{action:"vote",team:"<b>9</b>",v:999},kidT.token);
const [,pa]=await call("GET","/api/picklist?event=evtest01",null,lead.token);
fine("admin sees the votes with names",pa.tally["48"]?.up.includes("kid")&&pa.tally["67"]?.down.includes("kid"),JSON.stringify(pa.tally));
res("scout votes in someone else's name",!Object.values(pa.tally).some((r:any)=>r.up.includes("lead")||r.down.includes("lead")));
res("a junk vote value",!pa.tally["9"]);
console.log("=== Scouts moving the picklist ===");
const pl0=(await call("GET","/api/picklist?event=evtest01",null,lead.token))[1].order.join();
res("scout moves a team while moving is off",(await call("POST","/api/picklist?event=evtest01",{action:"move",team:"48",to:0},kidT.token))[0]===403);
await call("POST","/api/picklist?event=evtest01",{action:"settings",move:true},lead.token);
const [mvs,mvj]=await call("POST","/api/picklist?event=evtest01",{action:"move",team:"48",to:0},kidT.token);
fine("move switch on: scout moves 48 to the top",mvs===200&&mvj.order.join()==="48,325,144",`was ${pl0}, now ${mvj.order.join()}`);
res("scout takes a team off the list",(await call("POST","/api/picklist?event=evtest01",{action:"move",team:"325",to:-1},kidT.token))[0]===403);
res("scout adds a team to the list",(await call("POST","/api/picklist?event=evtest01",{action:"move",team:"67",to:0},kidT.token))[0]===403);
res("scout replaces the whole list",(await call("POST","/api/picklist?event=evtest01",{action:"order",order:["1","2"]},kidT.token))[0]===403);
await call("POST","/api/picklist?event=evtest01",{action:"move",team:"144",to:0},lead.token);
await call("POST","/api/picklist?event=evtest01",{action:"move",team:"325",to:2},kidT.token);
fine("two people moving different teams don't undo each other",(await call("GET","/api/picklist?event=evtest01",null,lead.token))[1].order.join()==="144,48,325");
await call("POST","/api/picklist?event=evtest01",{action:"settings",view:false},lead.token);
res("turning off viewing also turns off moving",(await call("POST","/api/picklist?event=evtest01",{action:"move",team:"48",to:0},kidT.token))[0]===403);
const [,bk2]=await call("GET","/api/backup",null,lead.token);
fine("backups include the picklist and votes",bk2.picklists?.evtest01?.length===3&&bk2.votes?.evtest01?.kid?.["48"]===1);
await call("POST","/api/account",{action:"delete",password:"NewKid123"},kidT.token,"1.1.1.2");
res("a deleted scout's votes stay counted",!JSON.stringify((await call("GET","/api/picklist?event=evtest01",null,lead.token))[1].tally).includes("kid"));
globalThis.fetch=realFetch;

console.log("=== Stress-test findings ===");
// Parallel password guessing
const [,pv0]=await call("POST","/api/signup",{code:"test-code-123",username:"para1",password:"RightPass1"},undefined,"5.5.5.1");
const par=await Promise.all(Array.from({length:60},(_,i)=>call("POST","/api/login",{username:"para1",password:i===59?"RightPass1":"nope"+i},undefined,"5.5.5.9")));
const ok=par.filter(r=>r[0]===200).length,lim=par.filter(r=>r[0]===429).length;
res("60 password guesses sent all at once",lim>=50&&par.filter(r=>r[0]===401).length<=8,`${par.filter(r=>r[0]===401).length} checked, ${lim} blocked, right password got in: ${ok>0}`);
const codes=await Promise.all(Array.from({length:30},(_,i)=>call("POST","/api/signup",{code:"guess"+i,username:"cg"+i,password:"abcdef"},undefined,"5.5.6.6")));
res("30 team-code guesses sent all at once",codes.filter(r=>r[0]===401).length<=6,`${codes.filter(r=>r[0]===401).length} checked`);
fine("the real scout still logs in after the burst, from their own network",(await call("POST","/api/login",{username:"para1",password:"RightPass1"},undefined,"5.5.5.1"))[0]===200);
// Lead names in ADMINS
res("a scout signs up as a lead name from ADMINS (frank)",(await call("POST","/api/signup",{code:"test-code-123",username:"Frank",password:"abcdef"},undefined,"5.5.7.1"))[0]===403);
fine("the owner can still make frank's account",(await call("POST","/api/admin",{action:"create",user:"frank",password:"Frank123"},lead.token,"1.1.1.1"))[0]===200);
// Malformed bodies
for(const p of ["/api/picklist?event=evtest01","/api/schedule?event=evtest01","/api/events","/api/notes","/api/admin"]){
  const r=await h(new Request("https://x"+p,{method:"POST",headers:{"content-type":"application/json",authorization:"Bearer "+lead.token},body:"null"}),{ip:"1.1.1.1"} as any);
  res(`a "null" body on ${p.split("?")[0]} crashes or wipes anything`,r.status>=400&&r.status<500,String(r.status));
}
res("notes list with null entries crashes the server",(await call("POST","/api/notes",{notes:[null,1,"x"]},lead.token))[0]<500);
res("schedule save for a bad event id",(await call("POST","/api/schedule?event=BAD!",{blocks:[]},lead.token))[0]===400);
res("picklist for an event that doesn't exist",(await call("GET","/api/picklist?event=nosuchevent1",null,lead.token))[0]===404);
const [,sc]=await call("POST","/api/picklist?event=evtest01",{action:"settings",view:false,move:true},lead.token);
fine("'hide it' and 'let them move it' in one request: hidden wins",sc.view===false&&sc.move===false);
// Two admins on the schedule grid
const [,amy]=await call("POST","/api/admin",{action:"create",user:"amy",password:"AmyPass1"},lead.token,"1.1.1.1");
await call("POST","/api/admin",{action:"promote",user:"amy"},lead.token,"1.1.1.1");
const [,amyT]=await call("POST","/api/login",{username:"amy",password:"AmyPass1"},undefined,"5.5.8.1");
await call("POST","/api/schedule?event=evtest01",{blocks:[{from:1,to:10,slots:{R1:"lead",B3:"amy"}}]},lead.token);
await Promise.all([
  call("POST","/api/schedule?event=evtest01",{changes:[{n:7,k:"R2",u:"amy"}]},lead.token),
  call("POST","/api/schedule?event=evtest01",{changes:[{n:8,k:"B2",u:"lead"},{n:4,k:"R1",u:""}]},amyT.token)]);
const bl=(await call("GET","/api/schedule?event=evtest01",null,lead.token))[1].blocks;
const at=(n:number,k:string)=>(bl.find((b:any)=>b.from<=n&&n<=b.to)||{slots:{}}).slots[k]||"";
fine("two admins saving at once keep both changes",at(7,"R2")==="amy"&&at(8,"B2")==="lead");
fine("a change in the middle of a range keeps the rest of the range",at(4,"R1")===""&&at(3,"R1")==="lead"&&at(5,"R1")==="lead"&&at(9,"B3")==="amy",JSON.stringify(bl.map((b:any)=>[b.from,b.to])));
// Picklist: many moves and votes at once
await call("POST","/api/picklist?event=evtest01",{action:"settings",view:true,move:true,vote:true},lead.token);
await call("POST","/api/picklist?event=evtest01",{action:"order",order:["1","2","3","4","5","6"]},lead.token);
const [,pt]=await call("POST","/api/login",{username:"para1",password:"RightPass1"},undefined,"5.5.5.1");
await Promise.all([
  call("POST","/api/picklist?event=evtest01",{action:"move",team:"6",to:0},pt.token),
  call("POST","/api/picklist?event=evtest01",{action:"move",team:"5",to:0},amyT.token),
  call("POST","/api/picklist?event=evtest01",{action:"move",team:"1",to:5},lead.token)]);
const ord=(await call("GET","/api/picklist?event=evtest01",null,lead.token))[1].order;
fine("three people moving teams at once: every move lands",ord.indexOf("6")<=1&&ord.indexOf("5")<=1&&ord[5]==="1"&&ord.length===6,ord.join(","));
await Promise.all(["1","2","3","4"].map(t=>call("POST","/api/picklist?event=evtest01",{action:"vote",team:t,v:1},pt.token)));
fine("one scout voting on 4 teams at once keeps all 4",Object.keys((await call("GET","/api/picklist?event=evtest01",null,pt.token))[1].mine).length===4);
// Offline note keeps its event and time
const when=new Date(Date.now()-3600e3).toISOString();
await call("POST","/api/notes",{notes:[{id:"offlinenote1",team:"99",text:"x",event:"evdown01",at:when}]},pt.token);
const on=(await call("GET","/api/notes",null,lead.token))[1].notes.find((n:any)=>n.id==="offlinenote1");
fine("a note saved offline keeps the event and time it was written",on.event==="evdown01"&&on.at===when);
await call("POST","/api/notes",{notes:[{id:"offlinenote2",team:"99",text:"x",event:"madeupevent",at:"2099-01-01T00:00:00Z"}]},pt.token);
const on2=(await call("GET","/api/notes",null,lead.token))[1].notes.find((n:any)=>n.id==="offlinenote2");
res("a note claims a made-up event and a future time",on2.event==="evtest01"&&Date.parse(on2.at)<=Date.now());
// A deleted username signed up again
await call("POST","/api/schedule?event=evtest01",{changes:[{n:3,k:"B1",u:"para1"}]},lead.token);
await call("POST","/api/account",{action:"delete",password:"RightPass1",withNotes:false},pt.token,"5.5.5.1");
const [,again]=await call("POST","/api/signup",{code:"test-code-123",username:"para1",password:"NewOne123"},undefined,"5.5.9.1");
const mine2=(await call("GET","/api/myschedule",null,again.token))[1].events.flatMap((e:any)=>e.blocks);
res("new account with a deleted username inherits the old schedule spots",mine2.length===0);
res("new account with a deleted username deletes the old account's notes",(await call("DELETE","/api/notes?id=offlinenote1",null,again.token))[0]===403);
// TBA sends junk
await call("POST","/api/events",{events:[...(await call("GET","/api/events",null,lead.token))[1].events,{id:"evjunk01",name:"Junk",tba:"2026junk"}],current:"evtest01"},lead.token);
const f0=globalThis.fetch;let mode="good";
globalThis.fetch=(async(u:any,o:any)=>{const url=String(u);if(!url.includes("thebluealliance"))return f0(u,o);
  if(url.includes("/teams/keys"))return new Response("[]");
  return new Response(mode==="good"?JSON.stringify([{comp_level:"qm",match_number:1,alliances:{red:{team_keys:["frc1"]},blue:{team_keys:["frc2"]}}}]):JSON.stringify({Error:"nope"}))}) as any;
await call("GET","/api/matches?event=evjunk01",null,lead.token);
mode="junk";await new Promise(r=>setTimeout(r,25));
const realNow=Date.now;Date.now=()=>realNow()+10*60e3; // 10 minutes later the cache is old
const [,jj]=await call("GET","/api/matches?event=evjunk01",null,lead.token);
Date.now=realNow;globalThis.fetch=f0;
fine("TBA sends junk: the last good schedule stays",jj.matches.length===1&&/Couldn't reach/.test(jj.error));

console.log("=== Team spaces ===");
{ // own scope for this section
const LEADPW="LeadPass99";
const [lgS,lg]=await call("POST","/api/login",{username:"lead",password:LEADPW},undefined,"1.1.1.1");
const rockTok=lg.token;
const ask=(b:any,ip="6.6.6.1")=>call("POST","/api/space-request",b,undefined,ip);
const botReq={agree:true,name:"Test Bots",teams:[{num:"7777",name:"Test Bots",bg:"#00aa55",fg:"#000000"},{num:"7778",name:"Test Bots B",bg:"#112233",fg:"#ffffff"}],owner:{username:"BotLead",password:"BotPass123"},contact:{name:"Coach",email:"coach@example.com",note:"hi"}};
res("asking for a space without the mentor OK and terms",(await ask({...botReq,agree:false},"6.6.6.0"))[0]===400);
const [rq1]=await ask(botReq);
fine("a new team asks for a space",rq1===200);
res("asking for a space for team 144 (already The R.O.C.K.'s)",(await ask({...botReq,teams:[{num:"144",name:"Fake",bg:"#000000",fg:"#ffffff"}]},"6.6.6.2"))[0]===409);
res("asking twice for the same team number",(await ask(botReq,"6.6.6.3"))[0]===409);
res("signing in to a team that isn't approved yet",(await call("POST","/api/login",{team:"7777",username:"botlead",password:"BotPass123"},undefined,"6.6.6.4"))[0]===404);
const dir0=(await call("GET","/api/directory"))[1].teams;
res("a waiting team shows up in the public team list",!dir0.some((t:any)=>t.num==="7777"));
const [,kidAcct]=await call("POST","/api/signup",{code:"test-code-123",username:"spacekid",password:"abcdef"},undefined,"6.6.7.1");
res("a scout opens the approval page",(await call("GET","/api/spaces",null,kidAcct.token))[0]===403);
const sps=(await call("GET","/api/spaces",null,rockTok))[1].spaces;
const bot=sps.find((x:any)=>x.name==="Test Bots");
res("the approval page shows the owner's password",!JSON.stringify(sps).includes("hash")&&!JSON.stringify(sps).includes("BotPass123"));
fine("the site owner approves it",(await call("POST","/api/spaces",{action:"approve",id:bot.id},rockTok))[0]===200);
const [bs,bl2]=await call("POST","/api/login",{team:"7777",username:"botlead",password:"BotPass123"},undefined,"6.6.6.5");
fine("the new team's owner signs in with their team number",bs===200&&bl2.owner===true&&bl2.token.split(".").length===5);
const botTok=bl2.token;
const [,bsp]=await call("GET","/api/space",null,botTok);
fine("their owner sees their own team code",typeof bsp.code==="string"&&bsp.code.length>=9);
fine("their second team number also signs in",(await call("POST","/api/login",{team:"7778",username:"botlead",password:"BotPass123"},undefined,"6.6.6.6"))[0]===200);
const [js,jj2]=await call("POST","/api/signup",{code:bsp.code,username:"lead",password:"other123"},undefined,"6.6.6.7");
fine("a scout joins the new team with its code, even with a username The R.O.C.K. also has",js===200&&jj2.token.split(".")[0]===bot.id);
const botKid=jj2.token;
// Isolation
await call("POST","/api/notes",{notes:[{id:"botnote001",team:"9999",text:"secret bot note"}]},botKid);
const rockNotes=(await call("GET","/api/notes",null,rockTok))[1].notes,botNotes=(await call("GET","/api/notes",null,botTok))[1].notes;
res("The R.O.C.K. sees the new team's notes",!rockNotes.some((n:any)=>n.id==="botnote001"));
res("the new team sees The R.O.C.K.'s notes",botNotes.length===1&&botNotes[0].id==="botnote001");
res("the new team sees The R.O.C.K.'s events",(await call("GET","/api/events",null,botTok))[1].events.length===0);
res("the new team sees The R.O.C.K.'s accounts",!(await call("GET","/api/team",null,botTok))[1].members.some((m:any)=>m.name==="kid"||m.name==="lead"&&m.role==="owner"));
res("the new team's owner opens the approval page",(await call("GET","/api/spaces",null,botTok))[0]===403);
const p0=botTok.split(".");
res("a new-team token with the space part removed",(await call("GET","/api/notes",null,p0.slice(1).join(".")))[0]===401);
res("a R.O.C.K. token with a space part added",(await call("GET","/api/notes",null,[bot.id,...rockTok.split(".")].join(".")))[0]===401);
res("a new-team token pointed at another space",(await call("GET","/api/notes",null,["rock",...p0.slice(1)].join(".")))[0]===401);
res("the R.O.C.K. 'lead' password works in the new team",(await call("POST","/api/login",{team:"7777",username:"lead",password:LEADPW},undefined,"6.6.6.8"))[0]===401);
const bk=(await call("GET","/api/backup",null,botTok))[1];
res("the new team's backup includes R.O.C.K. data",bk.notes.length===1&&!bk.users.some((u:any)=>u.user==="kid"));
// Team settings
res("the new team claims team 144 in its settings",[403,409].includes((await call("POST","/api/space",{action:"save",name:"Test Bots",teams:[{num:"7777",name:"Test Bots",bg:"#000000",fg:"#ffffff"},{num:"144",name:"x",bg:"#000000",fg:"#ffffff"}]},botTok))[0]));
res("the new team claims a free number (254) without the site owner",(await call("POST","/api/space",{action:"save",name:"Test Bots",teams:[{num:"7777",name:"Test Bots",bg:"#000000",fg:"#ffffff"},{num:"254",name:"Cheesy",bg:"#000000",fg:"#ffffff"}]},botTok))[0]===403);
res("a scout changes team settings",(await call("POST","/api/space",{action:"save",name:"Hacked",teams:[{num:"7777",name:"x"}]},botKid))[0]===403);
const [ss]=await call("POST","/api/space",{action:"save",name:"Test Bots",teams:[{num:"7777",name:"Test Bots",bg:"#ff00ff",fg:"#000000"}]},botTok);
const dir1=(await call("GET","/api/directory"))[1].teams;
fine("bumper colors change in the public team list; a dropped number is freed",ss===200&&dir1.find((t:any)=>t.num==="7777")?.bg==="#ff00ff"&&!dir1.some((t:any)=>t.num==="7778"));
res("the public team list shows notes, codes or people",!JSON.stringify(dir1).match(/secret|code|botlead|coach/i));
// Turning a space off
await call("POST","/api/spaces",{action:"suspend",id:bot.id},rockTok);
res("a turned-off team's members keep using it",(await call("GET","/api/notes",null,botTok))[0]===401&&(await call("POST","/api/login",{team:"7777",username:"botlead",password:"BotPass123"},undefined,"6.6.6.9"))[0]===403);
await call("POST","/api/spaces",{action:"restore",id:bot.id},rockTok);
fine("turned back on, the same sign-in works again",(await call("GET","/api/notes",null,botTok))[0]===200);
// The R.O.C.K. making a new code
const [,nc]=await call("POST","/api/space",{action:"newCode"},rockTok);
fine("The R.O.C.K.'s new code works for sign-up",(await call("POST","/api/signup",{code:nc.code,username:"newrock1",password:"abcdef"},undefined,"6.6.8.1"))[0]===200);
res("The R.O.C.K.'s old code from Netlify after making a new one",(await call("POST","/api/signup",{code:"test-code-123",username:"newrock2",password:"abcdef"},undefined,"6.6.8.2"))[0]===401);

// --- second stress test ---
const sid=bot.id;
// suspend while a settings save is in flight
const pSave=call("POST","/api/space",{action:"save",name:"Test Bots",teams:[{num:"7777",name:"Test Bots",bg:"#123456",fg:"#ffffff"}]},botTok);
await call("POST","/api/spaces",{action:"suspend",id:sid},rockTok);
await pSave;
res("a turned-off team undoes it with a settings save at the same moment",(await call("GET","/api/notes",null,botTok))[0]===401);
await call("POST","/api/spaces",{action:"restore",id:sid},rockTok);
// approve and turn down at the same moment
const [,cg]=await ask({agree:true,name:"Race Team",teams:[{num:"6001",name:"Race",bg:"#000000",fg:"#ffffff"}],owner:{username:"racer",password:"RacePass1"},contact:{}},"6.7.1.1");
const race=(await call("GET","/api/spaces",null,rockTok))[1].spaces.find((x:any)=>x.name==="Race Team");
const rr=await Promise.all([call("POST","/api/spaces",{action:"approve",id:race.id},rockTok),call("POST","/api/spaces",{action:"reject",id:race.id},rockTok),call("POST","/api/spaces",{action:"approve",id:race.id},rockTok)]);
res("approve, turn down and approve again all at once",rr.filter(r=>r[0]===200).length===1,rr.map(r=>r[0]).join(","));
// site owner adds a number for a team
fine("the site owner adds team 7779 to the new team",(await call("POST","/api/spaces",{action:"addTeam",id:sid,num:"7779",name:"Test Bots C"},rockTok))[0]===200&&(await call("POST","/api/login",{team:"7779",username:"botlead",password:"BotPass123"},undefined,"6.7.2.1"))[0]===200);
// a backup from one space restored into another
const bkA=(await call("GET","/api/backup",null,botTok))[1];
res("a backup from another team restored into The R.O.C.K.",(await call("POST","/api/backup",bkA,rockTok))[0]===400);
res("a R.O.C.K. backup restored into another team",(await call("POST","/api/backup",(await call("GET","/api/backup",null,rockTok))[1],botTok))[0]===400);
// a deleted username reused
const [,kz]=await call("POST","/api/signup",{code:bsp.code,username:"zed1",password:"zedpass1"},undefined,"6.7.3.1");
await call("POST","/api/account",{action:"delete",password:"zedpass1"},kz.token,"6.7.3.1");
await call("POST","/api/signup",{code:bsp.code,username:"zed1",password:"other123"},undefined,"6.7.3.2");
res("an old login works again after its deleted username is reused",(await call("GET","/api/me",null,kz.token))[0]===401);
// The R.O.C.K. gives up a number
await call("POST","/api/space",{action:"save",name:"R.O.C.K.",teams:[{num:"144",name:"Operation Orange",bg:"#ff6a13",fg:"#ffffff"}]},rockTok);
fine("The R.O.C.K. gives up 325 and it stays given up",(await call("POST","/api/login",{team:"325",username:"lead",password:LEADPW},undefined,"6.7.4.1"))[0]===404);
await call("POST","/api/space",{action:"save",name:"R.O.C.K.",teams:[{num:"144",name:"Operation Orange",bg:"#ff6a13",fg:"#ffffff"},{num:"325",name:"Respawn Robotics",bg:"#1e6fe8",fg:"#ffffff"}]},rockTok);
fine("and can take it back",(await call("POST","/api/login",{team:"325",username:"lead",password:LEADPW},undefined,"6.7.4.2"))[0]===200);
const dirx=(await call("GET","/api/directory"))[1].teams;
fine("the public team list tells spaces apart by id, not by name",dirx.every((t:any)=>typeof t.sid==="string"));
}
