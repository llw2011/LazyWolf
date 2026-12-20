// Exercise the shipped handlers with synthetic chunks, no browser/network.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";

const source = readFileSync(new URL("../internal/console/static/app.js", import.meta.url), "utf8");
const page = readFileSync(new URL("../internal/console/static/index.html", import.meta.url), "utf8");
const windows = "windows-amd64", android = "android-arm64";
const review = { product: windows, id: "a".repeat(64), current: {version:"0.1.23"}, candidate: {product:windows, version:"0.1.24", rollback:true} };
const chunk = 2 << 20;
const mockFile = (size) => ({ size, name: "private-name.lwupdate", slice(start,end) { return { start,end }; } });
function fixture(prefix = "/lazywolf/") {
  const nodes = new Map(), requests = [], xhrs = [], streams = [], events = {}, replies = [];
  function make(tag) {
    return {
      tag, children:[], dataset:{}, value:"", open:false, hidden:false, classList:{toggle(){}},
      setAttribute(k,v){ this[k]=v; }, addEventListener(type,fn){ this["on"+type]=fn; },
      replaceChildren(...items){this.children=items;}, append(...items){this.children.push(...items);},
      showModal(){this.open=true;}, close(){this.open=false;},
      click(){return this.onclick();}, querySelector(){return null;}, removeAttribute(k){delete this[k];},
      reset(){this.value="";}, focus(){this.focused=true;}
    };
  }
  function node(id) { if (!nodes.has(id)) nodes.set(id,make(id)); return nodes.get(id); }
  class XHR {
    upload = {};
    headers = {};
    constructor(){xhrs.push(this);}
    open(method,path){this.method=method;this.path=path;}
    setRequestHeader(k,v){this.headers[k]=v;}
    send(payload){this.payload=payload;}
    complete(status,response){this.status=status;this.response=response;this.onload();}
    abort(){this.onabort();}
  }
  class Events {
    static CLOSED = 2;
    constructor(url){this.url=url;streams.push(this);}
    addEventListener(type, fn){this["on"+type]=fn;}
    emit(data){this.onsync({data:JSON.stringify(data)});}
    close(){this.closed=true;}
  }
  const context = vm.createContext({
    location:new URL("https://example.test"+prefix), window:{EventSource:Events,addEventListener(k,fn){events[k]=fn;}}, EventSource:Events, XMLHttpRequest:XHR,
    document:{getElementById:node, createElement:make, addEventListener(k,fn){events[k]=fn;}, body:make("body"), querySelectorAll(){return[];},querySelector(s){return s===".brand"?node("brand"):null;}},
    AbortController, URL, setTimeout(){return 1;},clearTimeout(){},
    fetch:async(path,options)=>{
      requests.push({path,...options});
      if(path.endsWith("/updates/sync")){
        const {status=200,body}=await replies.shift();
        return {ok:status<400,status,json:async()=>body};
      }
      return {ok:true,status:200,json:async()=>[review,{product:android}]};
    }
  });
  const run=(code)=>vm.runInContext(code,context);
  run(source);
  run("authenticated=true; data={status:{}}; load=async()=>true;");
  run("openConsole = load");
  node("syncForm").hidden=true;
  events.DOMContentLoaded();
  return {node,requests,xhrs,context,run,streams,replies,events,
    open(body) {
      run("page='settings'");
      replies.push({body});
      node("updateFold").open=true;
      return node("updateFold").ontoggle();
    },
    send(file) {context.mock=file;return run('uploadClientUpdate("windows-amd64",mock)');}};
}

test("staged updates are displayed separately and publishing pins what the admin reviewed", async()=>{
  const f=fixture();
  assert.match(page,/<summary>客户端更新<\/summary>/);
  await f.run("refreshUpdates()");
  assert.equal(f.requests[0].path,"/lazywolf/api/updates");
  const [win,phone]=f.node("updateList").children;
  assert.match(win.children[0].children[1].textContent,/待发布 0\.1\.24（回退包）/);
  assert.equal(phone.children[1].children.length,2);
  assert.equal(phone.children[1].children[0].accept,".lwupdate");
  await win.children[1].children[2].click();
  assert.equal(f.requests.length,1);
  assert.match(f.node("confirmTitle").textContent,/Windows 0\.1\.24/);
  await f.run("confirmAction()");
  assert.equal(f.requests[1].method,"POST");
  assert.equal(f.requests[1].path,"/lazywolf/api/updates/windows-amd64/publish");
  assert.equal(f.requests[1].headers["X-LazyWolf"],"1");
  assert.deepEqual(JSON.parse(f.requests[1].body),{id:review.id});
});

test("progress uses actual browser byte counts and each chunk waits for the server acknowledgement", async()=>{
  const f=fixture(), size=chunk+200;
  const done=f.send(mockFile(size));
  assert.equal(f.xhrs.length,1);
  const first=f.xhrs[0];
  assert.equal(first.method,"PUT");
  assert.equal(first.path,"/lazywolf/api/updates/windows-amd64");
  assert.equal(first.headers["X-LazyWolf"],"1");
  assert.equal(first.headers["Content-Range"],"bytes 0-2097151/2097352");
  assert.deepEqual(first.payload,{start:0,end:chunk});
  first.upload.onprogress({loaded:117});
  assert.equal(f.node("updateProgress").max,size);
  assert.equal(f.node("updateProgress").value,117);
  assert.equal(f.xhrs.length,1);
  first.complete(202,{upload_id:"fixture",next:chunk,total:size});
  await new Promise(setImmediate);
  const last=f.xhrs[1];
  assert.equal(last.headers["X-LazyWolf-Upload"],"fixture");
  assert.equal(last.headers["Content-Range"],"bytes 2097152-2097351/2097352");
  last.upload.onprogress({loaded:200});
  assert.equal(f.node("updateProgress").value,size);
  assert.match(f.node("updateStatus").textContent,/正在校验/);
  assert.equal(f.requests.length,0);
  last.complete(200,review);
  await done;
  assert.equal(f.node("updateTransfer").hidden,true);
  assert.equal(f.run("busy"),false);
  assert.deepEqual(f.requests.map((r)=>r.method),["GET"]);
});

test("rejected, out-of-order and cancelled uploads never publish",async()=>{
  for(const mode of ["invalid","sequence","cancel"]){
    const f=fixture("/");
    const done=f.send(mockFile(chunk+1));
    const first=f.xhrs[0];
    assert.equal(first.path,"/api/updates/windows-amd64");
    if(mode==="invalid")first.complete(400,{error:"update_invalid"});
    if(mode==="sequence")first.complete(202,{upload_id:"wrong",next:42,total:chunk+1});
    if(mode==="cancel"){
      first.complete(202,{upload_id:"fixture",next:chunk,total:chunk+1});
      await new Promise(setImmediate);
      f.run("cancelUpload()");
    }
    await done;
    assert.equal(f.run("busy"),false);
    assert.equal(f.node("updateTransfer").hidden,true);
    assert.equal(f.requests.some((r)=>r.method==="POST"),false);
    if(mode==="cancel"){
      assert.equal(f.requests[0].method,"DELETE");
      assert.equal(f.requests[0].headers["X-LazyWolf-Upload"],"fixture");
    }else{
      assert.equal(f.xhrs.length,1);
      assert.equal(f.node("updateError").hidden,false);
    }
  }
});

const sourceURL="https://updates.example.com/releases/";
const disabled={enabled:false,running:false,source:""};
const idle={enabled:true,running:false,source:sourceURL};
const downloading={...idle,running:true,product:windows,received:43,total:97};
const finished={...idle,checked_at:"2026-12-13T00:13:00Z",results:{[windows]:"ready",[android]:"current"}};
const submit={preventDefault(){}};

test("automatic downloads require opt-in, show byte progress, and never auto-publish",async()=>{
  const f=fixture();
  assert.match(page,/id="syncToggle".*?disabled>/);
  assert.match(page,/id="syncForm"[^>]*hidden>/);
  await f.open(disabled);
  assert.deepEqual(f.requests.map(r=>r.path),["/lazywolf/api/updates/sync","/lazywolf/api/updates"]);
  assert.equal(f.streams.length,0);
  const toggle=f.node("syncToggle");
  assert.equal(toggle.checked,false);
  toggle.onchange();
  assert.equal(f.node("syncForm").hidden,false);
  assert.equal(toggle.disabled,true);
  assert.match(f.node("syncHint").textContent,/地址.*开启并检查/);
  assert.equal(f.node("syncSource").focused,true);
  assert.equal(toggle.checked,false);
  f.node("syncSource").value="http://example.test";
  await f.node("syncForm").onsubmit(submit);
  assert.match(f.node("syncError").textContent,/HTTPS/);
  assert.equal(f.requests.length,2);
  for (const invalid of ["https://host.local/", "https://host.test/", "https://example.com:0443/", "https://example.com/../x"]) {
    f.node("syncSource").value=invalid;
    f.node("syncSource").oninput();
    assert.equal(f.node("syncSave").disabled,true);
    await f.node("syncForm").onsubmit(submit);
    assert.equal(f.requests.length,2);
  }
  for (const file of ["windows-amd64.lwupdate","android-arm64.LWUPDATE/","feed.zip","app.APK","setup.exe"]) {
    f.node("syncSource").value="https://updates.example.com/releases/"+file;
    await f.node("syncForm").onsubmit(submit);
    assert.match(f.node("syncError").textContent,/更新目录/);
    assert.equal(f.requests.length,2);
  }
  f.node("syncSource").value=" "+sourceURL+" ";
  f.replies.push({body:downloading});
  await Promise.all([f.node("syncForm").onsubmit(submit),f.node("syncForm").onsubmit(submit)]);
  assert.equal(f.requests.length,3);
  const enabled=f.requests[2];
  assert.deepEqual(JSON.parse(enabled.body),{action:"enable",source:sourceURL});
  assert.equal(enabled.headers["X-LazyWolf"],"1");
  assert.equal(enabled.credentials,"same-origin");
  assert.equal(toggle.checked,true);
  assert.equal(toggle.disabled,false);
  assert.match(f.node("syncHint").textContent,/已开启.*确认/);
  assert.equal(f.node("syncForm").hidden,true);
  assert.equal(f.node("syncCheck").disabled,true);
  const stream=f.streams[0];
  assert.equal(stream.url,"/lazywolf/api/updates/sync/events");
  const progress=f.node("syncProgress");
  assert.equal(progress.hidden,false);
  assert.equal(progress.max,97);
  assert.equal(progress.value,43);
  assert.match(f.node("syncStatus").textContent,/Windows.*44%/);
  stream.emit({...downloading,received:97});
  assert.match(f.node("syncStatus").textContent,/校验/);
  stream.emit({...downloading,product:android,received:0,total:0});
  assert.equal(progress.hidden,true);
  stream.emit(finished);
  await new Promise(setImmediate);
  assert.equal(f.node("syncCheck").disabled,false);
  assert.equal(f.requests.length,4);
  assert.equal(f.requests.at(-1).path,"/lazywolf/api/updates");
  assert.equal(f.requests.at(-1).method,"GET");
  assert.equal(f.node("confirmDialog").open,false);
  assert.equal(f.requests.some(r=>r.path.endsWith("/publish")),false);
});

test("a failed change keeps the last confirmed switch position and clears busy feedback",async()=>{
  for (const state of [idle, {...disabled,source:sourceURL}]) {
    const f=fixture();
    await f.open(state);
    const toggle=f.node("syncToggle");
    let finish;
    f.replies.push(new Promise(resolve=>{finish=resolve;}));
    toggle.checked=!state.enabled;
    const pending=toggle.onchange();
    assert.equal(toggle.disabled,true);
    assert.equal(toggle.checked,state.enabled);
    assert.match(f.node("syncHint").textContent,state.enabled ? /正在关闭/ : /正在开启/);
    finish({status:503,body:{error:"update_unavailable"}});
    await pending;
    assert.equal(toggle.checked,state.enabled);
    assert.equal(toggle.disabled,false);
    assert.equal(f.node("syncStatus").hidden,false);
    assert.doesNotMatch(f.node("syncHint").textContent,/正在/);
    assert.equal(f.node("syncError").hidden,false);
  }
});

test("saved source needs no re-entry, one click cancels a running check and ignores late events",async()=>{
  const f=fixture("/");
  const saved={...disabled,source:sourceURL};
  await f.open(saved);
  f.replies.push({body:idle},{body:downloading},{body:saved});
  await f.node("syncToggle").onchange();
  assert.equal(f.streams[0].url,"/api/updates/sync/events");
  await f.node("syncCheck").click();
  assert.equal(f.streams[0].closed,true);
  assert.equal(f.node("syncProgress").hidden,false);
  await f.node("syncToggle").onchange();
  assert.equal(f.streams[1].closed,true);
  f.streams[1].emit(downloading);
  assert.equal(f.node("syncProgress").hidden,true);
  assert.equal(f.node("syncToggle").checked,false);
  assert.deepEqual(f.requests.filter(r=>r.method==="POST").map(r=>JSON.parse(r.body)),[
    {action:"enable",source:sourceURL},{action:"check"},{action:"disable"}
  ]);
});

test("editing and failed checks keep the previous source and manual packages available",async()=>{
  const f=fixture();
  await f.open({...finished,results:{[windows]:"conflict",[android]:"invalid"}});
  assert.match(f.node("syncNotice").textContent,/Windows.*保留本地.*Android.*校验失败/);
  f.node("syncEdit").click();
  assert.equal(f.node("syncSource").value,sourceURL);
  f.node("syncSource").value="https://127.0.0.1/";
  const requestCount = f.requests.length;
  f.node("syncSource").oninput();
  assert.equal(f.node("syncSave").disabled,true);
  await f.node("syncForm").onsubmit(submit);
  assert.equal(f.requests.length,requestCount);
  assert.match(f.node("syncError").textContent,/HTTPS/);
  assert.equal(f.node("syncSource").value,"https://127.0.0.1/");
  assert.equal(f.node("syncToggle").checked,true);
  assert.equal(f.node("updateList").children.length,2);
  f.node("syncCancel").click();
  assert.equal(f.node("syncForm").hidden,true);
  f.node("syncEdit").click();
  assert.equal(f.node("syncSource").value,sourceURL);
});

test("streams only live in the open client updates panel and cannot cross sessions",async()=>{
  for(const exit of ["fold","leave","expired","hide"]){
    const f=fixture();
    await f.open(downloading);
    const stream=f.streams[0];
    if(exit==="fold"){f.node("updateFold").open=false;f.node("updateFold").ontoggle();}
    if(exit==="leave")f.run("selectPage('devices')");
    if(exit==="expired")stream.onsession({data:"expired"});
    if(exit==="hide")f.events.pagehide({persisted:false});
    assert.equal(stream.closed,true);
    stream.emit(finished);
    assert.equal(f.run("syncSnapshot"),null);
    assert.equal(f.node("syncProgress").hidden,true);
    assert.equal(f.requests.length,2);
    if(exit==="expired")assert.equal(f.run("authenticated"),false);
  }
});

test("closing the panel discards a late change response and reconnects only on demand",async()=>{
  const f=fixture();
  await f.open(idle);
  const stream=f.streams[0];
  stream.onerror();stream.onerror();stream.onerror();
  assert.equal(stream.closed,true);
  assert.match(f.node("syncError").textContent,/自动重连/);
  let finish;
  f.replies.push(new Promise(resolve=>{finish=resolve;}));
  const check=f.node("syncCheck").click();
  f.node("updateFold").open=false;
  f.node("updateFold").ontoggle();
  finish({body:downloading});
  await check;
  assert.equal(f.run("syncSnapshot"),null);
  assert.equal(f.streams.length,1);
  await f.open(finished);
  assert.equal(f.streams.length,2);
});

test("a concurrent administrator can re-enable during cancellation without a false off notice",async()=>{
  const f=fixture();
  await f.open(downloading);
  f.replies.push({body:idle});
  await f.node("syncToggle").onchange();
  assert.equal(f.node("syncToggle").checked,true);
  assert.match(f.node("msgText").textContent,/仍处于开启/);
  assert.equal(f.streams.length,2);
});

test("a sync finishing mid-upload refreshes candidates even if the upload fails",async()=>{
  const f=fixture();
  await f.open(downloading);
  const upload=f.send(mockFile(100));
  f.streams[0].emit(finished);
  assert.equal(f.requests.length,2);
  f.xhrs[0].complete(400,{error:"update_invalid"});
  await upload;
  assert.equal(f.requests.length,3);
  assert.equal(f.requests.at(-1).path,"/lazywolf/api/updates");
  assert.match(f.node("updateError").textContent,/校验失败/);
});
