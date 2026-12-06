'use strict';
const fs = require('fs'), vm = require('vm'), assert = require('assert');
class Element {
  constructor(tag) { this.tag = tag; this.children = []; this.events = {}; this.value = ''; this.textContent = ''; }
  appendChild(el) { this.children.push(el); if(this.tag === 'select' && this.children.length === 1) Object.defineProperty(this, 'value', {get:()=>this.selected === undefined ? el.value : this.selected, set:v=>{this.selected=v;}, configurable:true}); }
  replaceChildren() { this.children=[]; this.selected=undefined; }
  addEventListener(name, fn) { this.events[name]=fn; }
  get options() { return this.children; }
}
const root = new Element('div'); const calls=[];
const account = {uid:'fixture',egress:{mode:'slot',slotId:'slot1'},egressRevision:7};
const metadata = {revision:3,accounts:[account],slots:[{id:'slot1',name:'<img onerror=alert(1)>',endpoint:{scheme:'socks5h',host:'localhost',port:1080},bindingCount:1,enabled:true}]};
const context = {window:{confirm:()=>true},document:{createElement:t=>new Element(t)}};
vm.createContext(context);
vm.runInContext(fs.readFileSync('proxy-slots.js','utf8'), context);
const all = (e=root) => [e,...e.children.flatMap(all)];
const button = text => all().find(e=>e.tag==='button' && e.textContent===text);
const flush = async()=>{for(let i=0;i<5;i++) await Promise.resolve();};
(async()=>{
 let fail=false;
 context.window.QoderProxySlots.mount(root,{request:async(path,options)=>{calls.push({path,...options}); if(fail)throw Error('SECRET'); return options.method==='GET'?metadata:{ok:true};}});
 await flush();
 assert(all().some(e=>e.textContent.includes('INTEGRATION PREVIEW — release review pending')));
 assert(all().some(e=>e.textContent.startsWith('<img onerror=')));
 assert(!all().some(e=>e.tag==='img'));
 await button('Test connection').events.click();
 assert(calls.some(c=>c.path.endsWith('/slot1/test') && c.body.revision===3));
 assert(all().some(e=>e.textContent.includes('Connection only: not account validity')));
 await button('Bind account').events.click();
 const binding=calls.find(c=>c.path.endsWith('/bind'));
 assert.equal(binding.body.accountRevision,7); assert.equal(binding.body.uid,'fixture'); assert.equal(binding.body.egress.slotId,'slot1');
 const mode=all().find(e=>e.tag==='select' && e.options.some(o=>o.value==='direct'));
 mode.value='direct'; mode.events.change();
 await button('Bind account').events.click();
 assert.equal(calls.filter(c=>c.path.endsWith('/bind')).at(-1).body.egress.mode,'direct');
 fail=true; await button('Bind account').events.click();
 assert(all().some(e=>e.textContent.startsWith('Request failed.')));
 assert(!all().some(e=>e.textContent.includes('SECRET')));
 fail=false; button('New slot').events.click();
 const inputs=all().filter(e=>e.tag==='input');
 inputs.find(e=>e.type==='password').value='private-password';
 const action=all().find(e=>e.tag==='select' && e.options.some(o=>o.value==='replace'));
 action.value='replace'; action.events.change();
 assert.equal(inputs.find(e=>e.type==='password').value,'');
 const html=fs.readFileSync('dashboard.html','utf8');
 assert(html.includes('headers:authHeaders(body === undefined'));
 assert(html.includes('await throwPanelAuthError(response)'));
 assert(html.includes('<script src="/proxy-slots.js"></script>'));
 console.log('PASS: mounted manager, preview, safe text, account revision, Direct/slot binding, errors, secret clearing, dashboard auth adapter');
})().catch(e=>{console.error(e);process.exitCode=1;});
