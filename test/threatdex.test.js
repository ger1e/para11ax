import test from 'node:test';
import assert from 'node:assert/strict';
import { aggregateThreatFox, createThreatDex, validateDexRequest } from '../src/core/threatdex.js';
test('ThreatDex counts distinct typed IOC/family pairs, never source rows as infections',()=>{
 const row={ioc:'example.invalid',ioc_type:'domain',malware:'win.example',malware_printable:'Example',confidence_level:90};
 const result=aggregateThreatFox({query_status:'ok',data:[row,row,{...row,malware:'win.other'}]});
 assert.equal(result.unique,1);assert.equal(result.rows,3);assert.deepEqual(result.families.map(f=>f.count),[1,1]);
 assert.throws(()=>aggregateThreatFox({query_status:'auth_failed'}));
 assert.throws(()=>validateDexRequest({operation:'stats',days:30}));
});
test('ThreatDex actor ranking measures explicit catalog relationships only',async()=>{
 const dex=createThreatDex({fetchImpl:async()=>new Response(JSON.stringify({'win.example':{common_name:'Example',attribution:['Actor A','Actor A']}})),now:()=> '2026-01-01T00:00:00Z'});
 const out=await dex({operation:'top-actors',days:7});
 assert.match(out.sections[0].lines.join(' '),/Not current activity/);
 assert.match(out.sections[1].lines[0],/Actor A  1/);
});

test('validated ranking requests are idempotent and execute with a fixed read-only query',async()=>{
 const input=validateDexRequest({operation:'top-malware',days:1});
 assert.deepEqual(validateDexRequest(input),input);
 let calls=0;
 const dex=createThreatDex({env:{ABUSECH_API_KEY:'fixture-key'},fetchImpl:async(url,opts)=>{
   calls++;
   assert.equal(url,'https://threatfox-api.abuse.ch/api/v1/');
   assert.equal(opts.method,'POST');
   assert.deepEqual(JSON.parse(opts.body),{query:'get_iocs',days:1});
   return new Response(JSON.stringify({query_status:'ok',data:[{ioc:'example.invalid',ioc_type:'domain',malware:'win.example',malware_printable:'Example'}]}));
 }});
 const out=await dex(input);assert.equal(out.schema,'threatdex-v1');
 assert.match(out.sections[1].lines[0],/Example \(win.example\)  1/);
 await dex(input);assert.equal(calls,1);
});

test('actor alias resolves through source catalog and reports only explicit associations',async()=>{
 const dex=createThreatDex({fetchImpl:async url=>new Response(JSON.stringify(url.endsWith('/get/actors')?{
  'actor-a':{value:'Actor A',description:'Documented profile',meta:{synonyms:['Alias A'],country:'Example', 'attribution-confidence':'50'}}
 }:{'win.example':{common_name:'Example',attribution:['actor-a']},'win.other':{common_name:'Other',attribution:['Alias A']}}))});
 const out=await dex({operation:'actor',name:'Alias A'});
 assert.equal(out.title,'Actor A');assert.equal(out.status,'OK');
 assert.ok(out.sections[1].lines.includes('ASSOCIATED FAMILIES: 1'));
 assert.ok(out.references.some(ref=>ref.endsWith('/get/actor/actor-a')));
});
test('actor catalog outage is partial, never an authoritative negative',async()=>{
 const dex=createThreatDex({fetchImpl:async url=>url.endsWith('/get/actors')?new Response('',{status:503}):new Response(JSON.stringify({'win.example':{common_name:'Example'}}))});
 assert.equal((await dex({operation:'actor',name:'Actor A'})).status,'PARTIAL');
});
