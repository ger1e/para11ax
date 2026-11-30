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

test('actor profile preserves source-defined spaced IDs, structured context, and non-alias relations',async()=>{
 const dex=createThreatDex({fetchImpl:async url=>new Response(JSON.stringify(url.endsWith('/get/actors')?{
  'Actor A':{value:'Actor A',uuid:'11111111-1111-1111-1111-111111111111',meta:{since:2017,'cfr-suspected-state-sponsor':'Example','targeted-sector':['Energy'],refs:['https://attack.mitre.org/groups/G0007/']},related:[{'dest-uuid':'22222222-2222-2222-2222-222222222222',type:'similar',tags:['likely']}]},
  'Actor B':{value:'Actor B',uuid:'22222222-2222-2222-2222-222222222222'}
 }:{'win.example':{common_name:'Example',attribution:['Actor A']}}))});
 const out=await dex({operation:'actor',name:'Actor A'});
 assert.equal(out.status,'OK');
 assert.ok(out.sections[0].lines.includes('REPORTED ACTIVE SINCE: 2017'));
 assert.ok(out.sections[0].lines.includes('TARGET SECTORS: Energy'));
 assert.ok(out.references.includes('https://attack.mitre.org/groups/G0007/'));
 assert.ok(out.sections[2].lines.includes('Actor B | similar | likely'));
});
test('malware history keeps recent and capped family query scopes distinct',async()=>{
 let queries=[];
 const dex=createThreatDex({env:{ABUSECH_API_KEY:'fixture'},fetchImpl:async(url,opts)=>{
  if(url.endsWith('/get/families'))return new Response(JSON.stringify({'win.example':{common_name:'Example'}}));
  queries.push(JSON.parse(opts.body));
  return new Response(JSON.stringify({query_status:'ok',data:[{ioc:'example.invalid',ioc_type:'domain',malware:'win.example',first_seen:'2026-01-01 00:00:00 UTC'}]}));
 }});
 const out=await dex({operation:'malware',name:'Example'});
 assert.equal(out.status,'OK');
 assert.deepEqual(queries,[{query:'get_iocs',days:7},{query:'malwareinfo',malware:'win.example',limit:1000}]);
 assert.ok(out.sections.some(s=>s.title==='BOUNDED FAMILY HISTORY'));
});

test('duplicate observations retain chronology, unique daily counts and deterministic max confidence',()=>{
 const base={ioc:'example.invalid',ioc_type:'domain',malware:'win.example'};
 const rows=[{...base,id:1,first_seen:'2026-01-03 01:00:00 UTC',last_seen:'2026-01-04 01:00:00 UTC',confidence_level:50},{...base,id:2,first_seen:'2026-01-01 01:00:00 UTC',last_seen:'2026-01-06 01:00:00 UTC',confidence_level:90}];
 const x=aggregateThreatFox({query_status:'ok',data:rows});const y=aggregateThreatFox({query_status:'ok',data:[...rows].reverse()});
 assert.equal(x.families[0].count,1);assert.equal(x.families[0].first,'2026-01-01T01:00:00.000Z');assert.equal(x.families[0].last,'2026-01-06T01:00:00.000Z');
 assert.equal(x.families[0].confidenceTotal,90);assert.equal(x.families[0].confidenceCount,1);
 assert.deepEqual(x.timeline,[['2026-01-01',1]]);assert.deepEqual(x.timeline,y.timeline);assert.equal(y.families[0].confidenceTotal,90);
});

test('research links the source bibliography and deduplicates sanitized reference URLs',async()=>{
 const dex=createThreatDex({fetchImpl:async()=>new Response(JSON.stringify({'win.example':{common_name:'Example',urls:['https://example.invalid/report?key=secret','https://example.invalid/report','https://user:pass@example.invalid/other']}}))});
 const r=await dex({operation:'research-malware',name:'Example'});
 assert.equal(r.status,'OK');assert.ok(r.sections[0].lines.includes('DISTINCT SANITIZED REFERENCE URLS: 1'));
 assert.ok(r.references.some(ref=>ref.endsWith('/get/bib/family/win.example')));
 assert.ok(!JSON.stringify(r).includes('secret'));assert.ok(!JSON.stringify(r).includes('user:pass'));
});
