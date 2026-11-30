import test from 'node:test';
import assert from 'node:assert/strict';
import { createDexAttack, normalizeAttack } from '../src/core/threatdex-attack.js';
const entity=(id,type,external_id,name,extra={})=>({id,type,name,external_references:[{source_name:'mitre-attack',external_id}],...extra});
const edge=(id,source_ref,target_ref,relationship_type,extra={})=>({id,type:'relationship',source_ref,target_ref,relationship_type,...extra});
const bundle={type:'bundle',objects:[
 entity('g','intrusion-set','G0007','Group'),
 entity('c','campaign','C0001','Campaign',{first_seen:'2022-01-01'}),
 entity('s','malware','S0001','Software'),
 entity('t','attack-pattern','T1059','Technique'),
 entity('old','tool','S0002','Inactive',{revoked:true}),
 edge('r1','c','g','attributed-to'),edge('r2','g','s','uses'),edge('r3','s','t','uses'),
 edge('r4','g','old','uses'),edge('r5','g','s','uses'),
 edge('r6','g','t','uses',{modified:'2025-01-01'}),edge('r6','g','t','uses',{modified:'2026-01-01',revoked:true})
]};
test('ATT&CK index filters inactive objects and edges, keeps direct unique associations',()=>{
 const x=normalizeAttack(bundle);assert.equal(x.objects.length,4);assert.equal(x.edges.length,3);
});
test('ATT&CK profile uses pinned source, distinguishes campaigns and software, no transitive technique claim',async()=>{
 let calls=0;
 const dex=createDexAttack({fetchImpl:async(url,options)=>{calls++;assert.match(url,/enterprise-attack-20\.1\.json$/);assert.equal(options.redirect,'error');return new Response(JSON.stringify(bundle));}});
 const out=await dex('G0007');assert.equal(out.status,'OK');
 assert.ok(out.sections.some(s=>s.title==='INBOUND ATTRIBUTED-TO / CAMPAIGN'));
 assert.ok(out.sections.some(s=>s.title==='OUTBOUND USES / MALWARE'));
 assert.ok(!out.references.some(ref=>ref.includes('T1059')));
 assert.ok(out.references.includes('https://attack.mitre.org/groups/G0007/'));
 assert.equal((await dex('G9999')).status,'NOT FOUND');assert.equal(calls,1);
});
test('ATT&CK source failure is partial, not a negative result',async()=>{
 const dex=createDexAttack({fetchImpl:async()=>new Response('',{status:503})});
 assert.equal((await dex('G0007')).status,'PARTIAL');
});

test('ATT&CK ICS and Mobile datasets are explicitly scoped and independently cached',async()=>{
 const urls=[];const dex=createDexAttack({fetchImpl:async url=>{urls.push(url);return new Response(JSON.stringify(bundle));}});
 assert.equal((await dex('G0007','ics')).status,'OK');
 assert.equal((await dex('G0007','mobile')).status,'OK');
 await dex('G0007','ics');assert.equal(urls.length,2);
 assert.match(urls[0],/ics-attack-20\.1\.json$/);assert.match(urls[1],/mobile-attack-20\.1\.json$/);
 await assert.rejects(()=>dex('G0007','other'));
});
