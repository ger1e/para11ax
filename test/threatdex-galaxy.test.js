import test from 'node:test';
import assert from 'node:assert/strict';
import { createDexGalaxy, normalizeGalaxy } from '../src/core/threatdex-galaxy.js';
const a='11111111-1111-1111-1111-111111111111',b='22222222-2222-2222-2222-222222222222';
const bundle={type:'threat-actor',version:42,values:[{uuid:a,value:'Actor A',meta:{synonyms:['Alias A']},related:[{'dest-uuid':b,type:'similar',tags:['likely']},{'dest-uuid':b,type:'similar',tags:['source-reported']}]},{uuid:b,value:'Actor B'}]};
test('Galaxy resolves source aliases without converting similar relationships to aliases',async()=>{
 let calls=0;const dex=createDexGalaxy({fetchImpl:async(url,opts)=>{calls++;assert.match(url,/clusters\/threat-actor\.json$/);assert.equal(opts.redirect,'error');return new Response(JSON.stringify(bundle));}});
 const result=await dex('actor','Alias A');assert.equal(result.status,'OK');assert.equal(result.title,'Actor A / GALAXY');
 assert.ok(result.sections[2].lines.includes('DIRECT OUTBOUND RELATIONSHIPS: 1'));
 assert.ok(result.sections[2].lines.includes('Actor B | similar | likely, source-reported'));
 await dex('actor','Actor B');assert.equal(calls,1);
 assert.throws(()=>normalizeGalaxy(bundle,'rat'));
 await assert.rejects(()=>dex('constructor','Actor A'));
});
test('Galaxy outages are partial, not absence',async()=>{
 const dex=createDexGalaxy({fetchImpl:async()=>new Response('',{status:503})});
 assert.equal((await dex('actor','Actor A')).status,'PARTIAL');
});
