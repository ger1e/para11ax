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
