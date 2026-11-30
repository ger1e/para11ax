import test from 'node:test';
import assert from 'node:assert/strict';
import { analyzeThreatFoxExport, exportReport } from '../src/core/threatdex-export.js';
import { utcDate } from '../src/core/threatdex.js';
import { formatNfoReport } from '../app/renderers.js';
const row={ioc_value:'example.invalid',ioc_type:'domain',malware:'win.example',malware_printable:'Example',first_seen_utc:'2026-11-01T12:00:00.000+0000',tags:'tag-a, tag-b',confidence_level:50};
test('grouped full export deduplicates values and accepts compact UTC offset',()=>{
 const a=analyzeThreatFoxExport({'1':[row],'2':[row],'3':[{...row,ioc_value:'old.invalid',first_seen_utc:'2026-09-01 00:00:00 UTC'}]},{days:30,asOf:'2026-12-01T00:00:00Z'});
 assert.equal(a.scope.sourceRows,3);assert.equal(a.scope.outside,1);assert.equal(a.result.unique,1);assert.equal(a.result.rows,2);
 assert.deepEqual(a.result.tags,[['tag-a',1],['tag-b',1]]);
 const report=formatNfoReport(exportReport(a,'a'.repeat(64)),['https://threatfox.abuse.ch/export/','https://threatfox.abuse.ch/api/']);
 assert.ok(report.includes('UNIQUE TYPED IOCs: 1'));assert.ok(!report.includes('example.invalid'));assert.ok(!report.includes('old.invalid'));
});
test('full file scope preserves undated rows; date-filtered scope excludes them',()=>{
 const raw={'1':[row,{...row,ioc_value:'undated.invalid',first_seen_utc:null}]};
 assert.equal(analyzeThreatFoxExport(raw).result.unique,2);
 const a=analyzeThreatFoxExport(raw,{days:30,asOf:'2026-12-01T00:00:00Z'});assert.equal(a.result.unique,1);assert.equal(a.scope.undated,1);
 assert.equal(utcDate('2026-02-30 00:00:00 UTC'),null);
 assert.equal(utcDate('2026-11-01T12:00:00.123'),'2026-11-01T12:00:00.123Z');
 assert.throws(()=>analyzeThreatFoxExport({data:'wrong'}));assert.throws(()=>analyzeThreatFoxExport(raw,{days:181}));
});
