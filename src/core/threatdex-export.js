import { aggregateThreatFox, utcDate } from './threatdex.js';

export const MAX_EXPORT_BYTES=128*1024*1024;
export const MAX_EXPORT_ROWS=300000;
export function analyzeThreatFoxExport(raw,{days=null,asOf=new Date().toISOString()}={}){
  if(!raw||typeof raw!=='object'||Array.isArray(raw))throw Error('expected grouped ThreatFox JSON export');
  if(days!==null&&(!Number.isInteger(days)||days<1||days>180))throw Error('invalid days');
  const cutoff=utcDate(asOf);
  if(!cutoff)throw Error('invalid as-of timestamp');
  const end=Date.parse(cutoff),start=days===null?null:end-days*86400000;
  const rows=[];let sourceRows=0,undated=0,outside=0,malformed=0,first=null,last=null;
  for(const [key,group] of Object.entries(raw)){
    if(!Array.isArray(group))throw Error('invalid export group');
    for(const row of group){
      if(++sourceRows>MAX_EXPORT_ROWS)throw Error('export row limit exceeded');
      if(!row||typeof row!=='object'||Array.isArray(row)){malformed++;continue;}
      const seen=utcDate(row.first_seen_utc??row.first_seen);
      if(!seen)undated++;
      if(seen){if(!first||seen<first)first=seen;if(!last||seen>last)last=seen;}
      if(days!==null&&(!seen||Date.parse(seen)<start||Date.parse(seen)>=end)){outside++;continue;}
      rows.push({id:row.ioc_id??key,ioc:row.ioc_value??row.ioc,ioc_type:row.ioc_type,malware:row.malware??row.fk_malware,malware_printable:row.malware_printable,malware_alias:row.malware_alias,confidence_level:row.confidence_level,first_seen:row.first_seen_utc??row.first_seen,last_seen:row.last_seen_utc??row.last_seen,tags:Array.isArray(row.tags)?row.tags:typeof row.tags==='string'?row.tags.split(',').map(t=>t.trim()):[]});
    }
  }
  if(!sourceRows)throw Error('empty export');
  const result=aggregateThreatFox({query_status:'ok',data:rows});
  if(!result.unique&&rows.length&&result.invalid===rows.length)throw Error('no recognized ThreatFox records in selected scope');
  return {scope:{sourceRows,malformed,undated,outside,first,last,days,start:start===null?null:new Date(start).toISOString(),end:cutoff},result};
}
export function exportReport({scope,result},fingerprint){
  const limit=20;
  const sections=[];
  const add=(title,lines)=>sections.push(title,'-'.repeat(title.length),...lines,'');
  const rank=(items)=>items.slice(0,limit).map(([label,n],i)=>String(i+1).padStart(2,'0')+'  '+label+'  '+n+'  ('+(100*n/Math.max(result.unique,1)).toFixed(1)+'%)');
  add('DATASET / COVERAGE',['SOURCE: Local ThreatFox JSON export (operator supplied)','SHA256: '+fingerprint,'SCOPE: '+(scope.days===null?'Entire supplied file':scope.days+' days; UTC half-open interval'),'FROM: '+(scope.start??'All supplied records'),'TO: '+(scope.days===null?'No date filter':scope.end),'EARLIEST SOURCE FIRST_SEEN: '+(scope.first??'Unknown'),'LATEST SOURCE FIRST_SEEN: '+(scope.last??'Unknown'),'SOURCE ROWS: '+scope.sourceRows,'MALFORMED SOURCE ROWS: '+scope.malformed,'UNDATED SOURCE ROWS: '+scope.undated,'ROWS EXCLUDED BY DATE FILTER: '+scope.outside,'SELECTED ROWS: '+result.rows,'INVALID SELECTED ROWS: '+result.invalid,'UNIQUE TYPED IOCs: '+result.unique,'Returned dataset only. File completeness and acquisition time not independently verified. Expired IOCs are absent from current official exports.']);
  add('TOP MALWARE LABELS',rank(result.families.map(f=>[f.name+' ('+f.id+')',f.count])));
  add('TOP SOURCE TAGS',rank(result.tags));
  add('IOC TYPE DISTRIBUTION',rank(result.types));
  add('FIRST-SEEN DISTRIBUTION / UTC',result.timeline.map(([date,count])=>date+'  '+count).concat('UNDATED UNIQUE IOCs: '+result.undated));
  add('INTERPRETATION',['Counts represent distinct typed IOC values, not incidents or infected devices.','Family and tag shares may overlap; totals need not equal 100%.','No raw IOC values are included in the report.']);
  add('SOURCE REFERENCES',['SOURCE 1: https://threatfox.abuse.ch/export/','SOURCE 2: https://threatfox.abuse.ch/api/']);
  return sections.join('\n');
}
