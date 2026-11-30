import { fetchJson } from './fetch-json.js';
import { BoundedCache } from './cache.js';

const TYPES=Object.freeze({actor:'threat-actor',ransomware:'ransomware',botnet:'botnet',rat:'rat'});
const ROOT='https://raw.githubusercontent.com/MISP/misp-galaxy/main/clusters/';
const LIST='https://www.misp-galaxy.org/';
const uuid=v=>typeof v==='string'&&/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(v)?v.toLowerCase():null;
const arr=v=>Array.isArray(v)?v:[];
const clean=(v,limit=240)=>typeof v==='string'?v.replace(/[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/g,' ').replace(/https?:\/\/\S+/gi,'[URL OMITTED]').trim().slice(0,limit):'';
const labels=v=>[...new Set(arr(v).map(x=>clean(x)).filter(Boolean))];
const metadata=v=>typeof v==='number'&&Number.isFinite(v)?String(v):typeof v==='string'?clean(v):labels(v).slice(0,20).join(', ');
export function normalizeGalaxy(raw,kind){
  if(!Object.hasOwn(TYPES,kind)||raw?.type!==TYPES[kind]||!Array.isArray(raw.values)||raw.values.length>25000)throw Error('invalid galaxy response');
  const entries=[],seen=new Set();let skipped=0;
  for(const v of raw.values){
    const id=uuid(v?.uuid),name=clean(v?.value);
    if(!id||!name||seen.has(id)){skipped++;continue;}
    seen.add(id);
    const m=v.meta??{};
    const related=arr(v.related).filter(r=>uuid(r?.['dest-uuid'])).map(r=>({id:uuid(r['dest-uuid']),kind:clean(r.type,80)||'unspecified',tags:labels(r.tags)}));
    entries.push({id,name,description:clean(v.description,1800),aliases:labels(m.synonyms),country:metadata(m.country),since:metadata(m.since),motivation:metadata(m.motivation??m['cfr-type-of-incident']),targeting:metadata(m['targeted-sector']??m['cfr-target-category']),platform:metadata(m.platform??m['operating-system']),refs:arr(m.refs).length,related});
  }
  if(!entries.length)throw Error('empty galaxy');
  return {kind,version:metadata(raw.version),source:clean(raw.source),entries,skipped};
}
export function createDexGalaxy({fetchImpl=fetch,now=()=>new Date().toISOString(),nowMs=()=>Date.now()}={}){
  const cache=new BoundedCache({maxEntries:4,maxBytes:24_000_000,now:nowMs});
  const load=kind=>cache.getOrLoad(kind,async()=>({...normalizeGalaxy(await fetchJson(ROOT+TYPES[kind]+'.json',{fetchImpl,signal:AbortSignal.timeout(8000),maxBytes:12_000_000,redirect:'error'}),kind),retrievedAt:now()}),{namespace:'dex-galaxy',ttlMs:3600000});
  return async(kind,name)=>{
    if(!Object.hasOwn(TYPES,kind))throw Error('invalid galaxy kind');
    const sections=[],references=[LIST+TYPES[kind]+'/'];
    const out=(title,status)=>({schema:'threatdex-v1',title,status,sections,references});
    let d;try{d=await load(kind);}catch{sections.push({title:'SOURCE COVERAGE',lines:['MISP Galaxy '+TYPES[kind]+' unavailable; catalog coverage unknown.']});return out(name,'PARTIAL');}
    sections.push({title:'SOURCE COVERAGE',lines:['CATALOG: MISP Galaxy / '+TYPES[kind],'SOURCE: '+(d.source||'MISP Galaxy'),'VERSION: '+(d.version||'Not supplied'),'RETRIEVED: '+d.retrievedAt,'INDEXED ENTRIES: '+d.entries.length,'SKIPPED INVALID OR DUPLICATE UUID ENTRIES: '+d.skipped,'Catalog metadata may derive from Malpedia, MITRE or other common sources; not independent corroboration.']});
    const norm=name.toLowerCase(),matches=d.entries.filter(x=>[x.id,x.name,...x.aliases].some(v=>v.toLowerCase()===norm));
    if(matches.length!==1){sections.push({title:matches.length?'AMBIGUOUS MATCH':'NO EXACT MATCH',lines:matches.slice(0,20).map(x=>x.name+' | '+x.id)});return out(name,matches.length?'AMBIGUOUS':'NOT FOUND');}
    const e=matches[0],unknown='Not supplied by this catalog',byId=new Map(d.entries.map(x=>[x.id,x.name]));
    sections.push({title:'GALAXY CLUSTER PROFILE',lines:['DESIGNATION: '+e.name,'UUID: '+e.id,'CATEGORY: '+TYPES[kind],'DESCRIPTION: '+(e.description||unknown),'ALIASES: '+(e.aliases.slice(0,30).join(', ')||unknown),'REPORTED ORIGIN: '+(e.country||unknown),'REPORTED SINCE: '+(e.since||unknown),'REPORTED MOTIVATION / INCIDENT: '+(e.motivation||unknown),'TARGETING: '+(e.targeting||unknown),'PLATFORM: '+(e.platform||unknown),'SOURCE REFERENCE ENTRIES: '+e.refs]});
    const unique=new Map();for(const r of e.related){const k=r.id+'\0'+r.kind;const previous=unique.get(k);unique.set(k,{...r,tags:[...new Set([...(previous?.tags??[]),...r.tags])]});}
    const relations=[...unique.values()].sort((a,b)=>a.id.localeCompare(b.id)||a.kind.localeCompare(b.kind));
    sections.push({title:'SOURCE-DEFINED RELATIONSHIPS',lines:['DIRECT OUTBOUND RELATIONSHIPS: '+relations.length,'DISTINCT DESTINATION UUIDS: '+new Set(relations.map(r=>r.id)).size,...relations.slice(0,25).map(r=>(byId.get(r.id)??r.id)+' | '+r.kind+' | '+(r.tags.join(', ')||'No qualifier supplied')),...(relations.length>25?['OMITTED: '+(relations.length-25)]:[]),'Unresolved UUIDs may refer to a different catalog. Similarity is not equivalence. No inherited attribution.']});
    return out(e.name+' / GALAXY','OK');
  };
}
