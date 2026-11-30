import { BoundedCache } from './cache.js';

export const ATTACK_ID = /^(?:[GSCM]\d{4}|T\d{4}(?:\.\d{3})?|DET\d{4})$/;
const RELEASE = '20.1';
const DOMAINS = new Set(['enterprise','ics','mobile']);
const dataset = domain => 'https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/'+domain+'-attack/'+domain+'-attack-'+RELEASE+'.json';
const INDEX = 'https://attack.mitre.org/resources/attack-data-and-tools/';
const LICENSE = 'https://github.com/mitre-attack/attack-stix-data/blob/master/LICENSE.txt';
const MAX_BYTES = 80_000_000;
const MAX_OBJECTS = 150000;
const MAX_RELATIONS = 25;
const TYPES = new Set(['intrusion-set','malware','tool','campaign','attack-pattern','course-of-action','x-mitre-detection-strategy']);
const RELATIONS = new Set(['uses','attributed-to','mitigates','detects','subtechnique-of']);
const list = x => Array.isArray(x) ? x : [];
const text = (x,limit=180) => typeof x==='string' ? x.replace(/[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/g,' ').trim().slice(0,limit) : '';
const valid = o => o && typeof o.id==='string' && !o.revoked && !o.x_mitre_deprecated;
const ext = o => list(o.external_references).find(r=>r?.source_name==='mitre-attack'&&ATTACK_ID.test(r?.external_id??''));
function page(o){
  const prefix={'intrusion-set':'groups',malware:'software',tool:'software',campaign:'campaigns','attack-pattern':'techniques','course-of-action':'mitigations','x-mitre-detection-strategy':'detectionstrategies'}[o.type];
  return 'https://attack.mitre.org/'+prefix+'/'+o.externalId.replace('.','/')+'/';
}
async function readBundle(fetchImpl,domain) {
  const response=await fetchImpl(dataset(domain),{method:'GET',redirect:'error',signal:AbortSignal.timeout(12000),headers:{accept:'application/json'}});
  if(!response.ok||!response.body)throw Error('ATT&CK source unavailable');
  const length=Number(response.headers.get('content-length'));
  if(Number.isFinite(length)&&length>MAX_BYTES)throw Error('ATT&CK source too large');
  const reader=response.body.getReader();let total=0;const chunks=[];
  try {
    while(true){const {value,done}=await reader.read();if(done)break;total+=value.byteLength;if(total>MAX_BYTES){await reader.cancel();throw Error('ATT&CK source too large');}chunks.push(value);}
  }finally{reader.releaseLock();}
  return JSON.parse(Buffer.concat(chunks,total).toString('utf8'));
}
export function normalizeAttack(bundle) {
  if(bundle?.type!=='bundle'||!Array.isArray(bundle.objects)||!bundle.objects.length||bundle.objects.length>MAX_OBJECTS)throw Error('invalid ATT&CK bundle');
  // Select latest STIX version first, then exclude inactive objects/edges.
  const latest=new Map();
  for(const o of bundle.objects){
    if(!o||typeof o.id!=='string')continue;
    const previous=latest.get(o.id);
    if(!previous||String(o.modified??'')>=String(previous.modified??''))latest.set(o.id,o);
  }
  const objects=[], byId=new Map();
  for(const o of latest.values()){
    if(!valid(o)||!TYPES.has(o.type))continue;
    const ref=ext(o);if(!ref||!text(o.name))continue;
    const entry={id:o.id,externalId:ref.external_id,type:o.type,name:text(o.name),aliases:[...new Set(list(o.aliases??o.x_mitre_aliases).map(x=>text(x)).filter(Boolean))].slice(0,40),
      platforms:list(o.x_mitre_platforms).map(x=>text(x)).filter(Boolean),tactics:list(o.kill_chain_phases).filter(x=>x?.kill_chain_name==='mitre-attack').map(x=>text(x.phase_name)).filter(Boolean),
      first:text(o.first_seen,40),last:text(o.last_seen,40),modified:text(o.modified,40)};
    objects.push(entry);byId.set(o.id,entry);
  }
  if(!objects.length)throw Error('empty ATT&CK catalog');
  const edges=[], seen=new Set();
  for(const o of latest.values()){
    if(!valid(o)||o.type!=='relationship'||!RELATIONS.has(o.relationship_type)||!byId.has(o.source_ref)||!byId.has(o.target_ref))continue;
    const key=[o.source_ref,o.relationship_type,o.target_ref].join('\0');
    if(seen.has(key))continue;seen.add(key);
    edges.push({source:o.source_ref,target:o.target_ref,kind:o.relationship_type});
  }
  return {objects,edges};
}
export function createDexAttack({fetchImpl=fetch,now=()=>new Date().toISOString(),nowMs=()=>Date.now()}={}) {
  const cache=new BoundedCache({maxEntries:3,maxBytes:30_000_000,now:nowMs});
  const load=domain=>cache.getOrLoad(domain+'-'+RELEASE,async()=>({...normalizeAttack(await readBundle(fetchImpl,domain)),retrievedAt:now()}),{namespace:'dex-attack',ttlMs:12*3600000});
  return async (externalId,domain='enterprise')=>{
    if(!DOMAINS.has(domain)||!ATTACK_ID.test(externalId))throw Error('invalid ATT&CK ID');
    const references=[INDEX],sections=[];
    const out=(title,status)=>({schema:'threatdex-v1',title,status,sections,references:[...new Set(references)]});
    let d;try{d=await load(domain);}catch{
      sections.push({title:'SOURCE COVERAGE',lines:[domain.toUpperCase()+' ATT&CK v'+RELEASE+' unavailable; relationships unknown.']});
      return out(externalId,'PARTIAL');
    }
    sections.push({title:'SOURCE COVERAGE',lines:[domain.toUpperCase()+' ATT&CK v'+RELEASE,'RETRIEVED: '+d.retrievedAt,'ACTIVE INDEXED OBJECTS: '+d.objects.length,'DIRECT UNIQUE EDGES: '+d.edges.length,'ATT&CK is documented knowledge, not live activity.','© 2026 The MITRE Corporation. License: MITRE ATT&CK license (see source documentation).']});
    const matches=d.objects.filter(o=>o.externalId===externalId);
    if(matches.length!==1){
      sections.push({title:matches.length?'AMBIGUOUS ID':'NO ACTIVE MATCH',lines:matches.map(o=>o.name+' | '+o.id)});
      return out(externalId,matches.length?'AMBIGUOUS':'NOT FOUND');
    }
    const o=matches[0], byId=new Map(d.objects.map(x=>[x.id,x]));references.push(page(o));
    const unknown='Not documented on this object';
    sections.push({title:'ENTITY PROFILE',lines:['ID: '+o.externalId,'NAME: '+o.name,'CLASS: '+o.type,'ALIASES: '+(o.aliases.join(', ')||unknown),'PLATFORMS: '+(o.platforms.join(', ')||unknown),'TACTICS: '+(o.tactics.join(', ')||unknown),'SOURCE FIRST SEEN: '+(o.first||unknown),'SOURCE LAST SEEN: '+(o.last||unknown),'CATALOG MODIFIED: '+(o.modified||unknown)]});
    const relations=d.edges.filter(r=>r.source===o.id||r.target===o.id);
    const groups=new Map();
    for(const r of relations){
      const outbound=r.source===o.id, other=byId.get(outbound?r.target:r.source);
      const heading=(outbound?'OUTBOUND ':'INBOUND ')+r.kind.toUpperCase()+' / '+other.type.toUpperCase();
      const values=groups.get(heading)??[];values.push({other,outbound,kind:r.kind});groups.set(heading,values);
    }
    for(const [title,values] of [...groups].sort(([a],[b])=>a.localeCompare(b))){
      values.sort((a,b)=>a.other.externalId.localeCompare(b.other.externalId));
      const shown=values.slice(0,MAX_RELATIONS);
      sections.push({title,lines:['TOTAL DIRECT RELATIONSHIPS: '+values.length,...shown.map(({other,outbound,kind})=>outbound?o.externalId+' ─ '+kind+' → '+other.externalId+' '+other.name:other.externalId+' '+other.name+' ─ '+kind+' → '+o.externalId),...(values.length>shown.length?['OMITTED BY DISPLAY LIMIT: '+(values.length-shown.length)]:[])]});
      for(const {other} of shown)references.push(page(other));
    }
    sections.push({title:'INTERPRETATION',lines:['DIRECT NEIGHBORS: '+new Set(relations.map(r=>r.source===o.id?r.target:r.source)).size,'Direct STIX edges only. No actor attribution transferred through shared tools, malware or campaigns.','Mitigation and detection relationships are knowledge references, not verified environment coverage.']});
    return out(o.name+' / '+externalId,'OK');
  };
}
