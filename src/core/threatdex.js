import { fetchJson } from './fetch-json.js';
import { BoundedCache } from './cache.js';
import { createDexAttack, ATTACK_ID } from './threatdex-attack.js';
import { createDexGalaxy } from './threatdex-galaxy.js';

const FOX = 'https://threatfox-api.abuse.ch/api/v1/';
const MAL = 'https://malpedia.caad.fkie.fraunhofer.de';
const FOX_DOC = 'https://threatfox.abuse.ch/api/';
const MAL_DOC = MAL+'/usage/api';
const OPS = new Set(['top-malware','top-tags','top-actors','stats','timeline','malware','actor','attack','attack-ics','attack-mobile','galaxy-actor','galaxy-ransomware','galaxy-botnet','galaxy-rat','research-malware','research-actor']);
const safeText = (v,n=220) => typeof v==='string' ? v.replace(/[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/g,' ').replace(/https?:\/\/\S+/gi,'[URL OMITTED]').trim().slice(0,n) : '';
const array = v => Array.isArray(v) ? v : [];
const names = v => [...new Set(array(v).map(x=>safeText(x,100)).filter(Boolean))];
const validActorId = v => typeof v==='string' && v.length>0 && v.length<=160 && !/[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/u.test(v);
const uuid = v => typeof v==='string' && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(v) ? v.toLowerCase() : null;
const attackGroupRef = v => typeof v==='string' && /^https:\/\/attack\.mitre\.org\/groups\/G\d{4}\/?$/.test(v) ? v : null;
const metadataText = v => typeof v==='string' ? safeText(v,400) : typeof v==='number' && Number.isFinite(v) ? String(v) : names(v).slice(0,30).join(', ');
const publicationUrls = v => [...new Set(array(v).filter(x=>typeof x==='string').flatMap(x=>{try{const u=new URL(x);if(!['http:','https:'].includes(u.protocol)||u.username||u.password)return [];u.search='';u.hash='';return [u.href];}catch{return [];}}))];
const familyPattern = /^[a-z0-9]+\.[a-z0-9_.-]+$/i;
const sortCounts = counts => [...counts].sort((a,b)=>b[1]-a[1] || a[0].localeCompare(b[0]));
const count = (map,k) => map.set(k,(map.get(k)||0)+1);
const section = (title,lines) => ({title,lines});
const unavailable = 'Unavailable / not documented in selected source';
export function utcDate(value) {
  if(typeof value!=='string')return null;
  const match=/^(\d{4})-(\d{2})-(\d{2})(?:[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z| UTC|[+-]\d{2}:?\d{2})?)?$/.exec(value);
  if(!match)return null;
  const [,year,month,day]=match;
  const check=new Date(year+'-'+month+'-'+day+'T00:00:00Z');
  if(!Number.isFinite(check.getTime())||check.toISOString().slice(0,10)!==year+'-'+month+'-'+day)return null;
  let normalized=value.replace(' UTC','Z').replace(' ','T').replace(/([+-]\d{2})(\d{2})$/,'$1:$2');
  if(normalized.includes('T')&&!/(?:Z|[+-]\d{2}:\d{2})$/.test(normalized))normalized+='Z';
  const ms=Date.parse(normalized);
  return Number.isFinite(ms)?new Date(ms).toISOString():null;
}
export function validateDexRequest(body) {
  if (!body || Object.keys(body).some(k=>!['operation','name','days'].includes(k)) || !OPS.has(body.operation)) throw Error('invalid operation');
  const days = body.days ?? 7;
  if (!Number.isInteger(days)||days<1||days>7) throw Error('invalid days');
  const profile = ['malware','actor','attack','attack-ics','attack-mobile','galaxy-actor','galaxy-ransomware','galaxy-botnet','galaxy-rat','research-malware','research-actor'].includes(body.operation);
  const name = typeof body.name==='string' ? body.name.trim() : '';
  if ((profile && (!name || name.length>100 || !/^[\p{L}\p{N} ._'()+-]+$/u.test(name))) || (!profile && body.name!==undefined)) throw Error('invalid name');
  if(body.operation.startsWith('attack')&&!ATTACK_ID.test(name.toUpperCase()))throw Error('invalid ATT&CK ID');
  return {operation:body.operation,days,...(profile?{name}:{})};
}
// Aggregate only. No raw IOC list or external payloads are returned.
export function aggregateThreatFox(raw) {
  if (raw?.query_status==='no_result') return {rows:0,unique:0,families:[],tags:[],types:[],invalid:0,timeline:[],undated:0};
  if (raw?.query_status!=='ok'||!Array.isArray(raw.data)) throw Error('invalid ThreatFox response');
  const unique = new Set(), pairs = new Set(), tagPairs = new Set(), typePairs = new Set(), families = new Map(), tags=new Map(),types=new Map();
  const earliestByIoc=new Map(),confidencePairs=new Map();
  let invalid=0;
  for (const r of raw.data) {
    if (typeof r?.ioc!=='string'||!r.ioc||typeof r.ioc_type!=='string'||!familyPattern.test(r.malware??'')) {invalid++;continue;}
    const key=r.ioc_type+'\0'+r.ioc;
    unique.add(key);
    const id=r.malware.toLowerCase(),pair=id+'\0'+key;
    let f=families.get(id);
    if (!f) {f={id,name:safeText(r.malware_printable)||id,count:0,first:null,last:null,aliases:[],recordIds:[],confidenceTotal:0,confidenceCount:0};families.set(id,f);}
    for (const t of [...new Set(array(r.tags).map(x=>safeText(x,100)).filter(Boolean))]) {
      const tagKey=t+'\0'+key;if(!tagPairs.has(tagKey)){tagPairs.add(tagKey);count(tags,t);}
    }
    const type=safeText(r.ioc_type);const typeKey=type+'\0'+key;
    if(!typePairs.has(typeKey)){typePairs.add(typeKey);count(types,type);}
    if(!pairs.has(pair)){pairs.add(pair);f.count++;}
    f.aliases=[...new Set([...f.aliases,...(typeof r.malware_alias==='string'?r.malware_alias.split(',').map(x=>safeText(x,80)).filter(Boolean):[])])].slice(0,20);
    const first=utcDate(r.first_seen),last=utcDate(r.last_seen);
    if(first&&(!earliestByIoc.has(key)||first<earliestByIoc.get(key)))earliestByIoc.set(key,first);
    if(first&&(!f.first||first<f.first))f.first=first;
    if(last&&(!f.last||last>f.last))f.last=last;
    if(r.confidence_level!==null&&r.confidence_level!==undefined&&r.confidence_level!==''&&Number.isFinite(Number(r.confidence_level))&&Number(r.confidence_level)>=0&&Number(r.confidence_level)<=100){const v=Number(r.confidence_level);const previous=confidencePairs.get(pair);if(previous===undefined){confidencePairs.set(pair,v);f.confidenceTotal+=v;f.confidenceCount++;}else if(v>previous){confidencePairs.set(pair,v);f.confidenceTotal+=v-previous;}}
    if(/^\d{1,20}$/.test(String(r.id??''))&&f.recordIds.length<5&&!f.recordIds.includes(String(r.id)))f.recordIds.push(String(r.id));
  }
  const byDay=new Map();for(const first of earliestByIoc.values())count(byDay,first.slice(0,10));
  return {rows:raw.data.length,unique:unique.size,invalid,timeline:[...byDay].sort(([a],[b])=>a.localeCompare(b)),undated:unique.size-earliestByIoc.size,families:[...families.values()].sort((a,b)=>b.count-a.count||a.id.localeCompare(b.id)),tags:sortCounts(tags),types:sortCounts(types)};
}
export function createThreatDex({env=process.env,fetchImpl=fetch,now=()=>new Date().toISOString(),nowMs=()=>Date.now()}={}) {
  const attack = createDexAttack({fetchImpl,now,nowMs});
  const galaxy = createDexGalaxy({fetchImpl,now,nowMs});
  const cache=new BoundedCache({maxEntries:12,maxBytes:24_000_000,now:nowMs});
  const load=(key,ttl,fn)=>cache.getOrLoad(key,fn,{namespace:'threatdex',ttlMs:ttl});
  const request=(url,opts={})=>fetchJson(url,{fetchImpl,signal:AbortSignal.timeout(8000),maxBytes:12_000_000,...opts,redirect:'error'});
  const recent=days=>load('fox:'+days,300000,async()=>{
    if(!env.ABUSECH_API_KEY)throw Error('provider unconfigured');
    return {retrievedAt:now(),...aggregateThreatFox(await request(FOX,{method:'POST',headers:{'Auth-Key':env.ABUSECH_API_KEY,'Content-Type':'application/json'},body:JSON.stringify({query:'get_iocs',days})}))};
  });
  const familyObservations=id=>load('fox:family:'+id,300000,async()=>{
    if(!familyPattern.test(id)||!env.ABUSECH_API_KEY)throw Error('provider unconfigured or invalid family');
    const raw=await request(FOX,{method:'POST',headers:{'Auth-Key':env.ABUSECH_API_KEY,'Content-Type':'application/json'},body:JSON.stringify({query:'malwareinfo',malware:id,limit:1000})});
    const d=aggregateThreatFox(raw);
    return {retrievedAt:now(),returnedRows:d.rows,invalid:d.invalid,family:d.families.find(f=>f.id===id),otherLabels:d.families.filter(f=>f.id!==id).length};
  });
  const catalog=()=>load('families',3600000,async()=>{
    const raw=await request(MAL+'/api/get/families');
    if(!raw||typeof raw!=='object'||Array.isArray(raw))throw Error('invalid family catalog');
    const entries=Object.entries(raw).filter(([id,v])=>familyPattern.test(id)&&v&&typeof v==='object'&&typeof v.common_name==='string');
    if(!entries.length)throw Error('empty family catalog');
    return {retrievedAt:now(),entries:entries.map(([id,v])=>({id,name:safeText(v.common_name),aliases:names(v.alt_names).slice(0,30),description:safeText(v.description,1800),actors:names(v.attribution),updated:safeText(v.updated,40),referenceCount:array(v.urls).length,publicationUrls:publicationUrls(v.urls)}))};
  });
  const actorCatalog=()=>load('actors',3600000,async()=>{
    const raw=await request(MAL+'/api/get/actors');
    if(!raw||typeof raw!=='object'||Array.isArray(raw))throw Error('invalid actor catalog');
    const entries=Object.entries(raw).filter(([id,v])=>validActorId(id)&&v&&typeof v==='object'&&typeof v.value==='string');
    if(!entries.length)throw Error('empty actor catalog');
    return entries.map(([id,v])=>{
      const m=v.meta??{};
      return {id,name:safeText(v.value),uuid:uuid(v.uuid),aliases:names(m.synonyms??v.synonyms),description:safeText(v.description,1800),
        country:metadataText(m.country??v.country),attributionConfidence:metadataText(m['attribution-confidence']),
        since:metadataText(m.since),sponsor:metadataText(m['cfr-suspected-state-sponsor']),
        incident:metadataText(m['cfr-type-of-incident']),targetSectors:metadataText(m['targeted-sector']??m['cfr-target-category']),
        victims:metadataText(m['cfr-suspected-victims']),victimology:metadataText(m.victimology),
        attackRefs:[...new Set(array(m.refs).map(attackGroupRef).filter(Boolean))],
        referenceCount:array(m.refs??m.references).length,publicationUrls:publicationUrls(m.refs??m.references),
        related:array(v.related).filter(r=>uuid(r?.['dest-uuid'])).map(r=>({id:uuid(r['dest-uuid']),type:safeText(r.type,60)||'unspecified',tags:names(r.tags)}))};
    });
  });
  const scope=(d,days)=>section('DATASET / COVERAGE',['SOURCE: ThreatFox recent IOC response','WINDOW: '+days+' day(s), based on first_seen','RETRIEVED: '+d.retrievedAt,'RETURNED ROWS: '+d.rows,'UNIQUE TYPED IOC VALUES: '+d.unique,'SKIPPED INVALID ROWS: '+d.invalid,'Counts describe returned data only; not global prevalence or infection counts.']);
  const bars=(items,denom)=>items.slice(0,20).map(([name,n],i)=>String(i+1).padStart(2,'0')+'  '+name+'  '+n+'  ['+'█'.repeat(Math.round(12*n/Math.max(denom,1)))+'░'.repeat(12-Math.round(12*n/Math.max(denom,1)))+']');
  return async input=>{
    const {operation,days,name}=validateDexRequest(input);
    if(operation.startsWith('galaxy-'))return galaxy(operation.slice(7),name);
    if(operation.startsWith('attack')) return attack(name.toUpperCase(),operation==='attack-ics'?'ics':operation==='attack-mobile'?'mobile':'enterprise');
    const sections=[],references=[],out=(title,status='OK')=>({schema:'threatdex-v1',title,status,sections,references:[...new Set(references)]});
    if(['top-malware','top-tags','stats','timeline'].includes(operation)){
      const d=await recent(days);sections.push(scope(d,days));references.push(FOX_DOC);
      if(operation==='top-malware')sections.push(section('TOP MALWARE LABELS',bars(d.families.map(f=>[f.name+' ('+f.id+')',f.count]),d.unique)));
      if(operation==='top-tags')sections.push(section('TOP SOURCE TAGS',bars(d.tags,d.unique)));
      if(operation==='timeline')sections.push(section('FIRST-SEEN DISTRIBUTION / UTC',['Each distinct typed IOC appears on its earliest returned first_seen date only.','Undated unique IOCs: '+d.undated,...d.timeline.slice(-31).map(([date,n])=>date+'  '+n+'  ['+'█'.repeat(Math.round(24*n/Math.max(1,...d.timeline.map(x=>x[1]))))+'░'.repeat(24-Math.round(24*n/Math.max(1,...d.timeline.map(x=>x[1]))))+']'),'Missing dates are not evidence of zero global activity.']));
      if(operation==='stats')sections.push(section('IOC TYPE DISTRIBUTION',bars(d.types,d.unique)),section('SUMMARY',['DISTINCT FAMILY LABELS: '+d.families.length,'DISTINCT TAGS: '+d.tags.length]));
      return out(operation.toUpperCase());
    }
    if(operation==='research-actor'||operation==='research-malware'){
      const isActor=operation==='research-actor';
      let entries;references.push(MAL_DOC);
      try {entries=isActor?await actorCatalog():(await catalog()).entries;}
      catch {sections.push(section('SOURCE COVERAGE',['Malpedia catalog unavailable; reference coverage unknown.']));return out(name,'PARTIAL');}
      const norm=name.toLowerCase();
      const matches=entries.filter(e=>[e.id,e.name,...e.aliases,...(e.uuid?[e.uuid]:[])].some(n=>n.toLowerCase()===norm));
      if(matches.length!==1){sections.push(section(matches.length?'AMBIGUOUS MATCH':'NO EXACT MATCH',matches.slice(0,20).map(e=>e.name+' ('+e.id+')')));return out(name,matches.length?'AMBIGUOUS':'NOT FOUND');}
      const e=matches[0],bib=MAL+'/api/get/bib/'+(isActor?'actor':'family')+'/'+encodeURIComponent(e.id);
      references.push(bib);
      const urls=e.publicationUrls??[];
      sections.push(section('RESEARCH INDEX',['ENTITY: '+e.name,'CATALOG ID: '+e.id,'REPORTED REFERENCE ENTRIES: '+e.referenceCount,'DISTINCT SANITIZED REFERENCE URLS: '+urls.length,'Bibliography linked at source; publication authors and dates are not parsed. Source references are not necessarily independent publications.']),section('CATALOG REFERENCE URLS',urls.slice(0,30).map((u,i)=>String(i+1).padStart(2,'0')+'  '+u.replace(/^http/i,'hxxp')).concat(urls.length>30?['OMITTED: '+(urls.length-30)]:[])));
      return out(e.name+' / RESEARCH');
    }
    const c=await catalog();references.push(MAL_DOC);
    if(operation==='top-actors'){
      const counts=new Map();
      for(const f of c.entries)for(const actor of f.actors)count(counts,actor);
      sections.push(section('CATALOG COVERAGE',['SOURCE: Malpedia family catalog','RETRIEVED: '+c.retrievedAt,'FAMILIES: '+c.entries.length,'Metric: distinct family records explicitly associated with each source actor label. Not current activity or confirmed operator attribution.']),section('MOST DOCUMENTED ACTOR LABELS',bars(sortCounts(counts),c.entries.length)));
      return out('TOP ACTORS / CATALOG ASSOCIATIONS');
    }
    if(operation==='actor'){
      const norm=name.toLowerCase();
      let actors;
      try { actors=await actorCatalog(); }
      catch {
        sections.push(section('CATALOG COVERAGE',['Actor metadata unavailable; identity and biography cannot be verified.']));
        return out(name,'PARTIAL');
      }
      references.push(MAL+'/api/get/actors');
      const matches=actors.filter(actor=>[actor.id,actor.name,actor.uuid??'',...actor.aliases].some(label=>label.toLowerCase()===norm));
      if(matches.length!==1){
        sections.push(section(matches.length?'AMBIGUOUS MATCH':'NO EXACT MATCH',matches.slice(0,20).map(actor=>actor.name+' ('+actor.id+')')));
        return out(name,matches.length?'AMBIGUOUS':'NOT FOUND');
      }
      const actor=matches[0];
      // Link by catalog ID only; alias overlap does not establish a family relationship.
      const assoc=c.entries.filter(f=>f.actors.some(label=>label===actor.id||label===actor.name));
      references.push(MAL+'/api/get/actor/'+encodeURIComponent(actor.id),...actor.attackRefs);
      sections.push(section('ACTOR PROFILE',['DESIGNATION: '+actor.name,'CATALOG ID: '+actor.id,'BIOGRAPHY: '+(actor.description||unavailable),'ALIASES: '+(actor.aliases.slice(0,30).join(', ')||unavailable),'REPORTED ORIGIN: '+(actor.country||unavailable),'SOURCE ATTRIBUTION CONFIDENCE: '+(actor.attributionConfidence||unavailable),'REPORTED ACTIVE SINCE: '+(actor.since||unavailable),'SUSPECTED SPONSOR: '+(actor.sponsor||unavailable),'REPORTED INCIDENT TYPE: '+(actor.incident||unavailable),'TARGET SECTORS: '+(actor.targetSectors||unavailable),'REPORTED VICTIMS: '+(actor.victims||unavailable),'VICTIMOLOGY: '+(actor.victimology||unavailable),'ATT&CK GROUP IDs: '+(actor.attackRefs.map(ref=>ref.match(/G\d{4}/)[0]).join(', ')||unavailable),'REFERENCE COUNT: '+actor.referenceCount]),section('CATALOG ASSOCIATIONS',['ASSOCIATED FAMILIES: '+assoc.length,...assoc.slice(0,25).map(f=>f.name+' ('+f.id+')'),'Historical associations do not prove current operator activity.']));
      if(actor.related.length){
        const byUuid=new Map(actors.filter(a=>a.uuid).map(a=>[a.uuid,a.name]));
        sections.push(section('SOURCE-REPORTED CLUSTER RELATIONSHIPS',[...actor.related.slice(0,25).map(r=>(byUuid.get(r.id)??r.id)+' | '+r.type+' | '+(r.tags.join(', ')||'confidence not supplied')), 'Related clusters are not automatically aliases.','TOTAL SOURCE RELATIONSHIPS: '+actor.related.length]));
      }
      if(actor.attackRefs.length) sections.push(section('ATT&CK PROFILE PIVOTS',actor.attackRefs.map(ref=>'dex attack '+ref.match(/G\d{4}/)[0])));
      return out(actor.name);
    }
    const norm=name.toLowerCase();
    const matches=c.entries.filter(f=>[f.id,f.name,...f.aliases].some(n=>n.toLowerCase()===norm));
    if(matches.length!==1){sections.push(section(matches.length?'AMBIGUOUS MATCH':'NO EXACT MATCH',matches.slice(0,20).map(f=>f.name+' ('+f.id+')')));return out(name,matches.length?'AMBIGUOUS':'NOT FOUND');}
    const f=matches[0];references.push(MAL+'/details/'+encodeURIComponent(f.id));
    sections.push(section('MALWARE PROFILE',['NAME: '+f.name,'ID: '+f.id,'ALIASES: '+(f.aliases.join(', ')||unavailable),'PLATFORM LABEL: '+f.id.split('.')[0],'DESCRIPTION: '+(f.description||unavailable),'CATALOG UPDATED: '+(f.updated||unavailable),'REPORTED ACTORS: '+(f.actors.slice(0,40).join(', ')||unavailable),'CATALOG REFERENCE COUNT: '+f.referenceCount]));
    let partial=false;
    try{
      const d=await recent(days);const entry=d.families.find(x=>x.id===f.id);references.push(FOX_DOC,...(entry?.recordIds??[]).map(id=>'https://threatfox.abuse.ch/ioc/'+id+'/'));
      sections.push(scope(d,days),section('OBSERVATIONS IN WINDOW',['UNIQUE ASSOCIATED IOC VALUES: '+(entry?.count??0),'EARLIEST RETURNED FIRST_SEEN: '+(entry?.first||unavailable),'LATEST RETURNED LAST_SEEN: '+(entry?.last||unavailable),'MEAN MAX REPORTED CONFIDENCE PER IOC: '+(entry?.confidenceCount?(entry.confidenceTotal/entry.confidenceCount).toFixed(1)+'/100':unavailable),'Dates describe IOC observations, not malware creation or first deployment.']));
    }catch{sections.push(section('OBSERVATION COVERAGE',['ThreatFox recent response unavailable; counts and dates unknown.']));partial=true;}
    try{
      const d=await familyObservations(f.id), entry=d.family;
      references.push(FOX_DOC,...(entry?.recordIds??[]).map(id=>'https://threatfox.abuse.ch/ioc/'+id+'/'));
      sections.push(section('BOUNDED FAMILY HISTORY',['SOURCE: ThreatFox malwareinfo; at most 1,000 returned rows','RETRIEVED: '+d.retrievedAt,'RETURNED ROWS: '+d.returnedRows,'UNIQUE FAMILY IOC VALUES: '+(entry?.count??0),'EARLIEST RETURNED FIRST_SEEN: '+(entry?.first||unavailable),'LATEST RETURNED LAST_SEEN: '+(entry?.last||unavailable),'OTHER RETURNED FAMILY LABELS: '+d.otherLabels,'SKIPPED INVALID ROWS: '+d.invalid,'Not lifetime history: expired IOCs and rows beyond the API limit are absent.']));
    }catch{sections.push(section('FAMILY HISTORY COVERAGE',['ThreatFox malwareinfo unavailable.']));partial=true;}
    return out(f.name,partial?'PARTIAL':'OK');
  };
}
