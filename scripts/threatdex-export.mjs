import { open } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { analyzeThreatFoxExport, exportReport, MAX_EXPORT_BYTES } from '../src/core/threatdex-export.js';
import { formatNfoReport } from '../app/renderers.js';

async function main(){
  const [file,...options]=process.argv.slice(2);
  if(!file||file.startsWith('--'))throw Error('usage: node scripts/threatdex-export.mjs FILE [--days=30|180] [--as-of=ISO_TIMESTAMP]');
  let days=null,asOf=new Date().toISOString();
  const seen=new Set();
  for(const option of options){
    const [key,...rest]=option.split('=');
    if(seen.has(key)||!['--days','--as-of'].includes(key))throw Error('invalid option');
    seen.add(key);const value=rest.join('=');
    if(key==='--days') {if(!/^\d{1,3}$/.test(value))throw Error('invalid days');days=Number(value);}
    else asOf=value;
  }
  const handle=await open(file,'r');
  let data;
  try{
    const st=await handle.stat();
    if(!st.isFile()||st.size>MAX_EXPORT_BYTES)throw Error('expected regular JSON file within size limit');
    const chunks=[];let total=0;
    for await(const chunk of handle.createReadStream({autoClose:false})){
      total+=chunk.length;if(total>MAX_EXPORT_BYTES)throw Error('export size limit exceeded');chunks.push(chunk);
    }
    data=Buffer.concat(chunks,total);
  }finally{await handle.close();}
  let raw;
  try{raw=JSON.parse(data.toString('utf8').replace(/^\uFEFF/,''));}catch{throw Error('invalid extracted JSON');}
  const analysis=analyzeThreatFoxExport(raw,{days,asOf});
  const report=exportReport(analysis,createHash('sha256').update(data).digest('hex'));
  process.stdout.write(formatNfoReport(report,['https://threatfox.abuse.ch/export/','https://threatfox.abuse.ch/api/'])+'\n');
}
main().catch(()=>{process.stderr.write('ThreatDex export analysis failed. Supply an extracted grouped ThreatFox JSON file (max 128 MiB / 300,000 rows), optional --days=1..180 and --as-of=ISO_TIMESTAMP. No ZIP or remote URL input.\n');process.exitCode=1;});
