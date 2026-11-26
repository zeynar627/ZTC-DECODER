const $ = (s) => document.querySelector(s);
const MAX_FILE = 64 * 1024 * 1024, MAX_BATCH = 256 * 1024 * 1024, TIMEOUT = 60_000;
const names = ['Summary', 'Input file information', 'Format and version detection', 'Protection and obfuscation findings', 'Safe processing and extraction', 'Bytecode disassembly', 'Control-flow analysis', 'Decompilation process', 'Deobfuscation passes', 'String and constant recovery', 'Source quality and validation', 'Performance and resource usage', 'Warnings, errors, limitations', 'Output artifacts', 'Final result'];
const jobs = []; let selected = null, active = null, tab = 'source', counter = 0;
const encoder = new TextEncoder();
const size = n => n < 1024 ? `${n} B` : n < 1048576 ? `${(n/1024).toFixed(1)} KB` : `${(n/1048576).toFixed(1)} MB`;
const hash = async bytes => Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes)), x => x.toString(16).padStart(2,'0')).join('');
function identify(b) {
  const sig = (...v) => v.every((x,i) => b[i] === x);
  if (!b.length) return {kind:'unknown', label:'Empty file', confidence:'unknown'};
  if (sig(27,76,117,97)) return {kind: 'bytecode', label: b.length >= 12 && b[4]>=0x51 && b[4]<=0x55 ? `Lua ${b[4] >> 4}.${b[4] & 15} bytecode (header)` : 'Lua bytecode (truncated or unsupported header)', confidence: b.length >= 12 && b[4]>=0x51 && b[4]<=0x55 ? 'medium' : 'unknown'};
  if (sig(27,76,74)) return {kind:'bytecode',label: b.length >= 5 && (b[3]===1 || b[3]===2) ? `LuaJIT 2.${b[3]-1} bytecode (header)` : 'LuaJIT bytecode (truncated or unsupported header)',confidence:b.length >= 5 && (b[3]===1 || b[3]===2) ? 'medium' : 'unknown'};
  if (sig(80,75,3,4) || sig(80,75,5,6)) return {kind:'container',label:'ZIP container',confidence:'high'};
  if (sig(31,139)) return {kind:'container',label:'gzip container',confidence:'high'};
  if (sig(77,90)) return {kind:'native',label:'PE executable candidate',confidence:'medium'};
  if (sig(127,69,76,70)) return {kind:'native',label:'ELF executable',confidence:'high'};
  if ([0xfeedface,0xfeedfacf,0xcefaedfe,0xcffaedfe,0xcafebabe].includes(new DataView(b.buffer,b.byteOffset,Math.min(b.byteLength,4)).byteLength === 4 ? new DataView(b.buffer,b.byteOffset,4).getUint32(0) : 0)) return {kind:'native',label:'Mach-O binary candidate',confidence:'medium'};
  if (b[0]>=3 && b[0]<=14 && b.length>4) return {kind:'bytecode',label:`Possible Luau bytecode v${b[0]} (parser verification required)`,confidence:'low'};
  try { const text = new TextDecoder('utf-8',{fatal:true}).decode(b); if (!text.includes('\0') && /\b(function|local|end|then|continue|type)\b/.test(text)) return {kind:'source',label:'Possible Lua/Luau source',confidence:'medium',text}; } catch {}
  return {kind:'unknown',label:'Unknown binary or text',confidence:'low'};
}
async function inflateLimited(bytes, format) {
  const reader = new Blob([bytes]).stream().pipeThrough(new DecompressionStream(format)).getReader();
  const chunks=[]; let total=0;
  try { while(true) { const {done,value}=await reader.read(); if(done) break; total+=value.length; if(total>MAX_FILE || total>Math.max(1,bytes.length)*1000) throw new Error('Extraction exceeds the size or 1000:1 compression ratio limit.'); chunks.push(value); } } catch(e) { await reader.cancel().catch(()=>{}); throw e; }
  const out=new Uint8Array(total);let at=0;for(const c of chunks){out.set(c,at);at+=c.length;}return out;
}
async function extractContainer(bytes,label) {
  if(label==='gzip container') return {bytes:await inflateLimited(bytes,'gzip'),name:'gzip payload'};
  // Read the central directory so ZIP files using data descriptors work too.
  const view=new DataView(bytes.buffer,bytes.byteOffset,bytes.byteLength), n=bytes.length;
  let end=-1; for(let i=n-22;i>=Math.max(0,n-65557);i--) if(view.getUint32(i,true)===0x06054b50 && i+22+view.getUint16(i+20,true)===n){end=i;break;}
  if(end<0) throw new Error('Invalid ZIP directory.');
  const count=view.getUint16(end+10,true), cdsize=view.getUint32(end+12,true), start=view.getUint32(end+16,true);
  if(view.getUint16(end+4,true)||view.getUint16(end+6,true)||count!==view.getUint16(end+8,true)||start+cdsize>end||count===0xffff) throw new Error('Multi-disk or ZIP64 archives are not supported.');
  let p=start, entries=[];
  for(let i=0;i<count;i++){
    if(p+46>start+cdsize||view.getUint32(p,true)!==0x02014b50) throw new Error('Invalid ZIP directory entry.');
    const crc=view.getUint32(p+16,true), flags=view.getUint16(p+8,true), method=view.getUint16(p+10,true), compressed=view.getUint32(p+20,true), uncompressed=view.getUint32(p+24,true), nl=view.getUint16(p+28,true), extra=view.getUint16(p+30,true), comment=view.getUint16(p+32,true), offset=view.getUint32(p+42,true), next=p+46+nl+extra+comment;
    if(next>start+cdsize) throw new Error('Truncated ZIP entry.');
    const name=new TextDecoder().decode(bytes.subarray(p+46,p+46+nl)); if(!name.endsWith('/'))entries.push({name,crc,flags,method,compressed,uncompressed,offset}); p=next;
  }
  if(entries.length!==1) throw new Error('ZIP extraction currently supports exactly one file per archive.');
  const e=entries[0]; if(e.flags&1) throw new Error('Encrypted ZIP entries are not supported.');
  if(e.uncompressed>MAX_FILE||e.uncompressed>Math.max(1,e.compressed)*1000) throw new Error('Extraction exceeds the size or 1000:1 compression ratio limit.');
  if(e.offset+30>start||view.getUint32(e.offset,true)!==0x04034b50)throw new Error('Invalid ZIP local header.');
  const data=e.offset+30+view.getUint16(e.offset+26,true)+view.getUint16(e.offset+28,true);if(data+e.compressed>start)throw new Error('Truncated ZIP data.');
  const packed=bytes.subarray(data,data+e.compressed);let unpacked;if(e.method===0)unpacked=packed.slice();else if(e.method===8)unpacked=await inflateLimited(packed,'deflate-raw');else throw new Error(`ZIP compression method ${e.method} is not supported.`);
  if(unpacked.length!==e.uncompressed)throw new Error('ZIP uncompressed size does not match its directory.');
  let crc=0xffffffff; for(const byte of unpacked){crc^=byte;for(let i=0;i<8;i++)crc=(crc>>>1)^((crc&1)?0xedb88320:0);} if(((crc^0xffffffff)>>>0)!==e.crc)throw new Error('ZIP CRC check failed.'); return {bytes:unpacked,name:e.name};
}
function addFiles(list) {
  const files = Array.from(list || []); if (!files.length) return;
  if (files.reduce((n,f)=>n+f.size,0)>MAX_BATCH) { alert('Batch exceeds 256 MB. Choose a smaller batch.'); return; }
  for (const file of files) {
    const j = { id: (++counter).toString().padStart(4,'0'), file, status:'Queued', warnings:[], artifacts:{}, sections:[], created:new Date().toISOString() };
    jobs.push(j);
    if (file.size>MAX_FILE) { j.status='Rejected'; j.warnings.push('File exceeds the 64 MB limit.'); j.format={label:'Not inspected',confidence:'unknown'}; makeSections(j); }
  }
  if (!selected) selected=jobs[0]; render(); pump();
}
async function pump() {
  if (active) return;
  const j=jobs.find(x=>x.status==='Queued'); if (!j) return;
  active=j; j.status='Reading'; j.start=performance.now(); render();
  try {
    let bytes = new Uint8Array(await j.file.arrayBuffer());
    if (active!==j) return;
    j.sha256=await hash(bytes);
    if (active!==j) return;
    j.format=identify(bytes);
    if (j.format.kind==='container') { const container=j.format.label; j.status='Extracting'; render(); const extracted=await extractContainer(bytes,container); if(active!==j)return; bytes=extracted.bytes; j.container=`${container} → ${extracted.name}`; j.format=identify(bytes); j.warnings.push(`Extracted ${extracted.name} from ${container}; nested containers are not supported.`); }
    if (j.format.kind==='source') { j.artifacts.source=j.format.text; j.warnings.push('Input looks like source; it was not decompiled or syntax validated.'); j.status='Source detected'; }
    else if (j.format.kind==='bytecode') { await runEngine(j, bytes); }
    else { j.status='Unsupported'; j.warnings.push(j.format.kind==='container' ? 'Container extraction is not implemented in this build. Extract the bytecode separately.' : j.format.kind==='native' ? 'Native loader analysis and Ghidra are not available in this build.' : 'Format not recognized. Encrypted or packed data cannot be decoded without a supported format, loader, or key.'); }
  } catch(e) { if (active!==j) return; j.status='Failed'; j.warnings.push(String(e?.message || e)); }
  if (active!==j) return;
  j.elapsed=Math.round(performance.now()-j.start);
  for (const [key,value] of Object.entries(j.artifacts)) j[`${key}Hash`]=await hash(encoder.encode(value));
  if (active!==j) return;
  makeSections(j); active=null; render(); pump();
}
function runEngine(j, bytes) {
  return new Promise(resolve=>{
    const worker=new Worker(new URL('./worker.js',import.meta.url),{type:'module'}); j.worker=worker;
    let index=0; const modes=['decompile','disassemble','cfg']; let finished=false, failed=false;
    const finish=()=>{if(finished)return; finished=true; clearTimeout(timer); worker.terminate(); j.worker=null; resolve();};
    j.stop=()=>{j.status='Cancelled';j.warnings.push('Processing was cancelled.');finish();};
    const timer=setTimeout(()=>{j.status='Timed out';j.warnings.push('Processing exceeded the 60 second browser limit.');finish();},TIMEOUT);
    const next=()=>{j.status=['Decompiling','Disassembling','Building CFG'][index];render();const copy=bytes.slice().buffer;worker.postMessage({id:index+1,bytes:copy,mode:modes[index],flatten:false},[copy]);};
    worker.onmessage=({data})=>{
      if(!data.ok){failed=true;j.warnings.push(`${modes[index]}: ${data.error}`); if(index===0){j.status='Failed';finish();return;} if(data.fatal){j.status='Partial';finish();return;}}
      else j.artifacts[['source','disasm','cfg'][index]]=data.output;
      index++; if(index<modes.length) next(); else {j.status=failed?'Partial':'Complete'; if(j.format.label.startsWith('Possible Luau')) {j.format.label=j.format.label.replace('Possible Luau','Luau').replace(' (parser verification required)',' (parsed)');j.format.confidence='medium';} j.warnings.push('Decompiled output has not been syntax validated and may differ from the original program.'); if(j.format.label.startsWith('LuaJIT')) j.warnings.push('LuaJIT-specific semantics may not be fully recoverable.'); finish();}
    };
    worker.onerror=e=>{e.preventDefault();j.status='Failed';j.warnings.push(`Worker error: ${e.message || 'unknown error'}`);finish();}; next();
  });
}
function makeSections(j){
  const a=j.artifacts, f=j.format || {label:'Not inspected',confidence:'unknown'};
  const vals=[
    `Status: ${j.status}\nWarnings: ${j.warnings.length}`,
    `Name: ${j.file.webkitRelativePath || j.file.name}\nSize: ${size(j.file.size)} (${j.file.size} bytes)\nSHA-256: ${j.sha256 || 'not calculated'}\nReceived: ${j.created}`,
    `Detection: ${f.label}\nConfidence: ${f.confidence}\nDetection uses content, not the file extension. A successful parser result is the stronger check.`,
    `${j.container ? `Extracted: ${j.container}` : f.kind==='container'?'Container detected.':f.kind==='native'?'Native binary candidate detected.':'No supported wrapper identified.'}\nUnknown encryption and custom virtual machines are not decrypted.`,
    'Processing is local to this browser. The input is not executed or modified. ZIP supports one unencrypted file; gzip supports one payload. Extraction is capped at 64 MB and a 1000:1 ratio.',
    a.disasm ? `Instruction listing generated (${a.disasm.split('\n').length} lines).` : 'No disassembly generated.',
    a.cfg ? 'Graphviz DOT for the main function generated.' : 'No control-flow graph generated.',
    a.source ? (f.kind==='source'?'Input source displayed unchanged.':'Source emitted by the upstream Rust engine.') : 'No source generated.',
    'Not run in this workspace. The upstream CLI supports optional deobfuscation.',
    'No independent string or constant recovery statistics are available.',
    'Output syntax and semantic equivalence have not been independently validated. Names without debug information may be inferred.',
    `Elapsed: ${j.elapsed === undefined ? 'not measured' : `${j.elapsed} ms`}\nBrowser job timeout: 60 seconds. Memory use is not measured.`,
    j.warnings.length ? j.warnings.join('\n') : 'None.',
    ['source','disasm','cfg'].filter(k=>a[k]!==undefined).map(k=>`${k}: SHA-256 ${j[`${k}Hash`] || 'not calculated'}`).join('\n') || 'No engine artifacts generated.',
    `Result: ${j.status}\nReview warnings and output before use.`
  ];
  j.sections=names.map((name,i)=>({number:String(i).padStart(2,'0'),name,detail:vals[i]}));
}
function report(j){return ['ZTC LUA DECOMPILER REPORT',`Job ${j.id} | ${j.created}`,'='.repeat(80),...j.sections.flatMap(s=>[`${s.number} ${s.name.toUpperCase()}`,'-'.repeat(80),s.detail,''])].join('\n');}
function analysis(j){return JSON.stringify({jobId:j.id,status:j.status,created:j.created,input:{name:j.file.name,size:j.file.size,sha256:j.sha256 || null},format:j.format ? {kind:j.format.kind,label:j.format.label,confidence:j.format.confidence} : null,warnings:j.warnings,sections:j.sections},null,2);}
function content(j,t){return t==='report'?report(j):t==='analysis'?analysis(j):t==='warnings'?(j.warnings.join('\n')||'No warnings.'):j.artifacts[t]??'No output available for this job.';}
function display(j,t){const value=content(j,t);$('#output').textContent=value;$('#gutter').textContent=value.split('\n').map((_,i)=>i+1).join('\n');}
function render(){
  $('#job-count').textContent=String(jobs.length).padStart(2,'0');$('#queue-count').textContent=`${jobs.length} FILE${jobs.length===1?'':'S'}`;
  const list=$('#job-list'); if(jobs.length){list.replaceChildren();for(const j of jobs){const b=document.createElement('button');b.className=`job-item${selected===j?' selected':''}`;const strong=document.createElement('strong');strong.textContent=j.file.name;const small=document.createElement('small');small.textContent=`${j.id}  ·  ${j.status}`;b.append(strong,small);b.onclick=()=>{selected=j;tab='source';render();};list.append(b);}}
  $('#empty-result').hidden=!!selected;$('#result').hidden=!selected;$('#cancel').hidden=!(selected && (selected===active || selected.status==='Queued'));
  if(!selected)return; const j=selected;$('#result-title').textContent=j.file.name;$('#result-meta').textContent=`JOB ${j.id}  ·  ${j.status}  ·  ${size(j.file.size)}${j.format ? '  ·  '+j.format.label : ''}`;$('#warning-count').textContent=j.warnings.length;
  document.querySelectorAll('[data-tab]').forEach(b=>b.classList.toggle('selected',b.dataset.tab===tab));$('#view-label').textContent=tab.toUpperCase()+' OUTPUT';
  $('#code-wrap').hidden=tab==='analysis';$('#sections').hidden=tab!=='analysis';$('#section-detail').hidden=true;
  if(tab==='analysis'){const el=$('#sections');el.replaceChildren();for(const s of j.sections){const b=document.createElement('button');b.className='section-row';const left=document.createElement('strong');left.textContent=`${s.number}  ${s.name}`;const right=document.createElement('span');right.textContent='View section ↗';b.append(left,right);b.onclick=()=>{$('#section-detail').textContent=`${s.number} ${s.name}\n\n${s.detail}`;$('#section-detail').hidden=false;};el.append(b);}if(!j.sections.length)el.textContent='Analysis will appear when processing finishes.';} else display(j,tab);
  for(const b of document.querySelectorAll('[data-download]')) b.disabled= !j.sections.length || (['source','disasm','cfg'].includes(b.dataset.download) && j.artifacts[b.dataset.download]===undefined);
  $('#copy').disabled=!j.sections.length;$('#download').disabled=!j.sections.length || (['source','disasm','cfg'].includes(tab) && j.artifacts[tab]===undefined);
}
function download(j,t){const ext={source:j.format?.label.startsWith('Luau')?'luau':'lua',disasm:'txt',cfg:'dot',report:'txt',analysis:'json',warnings:'txt'}[t];const blob=new Blob([content(j,t)],{type:'text/plain;charset=utf-8'});const url=URL.createObjectURL(blob);const a=document.createElement('a');a.href=url;a.download=`ztc_${j.id}_${t}.${ext}`;a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);}
$('#choose').onclick=()=>$('#files').click();$('#folder').onclick=()=>$('#directory').click();for(const id of ['files','directory']) $(`#${id}`).onchange=e=>{addFiles(e.target.files);e.target.value='';};
for(const type of ['dragenter','dragover']) window.addEventListener(type,e=>{e.preventDefault();$('#drop').classList.add('over');});for(const type of ['dragleave','drop']) window.addEventListener(type,e=>{e.preventDefault();$('#drop').classList.remove('over');if(type==='drop')addFiles(e.dataTransfer.files);});window.addEventListener('paste',e=>{const files=Array.from(e.clipboardData?.files||[]);if(files.length)addFiles(files);});
document.querySelectorAll('[data-tab]').forEach(b=>b.onclick=()=>{tab=b.dataset.tab;render();});document.querySelectorAll('[data-download]').forEach(b=>b.onclick=()=>download(selected,b.dataset.download));$('#download').onclick=()=>download(selected,tab);$('#copy').onclick=async()=>{try{await navigator.clipboard.writeText(content(selected,tab));$('#copy').textContent='Copied';setTimeout(()=>$('#copy').textContent='Copy',1200);}catch{$('#copy').textContent='Copy failed';}};
$('#search').addEventListener('input',e=>{const q=e.target.value;if(q && tab!=='analysis') {const text=content(selected,tab);const pos=text.toLowerCase().indexOf(q.toLowerCase());if(pos>=0){const line=text.slice(0,pos).split('\n').length;$('#code-wrap').scrollTop=Math.max(0,(line-3)*20);}}});
$('#cancel').onclick=()=>{const j=selected;if(j===active){if(j.stop)j.stop();else{j.status='Cancelled';j.warnings.push('Processing was cancelled.');makeSections(j);active=null;render();pump();}}else if(j.status==='Queued'){j.status='Cancelled';j.warnings.push('Processing was cancelled.');makeSections(j);render();}};
