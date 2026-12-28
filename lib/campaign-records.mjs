// Preserve analyst evidence and extension metadata across edits; clear stale status only when revalidated or evidence changes.
export function mergeCampaignEdits(previous=[],edited=[]) {
 const names=edited.map(c=>c.name);
 if(new Set(names).size!==names.length)throw new Error('Campaign names must be unique before saving.');
 return edited.map(c=>{
  const matches=previous.filter(old=>old?.name===c.name);
  if(matches.length>1)throw new Error('Existing campaign identity is ambiguous; resolve duplicate names before saving.');
  const old=matches[0];
  const core=x=>JSON.stringify([x.date||'',x.name,x.summary,[...(x.sources||[])].sort()]);
  if(!old){
   const next={...c};
   delete next.revalidated;
   if(Array.isArray(next.evidence)&&!next.evidence.length)delete next.evidence;
   return next;
  }
  const coreChanged=core(old)!==core(c);
  const nextEvidence=Array.isArray(c.evidence)?c.evidence:old.evidence;
  const evidenceChanged=Array.isArray(c.evidence)&&JSON.stringify(c.evidence)!==JSON.stringify(old.evidence||[]);
  const next={...old,...c};
  delete next.revalidated;
  if(!nextEvidence?.length){
   delete next.evidence;
   delete next.evidenceStatus;
  }else{
   next.evidence=nextEvidence;
   if(c.revalidated===true||evidenceChanged)delete next.evidenceStatus;
   else if(coreChanged)next.evidenceStatus='stale';
  }
  return next;
 });
}
