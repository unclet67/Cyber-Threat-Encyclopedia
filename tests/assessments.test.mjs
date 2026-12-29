import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { readFileSync, readdirSync } from 'node:fs';
import { createCampaignAssessmentDraft } from '../server/campaign-assessment.mjs';

export const actor = { id:'salt-typhoon',primaryName:'Salt Typhoon',campaigns:[{name:'Documented campaign',summary:'A campaign summary [S1].',sources:['S1']}],sources:[{ref:'S1',title:'Original report',publisher:'Publisher',date:'2025-09-01',url:'https://example.org/report',locator:'p. 1',provenance:{scope:'campaign',lineage:'fixture'}}],diamond:{infrastructure:'ACTOR LEVEL ONLY'},_revision:0 };
export function database() {
 const sql=new DatabaseSync(':memory:'); for(const f of readdirSync('drizzle').filter(f=>f.endsWith('.sql')).sort())sql.exec(readFileSync('drizzle/'+f,'utf8'));
 return {sql,prepare(q){return {bind(...args){return {async first(){return sql.prepare(q).get(...args)??null;},async all(){return {results:sql.prepare(q).all(...args)};},async run(){return {meta:{changes:sql.prepare(q).run(...args).changes}};}};}};}};
}
export const req=(body,user='owner',path='/api/assessments',origin='https://site.test')=>new Request('https://site.test'+path,{method:body?'POST':'GET',headers:{...(user?{'oai-authenticated-user-id':user}:{}),...(body?{'content-type':'application/json',origin}:{})},...(body?{body:JSON.stringify(body)}:{})});
test('campaign assessment never promotes actor-level facts; unsupported elements stay unknown',()=>{
 const before=JSON.stringify(actor);const draft=createCampaignAssessmentDraft(actor,'Documented campaign');
 assert.equal(draft.diamond.adversary.claims[0].classification,'unknown');
 assert.equal(draft.diamond.infrastructure.claims[0].classification,'unknown');
 assert.equal(draft.status,'draft');assert.equal(draft.publishable,false);assert.equal(JSON.stringify(actor),before);
 assert.ok(draft.jipoe.pirs.length);assert.ok(draft.jipoe.eeis.length);
});
test('accepts only explicitly reviewed campaign-linked evidence with a real excerpt and dated citation',async()=>{
 const {computeCampaignContextVersion,computeCampaignEvidenceVersion,reviewCampaignEvidence}=await import('../lib/campaign-records.mjs');
 const a=structuredClone(actor);
 a.campaigns[0].campaignId='cmp-doc-001';
 a.campaigns[0].evidence=[{element:'victim',text:'The campaign targeted telecom operators.',excerpt:'The campaign targeted telecom operators.',sourceRef:'S1',scope:'campaign',campaignScope:'cmp-doc-001',actorScope:'salt-typhoon',claimType:'source_reported_fact'}];
 // Legacy/unreviewed evidence must stay unknown (pending review)
 const unreviewed=createCampaignAssessmentDraft(a,'Documented campaign');
 assert.equal(unreviewed.diamond.victim.claims[0].classification,'unknown');
 assert.equal(unreviewed.evidenceLifecycle.status,'pending');
 // Explicit version-bound review produces sourced_fact
 const res=reviewCampaignEvidence(a,{
  campaignId:'cmp-doc-001',
  expectedContextVersion:computeCampaignContextVersion(a.id,a.campaigns[0],a.sources),
  expectedEvidenceVersion:computeCampaignEvidenceVersion(a.campaigns[0].evidence),
  decision:'approve',confirmFullSet:true,rationale:'Reviewed victim excerpt against dated reporting.',reviewer:'owner',
 });
 const reviewed={...a,campaigns:res.campaigns};
 const d=createCampaignAssessmentDraft(reviewed,'Documented campaign');
 assert.equal(d.diamond.victim.claims[0].classification,'sourced_fact');
 assert.equal(d.diamond.victim.claims[0].source_date,'2025-09-01');
 assert.equal(d.diamond.victim.claims[0].review_status,'current');
 // Mutating campaign sources or source date invalidates review and reverts to unknown
 const noSrc=structuredClone(reviewed);noSrc.campaigns[0].sources=[];
 assert.equal(createCampaignAssessmentDraft(noSrc,'Documented campaign').diamond.victim.claims[0].classification,'unknown');
 const badDate=structuredClone(reviewed);badDate.sources[0].date='2025-02-30';
 assert.equal(createCampaignAssessmentDraft(badDate,'Documented campaign').diamond.victim.claims[0].classification,'unknown');
});
test('assessment persistence is private, stale-safe and never updates profiles',async()=>{
 const {handleAssessments}=await import('../server/assessments.mjs');const db=database(),snapshot={actors:[actor]};
 assert.equal((await handleAssessments(req({},null),db,snapshot)).status,401);
 assert.equal((await handleAssessments(req({},'owner','/api/assessments','https://evil.test'),db,snapshot)).status,403);
 const r=await handleAssessments(req({action:'generate',actorId:actor.id,campaign:'Documented campaign'}),db,snapshot);assert.equal(r.status,201);const {assessment:d}=await r.json();
 assert.equal((await handleAssessments(req(null,'other','/api/assessments?id='+d.id),db,snapshot)).status,404);
 const review={action:'approve',id:d.id,expectedRevision:1,rationale:'Reviewed evidence; remaining unknowns accepted.',acknowledgeUnknowns:true};
 assert.equal((await handleAssessments(req({...review,acknowledgeUnknowns:false}),db,snapshot)).status,400);
 assert.equal((await handleAssessments(req(review),db,{actors:[{...actor,objectives:'Changed'}]})).status,409);
 const approved=await (await handleAssessments(req(review),db,snapshot)).json();assert.equal(approved.assessment.status,'approved');assert.equal(approved.assessment.history.at(-1).by,'owner');
 assert.equal((await handleAssessments(req(review),db,snapshot)).status,409);
 assert.equal(db.sql.prepare('SELECT COUNT(*) n FROM profiles').get().n,0);
});
test('real Salt Typhoon advisory assessment leaves uncaptured campaign elements unknown',()=>{
 const a=JSON.parse(readFileSync('data/bundle.json','utf8')).actors.find(a=>a.id==='salt-typhoon');
 const d=createCampaignAssessmentDraft(a,'AA25-239A multinational advisory');
 assert.ok(d.sources.length);assert.ok(Object.values(d.diamond).every(x=>x.claims[0].classification==='unknown'));
 assert.equal(d.publishable,false);assert.ok(d.campaignSummary.includes('['));
});
test('approval rejects a profile edit interleaved immediately before its atomic update',async()=>{
 const {handleAssessments}=await import('../server/assessments.mjs');const db=database(),snapshot={actors:[actor]};
 const {assessment:d}=await (await handleAssessments(req({action:'generate',actorId:actor.id,campaign:'Documented campaign'}),db,snapshot)).json();
 const hooked={prepare(q){const statement=db.prepare(q);return {bind(...args){const bound=statement.bind(...args);if(q.startsWith('UPDATE campaign_assessments'))return {...bound,async run(){db.sql.prepare('INSERT INTO profiles VALUES (?,?,?,?,?)').run('owner',actor.id,JSON.stringify({...actor,objectives:'Concurrent change'}),1,0);return bound.run();}};return bound;}};}};
 const result=await handleAssessments(req({action:'approve',id:d.id,expectedRevision:1,rationale:'Reviewed original source reporting.',acknowledgeUnknowns:true}),hooked,snapshot);
 assert.equal(result.status,409);assert.equal(JSON.parse(db.sql.prepare('SELECT document FROM campaign_assessments').get().document).status,'draft');
});
test('summary references never include rejected or duplicate source refs',()=>{
 const a=structuredClone(actor);a.campaigns[0].sources.push('S2');a.sources.push({ref:'S2',title:'Undated source',date:'',url:'https://example.org/undated'});
 const d=createCampaignAssessmentDraft(a,'Documented campaign');assert.ok(!d.campaignSummary.includes('[S2]'));assert.equal((d.campaignSummary.match(/\[S1\]/g)||[]).length,1);assert.ok(d.gaps.some(g=>g.includes('S2')));
});
test('stale campaign excerpts cannot generate sourced facts',()=>{
 const a=structuredClone(actor);a.campaigns[0].evidenceStatus='stale';a.campaigns[0].evidence=[{element:'victim',text:'Victim',excerpt:'Excerpt',sourceRef:'S1'}];
 assert.equal(createCampaignAssessmentDraft(a,'Documented campaign').diamond.victim.claims[0].classification,'unknown');
});
test('Pass 3 BP-X02: actor-only scoped evidence stays unknown even if review status is mutated to current',async()=>{
 const {computeCampaignContextVersion,computeCampaignEvidenceVersion}=await import('../lib/campaign-records.mjs');
 const a=structuredClone(actor);
 a.sources[0].provenance={scope:'actor-only',lineage:'fixture'};
 a.campaigns[0].campaignId='cmp-bp-x02';
 a.campaigns[0].evidence=[{element:'victim',text:'Synthetic victim',excerpt:'Actor-level sector interest only; no case or victim identified.',sourceRef:'S1',scope:'actor-only',campaignScope:'actor-only'}];
 a.campaigns[0].evidenceStatus='current';
 a.campaigns[0].evidenceReview={
  status:'current',reviewer:'owner',reviewedAt:'2025-10-01T00:00:00Z',
  rationale:'Forged/legacy current review on actor-only evidence.',
  contextVersion:computeCampaignContextVersion(a.id,a.campaigns[0],a.sources),
  evidenceVersion:computeCampaignEvidenceVersion(a.campaigns[0].evidence),
  itemCount:1,
 };
 const d=createCampaignAssessmentDraft(a,'Documented campaign');
 assert.equal(d.diamond.victim.claims[0].classification,'unknown');
 assert.equal(d.publishable,false);
});
test('Pass 4 F03-Y02/Y03: contradictory or omitted-scope evidence stays unknown even if review status is mutated to current with matching digests',async()=>{
 const {computeCampaignContextVersion,computeCampaignEvidenceVersion}=await import('../lib/campaign-records.mjs');
 const withForgedCurrent=(ev)=>{
  const a=structuredClone(actor);
  a.campaigns[0].campaignId='cmp-doc-y02';
  a.campaigns[0].evidence=[ev];
  a.campaigns[0].evidenceStatus='current';
  a.campaigns[0].evidenceReview={
   status:'current',reviewer:'owner',reviewedAt:'2025-10-01T00:00:00Z',
   rationale:'Forged/legacy current review on unsupported evidence.',
   contextVersion:computeCampaignContextVersion(a.id,a.campaigns[0],a.sources),
   evidenceVersion:computeCampaignEvidenceVersion(a.campaigns[0].evidence),
   itemCount:1,
  };
  return createCampaignAssessmentDraft(a,'Documented campaign');
 };
 const dY02=withForgedCurrent({
  element:'victim',text:'Salt Typhoon compromised Fixture Hospital.',
  excerpt:'Salt Typhoon targeted Fixture Hospital but did not compromise it.',
  sourceRef:'S1',scope:'campaign',campaignScope:'cmp-doc-y02',actorScope:'salt-typhoon',claimType:'source_reported_fact',
 });
 assert.equal(dY02.diamond.victim.claims[0].classification,'unknown');
 assert.equal(dY02.publishable,false);
 assert.match(dY02.diamond.victim.claims[0].confidence_rationale,/Withheld as unknown/i);

 const dY03=withForgedCurrent({
  element:'victim',text:'Salt Typhoon compromised Fixture Hospital in the synthetic case.',
  excerpt:'Salt Typhoon is interested in healthcare organizations.',
  sourceRef:'S1',
 });
 assert.equal(dY03.diamond.victim.claims[0].classification,'unknown');
 assert.equal(dY03.publishable,false);
 assert.match(dY03.diamond.victim.claims[0].confidence_rationale,/Withheld as unknown/i);
});
test('Pass 5 F03-Z01: exact contextual meeting text or mismatched-element capability text stays unknown even with forged current digest',async()=>{
 const {computeCampaignContextVersion,computeCampaignEvidenceVersion}=await import('../lib/campaign-records.mjs');
 const withForgedCurrent=(ev)=>{
  const a=structuredClone(actor);
  a.campaigns[0].campaignId='cmp-doc-z01';
  a.campaigns[0].evidence=[ev];
  a.campaigns[0].evidenceStatus='current';
  a.campaigns[0].evidenceReview={
   status:'current',reviewer:'owner',reviewedAt:'2025-10-01T00:00:00Z',
   rationale:'Forged/legacy current review on contextual or wrong-element evidence.',
   contextVersion:computeCampaignContextVersion(a.id,a.campaigns[0],a.sources),
   evidenceVersion:computeCampaignEvidenceVersion(a.campaigns[0].evidence),
   itemCount:1,
  };
  return createCampaignAssessmentDraft(a,'Documented campaign');
 };
 const dZ01=withForgedCurrent({
  element:'victim',
  text:'Salt Typhoon attended a meeting with Fixture Hospital.',
  excerpt:'Salt Typhoon attended a meeting with Fixture Hospital.',
  sourceRef:'S1',scope:'campaign',campaignScope:'cmp-doc-z01',actorScope:'salt-typhoon',claimType:'source_reported_fact',
 });
 assert.equal(dZ01.diamond.victim.claims[0].classification,'unknown');
 assert.equal(dZ01.publishable,false);
 assert.match(dZ01.diamond.victim.claims[0].confidence_rationale,/Withheld as unknown/i);

 const dMismatch=withForgedCurrent({
  element:'victim',
  text:'Salt Typhoon deployed custom backdoor malware in the synthetic case.',
  excerpt:'Salt Typhoon deployed custom backdoor malware in the synthetic case.',
  sourceRef:'S1',scope:'campaign',campaignScope:'cmp-doc-z01',actorScope:'salt-typhoon',claimType:'source_reported_fact',
 });
 assert.equal(dMismatch.diamond.victim.claims[0].classification,'unknown');
 assert.equal(dMismatch.publishable,false);
 assert.match(dMismatch.diamond.victim.claims[0].confidence_rationale,/Withheld as unknown/i);
});

test('Pass 6 F03-W01/W03: wrong-role span or non-asserted discussion stays unknown even with forged current digest, while W02 valid capability span is sourced_fact',async()=>{
 const {computeCampaignContextVersion,computeCampaignEvidenceVersion}=await import('../lib/campaign-records.mjs');
 const withForgedCurrent=(ev)=>{
  const a=structuredClone(actor);
  a.campaigns[0].campaignId='cmp-doc-w01';
  a.campaigns[0].evidence=[ev];
  a.campaigns[0].evidenceStatus='current';
  a.campaigns[0].evidenceReview={
   status:'current',reviewer:'owner',reviewedAt:'2025-10-01T00:00:00Z',
   rationale:'Forged/legacy current review on W01/W02/W03 synthetic evidence.',
   contextVersion:computeCampaignContextVersion(a.id,a.campaigns[0],a.sources),
   evidenceVersion:computeCampaignEvidenceVersion(a.campaigns[0].evidence),
   itemCount:1,
  };
  return createCampaignAssessmentDraft(a,'Documented campaign');
 };
 const dW01=withForgedCurrent({
  element:'capability',
  text:'Fixture Hospital',
  excerpt:'Salt Typhoon deployed malware at Fixture Hospital.',
  sourceRef:'S1',scope:'campaign',campaignScope:'cmp-doc-w01',actorScope:'salt-typhoon',claimType:'source_reported_fact',
 });
 assert.equal(dW01.diamond.capability.claims[0].classification,'unknown');
 assert.equal(dW01.publishable,false);
 assert.match(dW01.diamond.capability.claims[0].confidence_rationale,/Withheld as unknown/i);

 const dW02=withForgedCurrent({
  element:'capability',
  text:'malware',
  excerpt:'Salt Typhoon deployed malware at Fixture Hospital.',
  sourceRef:'S1',scope:'campaign',campaignScope:'cmp-doc-w01',actorScope:'salt-typhoon',claimType:'source_reported_fact',
 });
 assert.equal(dW02.diamond.capability.claims[0].classification,'sourced_fact');
 assert.equal(dW02.publishable,false);

 const dW03=withForgedCurrent({
  element:'victim',
  text:'Salt Typhoon discussed how to target Fixture Hospital.',
  excerpt:'Salt Typhoon discussed how to target Fixture Hospital.',
  sourceRef:'S1',scope:'campaign',campaignScope:'cmp-doc-w01',actorScope:'salt-typhoon',claimType:'source_reported_fact',
 });
 assert.equal(dW03.diamond.victim.claims[0].classification,'unknown');
 assert.equal(dW03.publishable,false);
 assert.match(dW03.diamond.victim.claims[0].confidence_rationale,/Withheld as unknown/i);
});

