import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mergeCampaignEdits } from '../lib/campaign-records.mjs';
const previous=[{date:'2025',name:'Campaign',summary:'Summary [S1]',sources:['S1'],evidence:[{element:'victim',text:'Victim',excerpt:'Source excerpt',sourceRef:'S1'}],customMetadata:'preserve'}];
test('unrelated profile saves preserve campaign evidence and unknown metadata',()=>{
 const edited=[{date:'2025',name:'Campaign',summary:'Summary [S1]',sources:['S1']}];
 const result=mergeCampaignEdits(previous,edited);assert.deepEqual(result[0].evidence,previous[0].evidence);assert.equal(result[0].customMetadata,'preserve');assert.equal(result[0].evidenceStatus,undefined);
});
test('changed campaign content keeps evidence but marks it stale; ambiguous names fail explicitly',()=>{
 const result=mergeCampaignEdits(previous,[{...previous[0],summary:'Changed summary [S1]'}]);assert.equal(result[0].evidenceStatus,'stale');assert.equal(result[0].evidence.length,1);
 assert.throws(()=>mergeCampaignEdits(previous,[previous[0],previous[0]]),/unique/i);
 assert.throws(()=>mergeCampaignEdits([previous[0],previous[0]],[previous[0]]),/ambiguous/i);
});
test('explicit evidence updates and revalidation manage stale status cleanly',()=>{
 const stale=[{...previous[0],evidenceStatus:'stale'}];
 const kept=mergeCampaignEdits(stale,[{date:'2025',name:'Campaign',summary:'Summary [S1]',sources:['S1']}]);
 assert.equal(kept[0].evidenceStatus,'stale');
 const revalidated=mergeCampaignEdits(stale,[{...stale[0],revalidated:true}]);
 assert.equal(revalidated[0].evidenceStatus,undefined);
 assert.equal(revalidated[0].revalidated,undefined);
 const editedEvidence=mergeCampaignEdits(stale,[{...stale[0],evidence:[{element:'infrastructure',text:'SOHO routers',excerpt:'Compromised routers.',sourceRef:'S1'}]}]);
 assert.equal(editedEvidence[0].evidenceStatus,undefined);
 assert.equal(editedEvidence[0].evidence[0].element,'infrastructure');
 const cleared=mergeCampaignEdits(stale,[{...stale[0],evidence:[]}]);
 assert.equal(cleared[0].evidence,undefined);
 assert.equal(cleared[0].evidenceStatus,undefined);
});
