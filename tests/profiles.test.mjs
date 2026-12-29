import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { readFileSync, readdirSync } from 'node:fs';
import { handleProfiles } from '../server/profiles.mjs';

const seed = JSON.parse(readFileSync(new URL('../data/bundle.json', import.meta.url)));
const actor = seed.actors[0];
function database() {
  const sql = new DatabaseSync(':memory:');
  for (const file of readdirSync('drizzle').filter(f => f.endsWith('.sql')).sort()) sql.exec(readFileSync(`drizzle/${file}`, 'utf8'));
  return { prepare(query) { return { bind(...args) { return {
    async all() { return { results: sql.prepare(query).all(...args) }; },
    async first() { return sql.prepare(query).get(...args) ?? null; },
    async run() { return { meta: { changes: sql.prepare(query).run(...args).changes } }; },
  }; } }; } };
}
function request(method = 'GET', body, user = 'owner', origin = 'https://encyclopedia.test') {
  return new Request('https://encyclopedia.test/api/profiles', { method, headers: {
    ...(user ? { 'oai-authenticated-user-id': user } : {}),
    ...(body ? { origin, 'content-type': 'application/json' } : {}),
  }, ...(body ? { body: JSON.stringify(body) } : {}) });
}
test('requires authentication and rejects cross-origin writes', async () => {
  const db = database();
  assert.equal((await handleProfiles(request('GET', null, null), db, seed)).status, 401);
  assert.equal((await handleProfiles(request('PUT', { actor, expectedRevision: 0 }, 'owner', 'https://other.test'), db, seed)).status, 403);
});
test('edits persist across reads, isolate users, and reject stale updates', async () => {
  const db = database();
  const edited = { ...actor, primaryName: 'Updated profile' };
  const save = await handleProfiles(request('PUT', { actor: edited, expectedRevision: 0 }), db, seed);
  assert.equal(save.status, 200);
  assert.equal((await save.json()).actor._revision, 1);
  const current = await (await handleProfiles(request(), db, seed)).json();
  assert.equal(current.actors.find(a => a.id === actor.id).primaryName, 'Updated profile');
  const other = await (await handleProfiles(request('GET', null, 'other'), db, seed)).json();
  assert.equal(other.actors.find(a => a.id === actor.id).primaryName, actor.primaryName);
  assert.equal((await handleProfiles(request('PUT', { actor, expectedRevision: 0 }), db, seed)).status, 409);
});
test('creates profiles, prevents duplicates, and preserves deletion across reloads', async () => {
  const db = database();
  const added = { ...actor, id: 'test-profile', primaryName: 'Test profile' };
  assert.equal((await handleProfiles(request('POST', { actor: added, expectedRevision: 0 }), db, seed)).status, 200);
  assert.equal((await handleProfiles(request('POST', { actor: added, expectedRevision: 0 }), db, seed)).status, 409);
  assert.equal((await handleProfiles(request('DELETE', { id: actor.id, expectedRevision: 0 }), db, seed)).status, 200);
  const reloaded = await (await handleProfiles(request(), db, seed)).json();
  assert.ok(reloaded.actors.some(a => a.id === added.id));
  assert.ok(!reloaded.actors.some(a => a.id === actor.id));
  assert.equal((await handleProfiles(request('PUT', { actor, expectedRevision: 1 }), db, seed)).status, 404);
});
test('validates records and fails closed when database is unavailable', async () => {
  const db = database();
  assert.equal((await handleProfiles(request('POST', { actor: { ...actor, id: 'invalid', primaryName: '' }, expectedRevision: 0 }), db, seed)).status, 400);
  assert.equal((await handleProfiles(request('PUT', { actor: { ...actor, mitreGroupId: 'BAD' }, expectedRevision: 0 }), db, seed)).status, 400);
  assert.equal((await handleProfiles(request('PUT', { actor: { ...actor, objectives: 'Claim [S999]' }, expectedRevision: 0 }), db, seed)).status, 400);
  assert.equal((await handleProfiles(request('PUT', {
    actor: { ...actor, campaigns: [{ date: '2025', name: 'Camp', summary: 'Text', sources: ['S999'] }] },
    expectedRevision: 0,
  }), db, seed)).status, 400);
  assert.equal((await handleProfiles(request('PUT', {
    actor: { ...actor, sources: [...actor.sources, { ref: 'S99', title: 'Bad URL', publisher: 'Pub', date: '2025-01-01', url: 'ftp://bad.test' }] },
    expectedRevision: 0,
  }), db, seed)).status, 400);
  assert.equal((await handleProfiles(request('PUT', {
    actor: { ...actor, sources: [...actor.sources, { ref: 'S99', title: 'Bad date', publisher: 'Pub', date: 'n.d.', url: 'https://ok.test' }] },
    expectedRevision: 0,
  }), db, seed)).status, 400);
  assert.equal((await handleProfiles(request('PUT', {
    actor: { ...actor, sources: [
      { ref: 'S1', title: 'One', publisher: 'Pub', date: '2025-01-01', url: 'https://ok.test/1' },
      { ref: 'S1', title: 'Two', publisher: 'Pub', date: '2025-01-01', url: 'https://ok.test/2' },
    ], objectives: '', identification: { summary: '', firstObserved: '', notes: '' }, attribution: { sponsor: '', confidence: '', basis: '' }, targeting: { sectors: [], regions: [], notes: '' }, capabilities: { summary: '', software: [] }, campaigns: [], diamond: { adversary: '', capability: '', infrastructure: '', victim: '' }, gaps: [], implications: { jipoe: '', jcc2: '' } },
    expectedRevision: 0,
  }), db, seed)).status, 400);
  assert.equal((await handleProfiles(request('PUT', {
    actor: { ...actor, aliases: [{ name: 'BadAlias' }] }, expectedRevision: 0,
  }), db, seed)).status, 400);
  assert.equal((await handleProfiles(request('PUT', {
    actor: { ...actor, attack: [{ id: 'T1059', name: 'Command', source: 'MITRE', tactics: ['not-a-tactic'] }] }, expectedRevision: 0,
  }), db, seed)).status, 400);
  assert.equal((await handleProfiles(request('PUT', {
    actor: { ...actor, attack: [{ id: 'T1059', name: 'Command', source: '', tactics: ['stealth'] }] }, expectedRevision: 0,
  }), db, seed)).status, 400);
  assert.equal((await handleProfiles(request('PUT', {
    actor: { ...actor, capabilities: { summary: '', software: [{ id: 'BAD', name: 'Tool', type: 'tool' }] } }, expectedRevision: 0,
  }), db, seed)).status, 400);
  assert.equal((await handleProfiles(request('PUT', {
    actor: { ...actor, sources: [...actor.sources, { ref: 'S99', title: 'Cred URL', publisher: 'Pub', date: '2025-01-01', url: 'https://user:pass@ok.test' }] }, expectedRevision: 0,
  }), db, seed)).status, 400);
  const validCampActor = {
    ...actor,
    sources: [{ ref: 'S1', title: 'Report | Part 2', publisher: 'Pub', date: '2025-01-01', url: 'https://ok.test/r1' }],
    objectives: 'Obj [S1]',
    identification: { summary: 'Sum [S1]', firstObserved: '2024', notes: '' },
    attribution: { sponsor: '', confidence: '', basis: '' },
    targeting: { sectors: [], regions: [], notes: '' },
    capabilities: { summary: '', software: [] },
    attack: [{ id: 'T1070', name: 'Indicator Removal', source: 'MITRE', tactics: ['stealth', 'defense-impairment'] }],
    diamond: { adversary: '', capability: '', infrastructure: '', victim: '' },
    gaps: [],
    implications: { jipoe: '', jcc2: '' },
    campaigns: [{ date: '2025-01', name: 'Camp', summary: 'Text [S1]', sources: ['S1'], evidence: [{ element: 'victim', text: 'Telecom sector', excerpt: 'Targeted telecoms.', sourceRef: 'S1' }] }],
  };
  assert.equal((await handleProfiles(request('PUT', {
    actor: { ...validCampActor, campaigns: [{ ...validCampActor.campaigns[0], evidence: [{ element: 'invalid', text: 'x', excerpt: 'y', sourceRef: 'S1' }] }] }, expectedRevision: 0,
  }), db, seed)).status, 400);
  assert.equal((await handleProfiles(request('PUT', {
    actor: { ...validCampActor, campaigns: [{ ...validCampActor.campaigns[0], evidence: [{ element: 'victim', text: 'x', excerpt: 'y', sourceRef: 'S2' }] }] }, expectedRevision: 0,
  }), db, seed)).status, 400);
  assert.equal((await handleProfiles(request('PUT', { actor: validCampActor, expectedRevision: 0 }), db, seed)).status, 200);
  assert.equal((await handleProfiles(request(), null, seed)).status, 503);
});

test('F-01/F-02: authoritative server enforces anti-forgery, rename staleness, explicit review, and preserves 437 canonical actors', async () => {
  const { computeCampaignContextVersion, computeCampaignEvidenceVersion } = await import('../lib/campaign-records.mjs');
  const db = database();
  for (const a of seed.actors) {
    const r = await handleProfiles(request('PUT', { actor: a, expectedRevision: 0 }), db, seed);
    assert.equal(r.status, 200, `no-op PUT failed for ${a.id}`);
  }

  const db2 = database();
  const base = {
    ...actor,
    sources: [{ ref: 'S1', title: 'Report | Part 2', publisher: 'Pub', date: '2025-01-01', url: 'https://ok.test/r1', locator: 'p. 1', provenance: { scope: 'campaign', lineage: 'fixture' } }],
    objectives: 'Obj [S1]',
    identification: { summary: 'Sum [S1]', firstObserved: '2024', notes: '' },
    attribution: { sponsor: '', confidence: '', basis: '' },
    targeting: { sectors: [], regions: [], notes: '' },
    capabilities: { summary: '', software: [] },
    attack: [],
    diamond: { adversary: '', capability: '', infrastructure: '', victim: '' },
    gaps: [],
    implications: { jipoe: '', jcc2: '' },
    campaigns: [{
      campaignId: 'cmp-srv-01',
      isNew: true,
      date: '2025-01',
      name: 'Original Campaign',
      summary: 'Text [S1]',
      sources: ['S1'],
      evidence: [{ element: 'victim', text: 'Targeted telecoms.', excerpt: 'Targeted telecoms.', sourceRef: 'S1', scope: 'campaign', actorScope: actor.id, claimType: 'source_reported_fact' }],
    }],
  };

  // Direct PUT cannot forge current status or evidenceReview
  const forgedStatus = await handleProfiles(request('PUT', {
    actor: { ...base, campaigns: [{ ...base.campaigns[0], evidenceStatus: 'current' }] }, expectedRevision: 0,
  }), db2, seed);
  assert.equal(forgedStatus.status, 400);
  const forgedReview = await handleProfiles(request('PUT', {
    actor: { ...base, campaigns: [{ ...base.campaigns[0], evidenceReview: { status: 'current', reviewer: 'spoof', reviewedAt: '2025-01-01T00:00:00Z', rationale: 'Spoofed review record', contextVersion: 'ctx-x', evidenceVersion: 'ev-y', itemCount: 1 } }] }, expectedRevision: 0,
  }), db2, seed);
  assert.equal(forgedReview.status, 400);

  // Legitimate save stores evidence as pending
  const save1 = await (await handleProfiles(request('PUT', { actor: base, expectedRevision: 0 }), db2, seed)).json();
  assert.equal(save1.actor.campaigns[0].evidenceStatus, 'pending');

  // Bind campaignScope to server-assigned campaignId before explicit approval
  const boundActor = structuredClone(save1.actor);
  boundActor.campaigns[0].evidence[0].campaignScope = boundActor.campaigns[0].campaignId;
  const saveBound = await (await handleProfiles(request('PUT', { actor: boundActor, expectedRevision: save1.actor._revision }), db2, seed)).json();

  // Review endpoint enforces auth/origin/revision/version
  const camp1 = saveBound.actor.campaigns[0];
  const ctx1 = computeCampaignContextVersion(actor.id, camp1, saveBound.actor.sources);
  const ev1 = computeCampaignEvidenceVersion(camp1.evidence);
  const reviewBody = {
    action: 'review-campaign-evidence',
    actorId: actor.id,
    expectedRevision: saveBound.actor._revision,
    campaignId: camp1.campaignId,
    campaignName: camp1.name,
    expectedContextVersion: ctx1,
    expectedEvidenceVersion: ev1,
    decision: 'approve',
    confirmFullSet: true,
    rationale: 'Reviewed full evidence set against primary report S1.',
  };
  assert.equal((await handleProfiles(request('PUT', reviewBody, null), db2, seed)).status, 401);
  assert.equal((await handleProfiles(request('PUT', reviewBody, 'owner', 'https://evil.test'), db2, seed)).status, 403);
  assert.equal((await handleProfiles(request('PUT', { ...reviewBody, expectedRevision: 0 }), db2, seed)).status, 409);
  assert.equal((await handleProfiles(request('PUT', { ...reviewBody, expectedContextVersion: 'ctx-stale' }), db2, seed)).status, 409);
  assert.equal((await handleProfiles(request('PUT', { ...reviewBody, confirmFullSet: false }), db2, seed)).status, 400);

  // Legitimate approval succeeds and records trusted header reviewer
  const revResp = await handleProfiles(request('PUT', reviewBody, 'trusted-analyst'), db2, seed);
  assert.equal(revResp.status, 409); // isolated per-user DB (seed is revision 0 for other user)
  const revOk = await (await handleProfiles(request('PUT', reviewBody, 'owner'), db2, seed)).json();
  assert.equal(revOk.actor.campaigns[0].evidenceStatus, 'current');
  assert.equal(revOk.actor.campaigns[0].evidenceReview.reviewer, 'owner');

  // Direct API rename of validly current campaign downgrades to stale and preserves history
  const renamedResp = await (await handleProfiles(request('PUT', {
    actor: { ...revOk.actor, campaigns: [{ ...revOk.actor.campaigns[0], name: 'Renamed Campaign' }] },
    expectedRevision: revOk.actor._revision,
  }), db2, seed)).json();
  assert.equal(renamedResp.actor.campaigns[0].evidenceStatus, 'stale');
  assert.equal(renamedResp.actor.campaigns[0].evidenceReview, undefined);
  assert.equal(renamedResp.actor.campaigns[0].evidenceHistory.at(-1).previousName, 'Original Campaign');

  // Re-approve, then verify omitting campaignId on PUT rejects (400), omitting on review rejects (400),
  // changing source locator downgrades to stale, and deleting writes campaignHistory tombstone.
  const campR = renamedResp.actor.campaigns[0];
  const rev2 = await (await handleProfiles(request('PUT', {
    action: 'review-campaign-evidence',
    actorId: actor.id,
    expectedRevision: renamedResp.actor._revision,
    campaignId: campR.campaignId,
    campaignName: campR.name,
    expectedContextVersion: computeCampaignContextVersion(actor.id, campR, renamedResp.actor.sources),
    expectedEvidenceVersion: computeCampaignEvidenceVersion(campR.evidence),
    decision: 'approve',
    confirmFullSet: true,
    rationale: 'Re-approved after rename against cited report S1.',
  }), db2, seed)).json();
  assert.equal(rev2.actor.campaigns[0].evidenceStatus, 'current');

  // Direct PUT omitting campaignId for identified campaign -> 400
  const omitId = await handleProfiles(request('PUT', {
    actor: { ...rev2.actor, campaigns: [{ ...rev2.actor.campaigns[0], campaignId: undefined, evidenceStatus: undefined, evidenceReview: undefined }] },
    expectedRevision: rev2.actor._revision,
  }), db2, seed);
  assert.equal(omitId.status, 400);

  // Review omitting campaignId for identified campaign -> 400
  const omitIdRev = await handleProfiles(request('PUT', {
    action: 'review-campaign-evidence',
    actorId: actor.id,
    expectedRevision: rev2.actor._revision,
    campaignName: rev2.actor.campaigns[0].name,
    expectedContextVersion: computeCampaignContextVersion(actor.id, rev2.actor.campaigns[0], rev2.actor.sources),
    expectedEvidenceVersion: computeCampaignEvidenceVersion(rev2.actor.campaigns[0].evidence),
    decision: 'approve', confirmFullSet: true, rationale: 'Attempting name-only review.',
  }), db2, seed);
  assert.equal(omitIdRev.status, 400);

  // Changing referenced source locator -> stale
  const locatorEdit = await (await handleProfiles(request('PUT', {
    actor: { ...rev2.actor, sources: [{ ...rev2.actor.sources[0], locator: 'p. 9' }] },
    expectedRevision: rev2.actor._revision,
  }), db2, seed)).json();
  assert.equal(locatorEdit.actor.campaigns[0].evidenceStatus, 'stale');

  // Deleting campaign preserves deletion tombstone in campaignHistory
  const deleted = await (await handleProfiles(request('PUT', {
    actor: { ...locatorEdit.actor, campaigns: [] },
    expectedRevision: locatorEdit.actor._revision,
  }), db2, seed)).json();
  assert.equal(deleted.actor.campaigns.length, 0);
  const tomb = deleted.actor.campaignHistory.find(h => h.campaignId === campR.campaignId);
  assert.ok(tomb, 'Expected deletion tombstone for renamed campaign');
  assert.equal(tomb.deletedBy, 'owner');
  assert.equal(tomb.sources[0].locator, 'p. 9');

  // Direct tampering with campaignHistory -> 400
  const tamperedHist = await handleProfiles(request('PUT', {
    actor: { ...deleted.actor, campaignHistory: [] },
    expectedRevision: deleted.actor._revision,
  }), db2, seed);
  assert.equal(tamperedHist.status, 400);
});

test('Pass 3 F-01/F-03: rejects unknown unmarked campaignId, assigns stable ID without evidence, and blocks actor-only review promotion', async () => {
  const { computeCampaignContextVersion, computeCampaignEvidenceVersion } = await import('../lib/campaign-records.mjs');
  const { createCampaignAssessmentDraft } = await import('../lib/campaign-assessment.mjs');
  const db = database();
  const base = {
    ...actor,
    id: 'synthetic-bp-test',
    primaryName: 'Synthetic control actor',
    sources: [{ ref: 'S1', title: 'Synthetic actor-level statement', publisher: 'Fixture', date: '2013-06-17', url: 'https://fixture.invalid/actor-only', locator: 'p. 1', provenance: { scope: 'actor-only', lineage: 'fixture' } }],
    objectives: '', identification: { summary: '', firstObserved: '', notes: '' }, attribution: { sponsor: '', confidence: '', basis: '' },
    targeting: { sectors: [], regions: [], notes: '' }, capabilities: { summary: '', software: [] }, attack: [],
    diamond: { adversary: '', capability: '', infrastructure: '', victim: '' }, gaps: [], implications: { jipoe: '', jcc2: '' },
    campaigns: [{
      name: 'Synthetic case only', date: '2013', summary: 'Synthetic case fixture [S1]', sources: ['S1'],
      evidence: [{ element: 'victim', text: 'Synthetic victim claim', excerpt: 'Actor-level sector interest only; no case or victim identified.', sourceRef: 'S1', scope: 'actor-only', campaignScope: 'actor-only', claimType: 'source_reported_fact' }],
    }],
  };

  // BP-X01: save/reload actor-only evidence stays pending/unknown
  const created = await (await handleProfiles(request('POST', { actor: base, expectedRevision: 0 }), db, seed)).json();
  assert.equal(created.actor.campaigns[0].evidenceStatus, 'pending');
  assert.equal(createCampaignAssessmentDraft(created.actor, 'Synthetic case only').diamond.victim.claims[0].classification, 'unknown');

  // BP-X02: explicit version-bound approval of actor-only evidence must fail closed
  const camp = created.actor.campaigns[0];
  const badReview = await handleProfiles(request('PUT', {
    action: 'review-campaign-evidence',
    actorId: created.actor.id,
    expectedRevision: created.actor._revision,
    campaignId: camp.campaignId,
    campaignName: camp.name,
    expectedContextVersion: computeCampaignContextVersion(created.actor.id, camp, created.actor.sources),
    expectedEvidenceVersion: computeCampaignEvidenceVersion(camp.evidence),
    decision: 'approve', confirmFullSet: true, rationale: 'Synthetic exact-version review; actor-only scope.',
  }), db, seed);
  assert.equal(badReview.status, 400);
  const reloadedAfterBad = (await (await handleProfiles(request('GET'), db, seed)).json()).actors.find(a => a.id === base.id);
  assert.equal(createCampaignAssessmentDraft(reloadedAfterBad, 'Synthetic case only').diamond.victim.claims[0].classification, 'unknown');

  // BP-X03: case-specific scoped evidence approves cleanly and remains non-publishable
  const caseActor = structuredClone(reloadedAfterBad);
  caseActor.sources[0].title = 'Synthetic case report';
  caseActor.sources[0].provenance = { scope: 'campaign', lineage: 'fixture' };
  caseActor.campaigns[0].evidence = [{ element: 'victim', text: 'Synthetic case identified the fixture victim.', excerpt: 'Synthetic case identified the fixture victim.', sourceRef: 'S1', scope: 'campaign', campaignScope: camp.campaignId, claimType: 'source_reported_fact' }];
  const savedCase = await (await handleProfiles(request('PUT', { actor: caseActor, expectedRevision: caseActor._revision }), db, seed)).json();
  const c2 = savedCase.actor.campaigns[0];
  const okReview = await handleProfiles(request('PUT', {
    action: 'review-campaign-evidence',
    actorId: savedCase.actor.id,
    expectedRevision: savedCase.actor._revision,
    campaignId: c2.campaignId,
    campaignName: c2.name,
    expectedContextVersion: computeCampaignContextVersion(savedCase.actor.id, c2, savedCase.actor.sources),
    expectedEvidenceVersion: computeCampaignEvidenceVersion(c2.evidence),
    decision: 'approve', confirmFullSet: true, rationale: 'Synthetic case-specific data and source verified.',
  }), db, seed);
  assert.equal(okReview.status, 200);
  const approvedActor = (await okReview.json()).actor;
  const approvedDraft = createCampaignAssessmentDraft(approvedActor, 'Synthetic case only');
  assert.equal(approvedDraft.diamond.victim.claims[0].classification, 'sourced_fact');
  assert.equal(approvedDraft.publishable, false);

  // F01-X01: arbitrary unknown ID on new name without isNew rejects with 400
  const unknownId = structuredClone(approvedActor);
  unknownId.campaigns.push({ name: 'Brand New Unmarked', date: '2014', summary: 'Fixture [S1]', sources: ['S1'], campaignId: 'cmp-0123456789abcdef' });
  const badNew = await handleProfiles(request('PUT', { actor: unknownId, expectedRevision: approvedActor._revision }), db, seed);
  assert.equal(badNew.status, 400);

  // F01-X02: explicit isNew campaign without evidence receives a stable server-assigned ID
  const withNew = structuredClone(approvedActor);
  withNew.campaigns.push({ name: 'New Without Evidence', date: '2014', summary: 'Fixture [S1]', sources: ['S1'], isNew: true });
  const okNew = await handleProfiles(request('PUT', { actor: withNew, expectedRevision: approvedActor._revision }), db, seed);
  assert.equal(okNew.status, 200);
  const newCamp = (await okNew.json()).actor.campaigns.find(c => c.name === 'New Without Evidence');
  assert.match(newCamp.campaignId, /^cmp-[0-9a-f]{16}$/);
});

test('Pass 4 F-03: authoritative review blocks F03-Y02 contradiction and F03-Y03 omitted-scope actor-only evidence while preserving F03-Y01 and reject flow', async () => {
  const { computeCampaignContextVersion, computeCampaignEvidenceVersion } = await import('../lib/campaign-records.mjs');
  const { createCampaignAssessmentDraft } = await import('../lib/campaign-assessment.mjs');

  async function runCase(text, excerpt, explicit) {
    const db = database();
    const a = structuredClone(actor);
    a.id = 'synthetic-bp-review';
    a.primaryName = 'Synthetic Fixture Actor';
    a.sources = [{ ref: 'S1', title: 'Synthetic case report', publisher: 'Fixture', date: '2025-01-01', url: 'https://fixture.invalid/report', locator: 'p. 3', ...(explicit ? { provenance: { scope: 'campaign', lineage: 'synthetic' } } : {}) }];
    a.objectives = ''; a.identification = { summary: '', firstObserved: '', notes: '' }; a.attribution = { sponsor: '', confidence: '', basis: '' };
    a.targeting = { sectors: [], regions: [], notes: '' }; a.capabilities = { summary: '', software: [] }; a.attack = [];
    a.diamond = { adversary: '', capability: '', infrastructure: '', victim: '' }; a.gaps = []; a.implications = { jipoe: '', jcc2: '' };
    a.campaigns = [{ name: 'Synthetic case', date: '2025', summary: 'Synthetic case fixture [S1]', sources: ['S1'], isNew: true }];

    const created = await handleProfiles(request('POST', { actor: a, expectedRevision: 0 }), db, seed);
    assert.equal(created.status, 200);
    let live = (await created.json()).actor;
    const c = live.campaigns[0];
    c.evidence = [{ element: 'victim', text, excerpt, sourceRef: 'S1', ...(explicit ? { scope: 'campaign', campaignScope: c.campaignId, actorScope: live.id, claimType: 'source_reported_fact' } : {}) }];
    const saved = await handleProfiles(request('PUT', { actor: live, expectedRevision: live._revision }), db, seed);
    assert.equal(saved.status, 200);
    live = (await (await handleProfiles(request('GET'), db, seed)).json()).actors.find(x => x.id === a.id);
    const camp = live.campaigns[0];
    const reviewPayload = {
      action: 'review-campaign-evidence',
      actorId: live.id,
      expectedRevision: live._revision,
      campaignId: camp.campaignId,
      campaignName: camp.name,
      expectedContextVersion: computeCampaignContextVersion(live.id, camp, live.sources),
      expectedEvidenceVersion: computeCampaignEvidenceVersion(camp.evidence),
      decision: 'approve', confirmFullSet: true, rationale: 'Synthetic authoritative review test.',
    };
    const revResp = await handleProfiles(request('PUT', reviewPayload), db, seed);
    const after = (await (await handleProfiles(request('GET'), db, seed)).json()).actors.find(x => x.id === a.id);
    const draft = createCampaignAssessmentDraft(after, after.campaigns[0].name);
    return { status: revResp.status, state: after.campaigns[0].evidenceStatus, claim: draft.diamond.victim.claims[0], publishable: draft.publishable, db, after, reviewPayload };
  }

  // F03-Y01 positive control
  const y01 = await runCase('Synthetic Fixture Actor accessed Fixture Hospital in the synthetic case.', 'Synthetic Fixture Actor accessed Fixture Hospital in the synthetic case.', true);
  assert.equal(y01.status, 200);
  assert.equal(y01.claim.classification, 'sourced_fact');
  assert.equal(y01.publishable, false);

  // F03-Y02 contradiction -> rejected with 400, remains pending/unknown, reject decision still allowed
  const y02 = await runCase('Synthetic Fixture Actor compromised Fixture Hospital.', 'Synthetic Fixture Actor targeted Fixture Hospital but did not compromise it.', true);
  assert.equal(y02.status, 400);
  assert.equal(y02.state, 'pending');
  assert.equal(y02.claim.classification, 'unknown');
  assert.equal(y02.publishable, false);
  const y02Rej = await handleProfiles(request('PUT', { ...y02.reviewPayload, decision: 'reject', confirmFullSet: false, rationale: 'Contradicted by excerpt.' }), y02.db, seed);
  assert.equal(y02Rej.status, 200);
  const y02AfterRej = (await y02Rej.json()).actor;
  assert.equal(y02AfterRej.campaigns[0].evidenceStatus, 'rejected');

  // F03-Y03 omitted scope -> rejected with 400, remains pending/unknown
  const y03 = await runCase('Synthetic Fixture Actor compromised Fixture Hospital in the synthetic case.', 'Synthetic Fixture Actor is interested in healthcare organizations.', false);
  assert.equal(y03.status, 400);
  assert.equal(y03.state, 'pending');
  assert.equal(y03.claim.classification, 'unknown');
  assert.equal(y03.publishable, false);
});

test('Pass 5 F-03 Z01: authoritative review rejects exact contextual meeting and multi-sentence Z01 while allowing legitimate element-specific reviews', async () => {
  const { computeCampaignContextVersion, computeCampaignEvidenceVersion } = await import('../lib/campaign-records.mjs');
  const { createCampaignAssessmentDraft } = await import('../lib/campaign-assessment.mjs');

  async function runElem(element, text, excerpt = text) {
    const db = database();
    const a = structuredClone(actor);
    a.id = 'synthetic-bp-z01';
    a.primaryName = 'Synthetic Fixture Actor';
    a.sources = [{ ref: 'S1', title: 'Synthetic case report', publisher: 'Fixture', date: '2025-01-01', url: 'https://fixture.invalid/report', locator: 'p. 3', provenance: { scope: 'campaign', lineage: 'synthetic' } }];
    a.objectives = ''; a.identification = { summary: '', firstObserved: '', notes: '' }; a.attribution = { sponsor: '', confidence: '', basis: '' };
    a.targeting = { sectors: [], regions: [], notes: '' }; a.capabilities = { summary: '', software: [] }; a.attack = [];
    a.diamond = { adversary: '', capability: '', infrastructure: '', victim: '' }; a.gaps = []; a.implications = { jipoe: '', jcc2: '' };
    a.campaigns = [{ name: 'Synthetic case', date: '2025', summary: 'Synthetic case fixture [S1]', sources: ['S1'], isNew: true }];

    const created = await handleProfiles(request('POST', { actor: a, expectedRevision: 0 }), db, seed);
    assert.equal(created.status, 200);
    let live = (await created.json()).actor;
    const c = live.campaigns[0];
    c.evidence = [{ element, text, excerpt, sourceRef: 'S1', scope: 'campaign', campaignScope: c.campaignId, actorScope: live.id, claimType: 'source_reported_fact' }];
    const saved = await handleProfiles(request('PUT', { actor: live, expectedRevision: live._revision }), db, seed);
    assert.equal(saved.status, 200);
    live = (await (await handleProfiles(request('GET'), db, seed)).json()).actors.find(x => x.id === a.id);
    const camp = live.campaigns[0];
    const reviewPayload = {
      action: 'review-campaign-evidence',
      actorId: live.id,
      expectedRevision: live._revision,
      campaignId: camp.campaignId,
      campaignName: camp.name,
      expectedContextVersion: computeCampaignContextVersion(live.id, camp, live.sources),
      expectedEvidenceVersion: computeCampaignEvidenceVersion(camp.evidence),
      decision: 'approve', confirmFullSet: true, rationale: 'Synthetic Z01 relationship review test.',
    };
    const revResp = await handleProfiles(request('PUT', reviewPayload), db, seed);
    const after = (await (await handleProfiles(request('GET'), db, seed)).json()).actors.find(x => x.id === a.id);
    const draft = createCampaignAssessmentDraft(after, after.campaigns[0].name);
    return { status: revResp.status, state: after.campaigns[0].evidenceStatus, claim: draft.diamond[element].claims[0], publishable: draft.publishable, db, reviewPayload };
  }

  // Z01 exact contextual meeting -> 400, pending/unknown, reject still allowed
  const z01 = await runElem('victim', 'Synthetic Fixture Actor attended a meeting with Fixture Hospital.');
  assert.equal(z01.status, 400);
  assert.equal(z01.state, 'pending');
  assert.equal(z01.claim.classification, 'unknown');
  assert.equal(z01.publishable, false);
  const z01Rej = await handleProfiles(request('PUT', { ...z01.reviewPayload, decision: 'reject', confirmFullSet: false, rationale: 'Contextual meeting is not victim evidence.' }), z01.db, seed);
  assert.equal(z01Rej.status, 200);
  assert.equal((await z01Rej.json()).actor.campaigns[0].evidenceStatus, 'rejected');

  // Standalone multi-sentence Z01 -> 400, pending/unknown
  const z01Multi = await runElem(
    'victim',
    'Synthetic Fixture Actor attended a meeting with Fixture Hospital.',
    'Synthetic Fixture Actor accessed Fixture Bank. Synthetic Fixture Actor attended a meeting with Fixture Hospital.'
  );
  assert.equal(z01Multi.status, 400);
  assert.equal(z01Multi.claim.classification, 'unknown');

  // Legitimate element-specific approvals across capability, infrastructure, and adversary
  const capOk = await runElem('capability', 'Synthetic Fixture Actor deployed custom backdoor malware in the synthetic case.');
  assert.equal(capOk.status, 200);
  assert.equal(capOk.claim.classification, 'sourced_fact');
  assert.equal(capOk.publishable, false);

  const infOk = await runElem('infrastructure', 'Synthetic Fixture Actor operated command and control server 198.51.100.10 in the synthetic case.');
  assert.equal(infOk.status, 200);
  assert.equal(infOk.claim.classification, 'sourced_fact');
  assert.equal(infOk.publishable, false);

  const advOk = await runElem('adversary', 'Synthetic Fixture Actor was attributed to the synthetic campaign.');
  assert.equal(advOk.status, 200);
  assert.equal(advOk.claim.classification, 'sourced_fact');
  assert.equal(advOk.publishable, false);
});

test('Pass 6 F-03 W01/W02/W03: authoritative review rejects W01 wrong-role span and W03 non-asserted discussion, preserves W02 positive, and enforces cross-role span binding', async () => {
  const { computeCampaignContextVersion, computeCampaignEvidenceVersion } = await import('../lib/campaign-records.mjs');
  const { createCampaignAssessmentDraft } = await import('../lib/campaign-assessment.mjs');

  async function runElem(element, text, excerpt = text) {
    const db = database();
    const a = structuredClone(actor);
    a.id = 'synthetic-bp-w01';
    a.primaryName = 'Synthetic Fixture Actor';
    a.sources = [{ ref: 'S1', title: 'Synthetic case report', publisher: 'Fixture', date: '2025-01-01', url: 'https://fixture.invalid/report', locator: 'p. 3', provenance: { scope: 'campaign', lineage: 'synthetic' } }];
    a.objectives = ''; a.identification = { summary: '', firstObserved: '', notes: '' }; a.attribution = { sponsor: '', confidence: '', basis: '' };
    a.targeting = { sectors: [], regions: [], notes: '' }; a.capabilities = { summary: '', software: [] }; a.attack = [];
    a.diamond = { adversary: '', capability: '', infrastructure: '', victim: '' }; a.gaps = []; a.implications = { jipoe: '', jcc2: '' };
    a.campaigns = [{ name: 'Synthetic case', date: '2025', summary: 'Synthetic case fixture [S1]', sources: ['S1'], isNew: true }];

    const created = await handleProfiles(request('POST', { actor: a, expectedRevision: 0 }), db, seed);
    assert.equal(created.status, 200);
    let live = (await created.json()).actor;
    const c = live.campaigns[0];
    c.evidence = [{ element, text, excerpt, sourceRef: 'S1', scope: 'campaign', campaignScope: c.campaignId, actorScope: live.id, claimType: 'source_reported_fact' }];
    const saved = await handleProfiles(request('PUT', { actor: live, expectedRevision: live._revision }), db, seed);
    assert.equal(saved.status, 200);
    live = (await (await handleProfiles(request('GET'), db, seed)).json()).actors.find(x => x.id === a.id);
    const camp = live.campaigns[0];
    const reviewPayload = {
      action: 'review-campaign-evidence',
      actorId: live.id,
      expectedRevision: live._revision,
      campaignId: camp.campaignId,
      campaignName: camp.name,
      expectedContextVersion: computeCampaignContextVersion(live.id, camp, live.sources),
      expectedEvidenceVersion: computeCampaignEvidenceVersion(camp.evidence),
      decision: 'approve', confirmFullSet: true, rationale: 'Synthetic W01/W02/W03 review test.',
    };
    const revResp = await handleProfiles(request('PUT', reviewPayload), db, seed);
    const after = (await (await handleProfiles(request('GET'), db, seed)).json()).actors.find(x => x.id === a.id);
    const draft = createCampaignAssessmentDraft(after, after.campaigns[0].name);
    return { status: revResp.status, state: after.campaigns[0].evidenceStatus, claim: draft.diamond[element].claims[0], publishable: draft.publishable, db, reviewPayload };
  }

  // W01: unrelated location assigned capability -> 400 / pending / unknown; reject allowed
  const w01 = await runElem('capability', 'Fixture Hospital', 'Synthetic Fixture Actor deployed malware at Fixture Hospital.');
  assert.equal(w01.status, 400);
  assert.equal(w01.state, 'pending');
  assert.equal(w01.claim.classification, 'unknown');
  assert.equal(w01.publishable, false);
  const w01Rej = await handleProfiles(request('PUT', { ...w01.reviewPayload, decision: 'reject', confirmFullSet: false, rationale: 'Location span is not capability evidence.' }), w01.db, seed);
  assert.equal(w01Rej.status, 200);
  assert.equal((await w01Rej.json()).actor.campaigns[0].evidenceStatus, 'rejected');

  // W02: valid capability span -> 200 / current / sourced_fact (not publishable)
  const w02 = await runElem('capability', 'malware', 'Synthetic Fixture Actor deployed malware at Fixture Hospital.');
  assert.equal(w02.status, 200);
  assert.equal(w02.state, 'current');
  assert.equal(w02.claim.classification, 'sourced_fact');
  assert.equal(w02.publishable, false);

  // W03: discussion of targeting assigned victim -> 400 / pending / unknown (exact, multi-sentence, span)
  const w03 = await runElem('victim', 'Synthetic Fixture Actor discussed how to target Fixture Hospital.');
  assert.equal(w03.status, 400);
  assert.equal(w03.state, 'pending');
  assert.equal(w03.claim.classification, 'unknown');
  assert.equal(w03.publishable, false);

  const w03Multi = await runElem(
    'victim',
    'Synthetic Fixture Actor discussed how to target Fixture Hospital.',
    'Synthetic Fixture Actor accessed Fixture Bank. Synthetic Fixture Actor discussed how to target Fixture Hospital.'
  );
  assert.equal(w03Multi.status, 400);
  assert.equal(w03Multi.claim.classification, 'unknown');

  const w03Span = await runElem('victim', 'Fixture Hospital', 'Synthetic Fixture Actor discussed how to target Fixture Hospital.');
  assert.equal(w03Span.status, 400);
  assert.equal(w03Span.claim.classification, 'unknown');

  // Cross-role infrastructure & adversary span binding
  const infBad = await runElem('infrastructure', 'Fixture Hospital', 'Synthetic Fixture Actor operated server 198.51.100.10 against Fixture Hospital.');
  assert.equal(infBad.status, 400);
  assert.equal(infBad.claim.classification, 'unknown');
  const infOk = await runElem('infrastructure', '198.51.100.10', 'Synthetic Fixture Actor operated server 198.51.100.10 against Fixture Hospital.');
  assert.equal(infOk.status, 200);
  assert.equal(infOk.claim.classification, 'sourced_fact');
  assert.equal(infOk.publishable, false);

  const advBad = await runElem('adversary', 'Fixture Hospital', 'Synthetic Fixture Actor compromised Fixture Hospital.');
  assert.equal(advBad.status, 400);
  assert.equal(advBad.claim.classification, 'unknown');
  const advOk = await runElem('adversary', 'Synthetic Fixture Actor', 'Synthetic Fixture Actor compromised Fixture Hospital.');
  assert.equal(advOk.status, 200);
  assert.equal(advOk.claim.classification, 'sourced_fact');
  assert.equal(advOk.publishable, false);
});

