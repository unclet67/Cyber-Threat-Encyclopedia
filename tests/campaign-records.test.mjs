import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  computeCampaignContextVersion,
  computeCampaignEvidenceVersion,
  isValidEvidenceReview,
  mergeCampaignEdits,
  reviewCampaignEvidence,
} from '../lib/campaign-records.mjs';

const baseSources = [
  { ref: 'S1', title: 'Report One', publisher: 'CISA', url: 'https://example.invalid/s1', date: '2025-01-01', locator: 'p. 1', provenance: { scope: 'campaign', lineage: 'fixture' } },
  { ref: 'S2', title: 'Report Two', publisher: 'MSFT', url: 'https://example.invalid/s2', date: '2025-02-01' },
];
const baseEvidence = [
  { element: 'victim', text: 'Targeted telecom operators.', excerpt: 'Targeted telecom operators.', sourceRef: 'S1', scope: 'campaign', campaignScope: 'cmp-0001', actorScope: 'synthetic-actor', claimType: 'source_reported_fact' },
  { element: 'infrastructure', text: 'Compromised SOHO routers.', excerpt: 'Compromised SOHO routers.', sourceRef: 'S1', scope: 'campaign', campaignScope: 'cmp-0001', actorScope: 'synthetic-actor', claimType: 'source_reported_fact' },
];
const baseActor = () => ({
  id: 'synthetic-actor',
  sources: structuredClone(baseSources),
  campaigns: [{
    campaignId: 'cmp-0001',
    date: '2025-01',
    name: 'Campaign Alpha',
    summary: 'Summary [S1]',
    sources: ['S1'],
    evidence: structuredClone(baseEvidence),
    customMetadata: 'preserve',
  }],
});

function approve(actor, campaignName = 'Campaign Alpha', reviewer = 'analyst-1') {
  const camp = actor.campaigns.find(c => c.name === campaignName);
  const res = reviewCampaignEvidence(actor, {
    campaignId: camp.campaignId,
    campaignName: camp.name,
    expectedContextVersion: computeCampaignContextVersion(actor.id, camp, actor.sources),
    expectedEvidenceVersion: computeCampaignEvidenceVersion(camp.evidence),
    decision: 'approve',
    confirmFullSet: true,
    rationale: 'Reviewed all cited evidence items against original dated sources.',
    reviewer,
    now: '2025-03-01T12:00:00Z',
  });
  return { ...actor, campaigns: res.campaigns };
}

test('unrelated edits and source-ref reordering preserve metadata and valid current review', () => {
  const reviewed = approve(baseActor());
  const camp = reviewed.campaigns[0];
  assert.equal(isValidEvidenceReview(reviewed, camp), true);
  // Same source refs reordered + extra metadata preserved
  const nextActor = {
    ...reviewed,
    sources: [
      { ...baseSources[0] },
      { ...baseSources[1] },
      { ref: 'S99', title: 'Unrelated', publisher: 'X', url: 'https://example.invalid/s99', date: '2025-02-15' },
    ],
  };
  const edited = [{ ...camp, sources: ['S1', 'S2'] }];
  // First approve with S1 + S2, then reorder S2, S1
  const twoSrc = approve({ ...baseActor(), campaigns: [{ ...baseActor().campaigns[0], sources: ['S1', 'S2'] }] });
  const reordered = mergeCampaignEdits(
    twoSrc.campaigns,
    [{ ...twoSrc.campaigns[0], sources: ['S2', 'S1'] }],
    { actorId: twoSrc.id, previousSources: twoSrc.sources, nextSources: nextActor.sources }
  );
  assert.equal(reordered[0].evidenceStatus, 'current');
  assert.equal(reordered[0].customMetadata, 'preserve');
  assert.equal(isValidEvidenceReview({ ...twoSrc, sources: nextActor.sources }, reordered[0]), true);
  assert.ok(edited.length === 1);
});

test('F-01: pure rename preserves history as stale; replacement/new/deleted/reused name never inherits current evidence; duplicates fail', () => {
  const reviewed = approve(baseActor());
  const old = reviewed.campaigns[0];

  // Rename via stable campaignId
  const renamed = mergeCampaignEdits(reviewed.campaigns, [{ ...old, name: 'Campaign Beta' }], { actorId: reviewed.id });
  assert.equal(renamed[0].campaignId, 'cmp-0001');
  assert.equal(renamed[0].name, 'Campaign Beta');
  assert.equal(renamed[0].evidence.length, 2);
  assert.equal(renamed[0].evidenceStatus, 'stale');
  assert.equal(renamed[0].evidenceReview, undefined);
  assert.equal(renamed[0].evidenceHistory.at(-1).event, 'renamed_stale');
  assert.equal(renamed[0].evidenceHistory.at(-1).previousName, 'Campaign Alpha');

  // Legacy rename without campaignId carrying old evidence also becomes stale
  const legacyPrev = [{ date: '2025-01', name: 'Old campaign', summary: 'Summary [S1]', sources: ['S1'], evidence: [baseEvidence[0]] }];
  const legacyRenamed = mergeCampaignEdits(legacyPrev, [{ ...legacyPrev[0], name: 'Different campaign' }], { actorId: 'synthetic-actor' });
  assert.equal(legacyRenamed[0].evidenceStatus, 'stale');

  // New/replacement campaign reusing a deleted campaign's name never inherits old current evidence
  const replaced = mergeCampaignEdits(
    reviewed.campaigns,
    [{ campaignId: 'cmp-new-0002', isNew: true, date: '2025-04', name: 'Campaign Alpha', summary: 'Replacement [S1]', sources: ['S1'] }],
    { actorId: reviewed.id }
  );
  assert.equal(replaced[0].evidence, undefined);
  assert.equal(replaced[0].evidenceStatus, undefined);
  assert.equal(replaced[0].evidenceReview, undefined);

  // Replacement carrying newly supplied evidence starts pending (or stale if copied from removed campaign)
  const replacedFresh = mergeCampaignEdits(
    reviewed.campaigns,
    [{ campaignId: 'cmp-new-0003', isNew: true, date: '2025-04', name: 'Campaign Alpha', summary: 'Fresh [S1]', sources: ['S1'], evidence: [{ element: 'adversary', text: 'New claim', excerpt: 'Fresh excerpt.', sourceRef: 'S1' }] }],
    { actorId: reviewed.id }
  );
  assert.equal(replacedFresh[0].evidenceStatus, 'pending');

  // Duplicate names or IDs reject explicitly
  assert.throws(() => mergeCampaignEdits(reviewed.campaigns, [old, old]), /unique/i);
  assert.throws(() => mergeCampaignEdits([old, { ...old, name: 'Other' }], [{ ...old, name: 'X' }]), /ambiguous/i);
});

test('F-02: date/summary/source-set/source-metadata changes invalidate; adding/editing/deleting/reordering evidence never clears stale', () => {
  const reviewed = approve(baseActor());
  const old = reviewed.campaigns[0];

  // Date-only change
  const dateChanged = mergeCampaignEdits(reviewed.campaigns, [{ ...old, date: '2025-02' }], { actorId: reviewed.id });
  assert.equal(dateChanged[0].evidenceStatus, 'stale');
  assert.equal(dateChanged[0].evidenceReview, undefined);

  // Summary-only change
  const sumChanged = mergeCampaignEdits(reviewed.campaigns, [{ ...old, summary: 'Updated summary [S1]' }], { actorId: reviewed.id });
  assert.equal(sumChanged[0].evidenceStatus, 'stale');

  // Source-set change
  const srcSetChanged = mergeCampaignEdits(reviewed.campaigns, [{ ...old, sources: ['S1', 'S2'] }], { actorId: reviewed.id });
  assert.equal(srcSetChanged[0].evidenceStatus, 'stale');

  // Referenced source substantive metadata change (title changed)
  const modifiedSources = [{ ...baseSources[0], title: 'Altered Report Title' }, baseSources[1]];
  const srcMetaChanged = mergeCampaignEdits(
    reviewed.campaigns,
    [{ ...old }],
    { actorId: reviewed.id, previousSources: reviewed.sources, nextSources: modifiedSources }
  );
  assert.equal(srcMetaChanged[0].evidenceStatus, 'stale');

  // Date change + adding a new evidence item stays stale (never clears staleness!)
  const datePlusAdd = mergeCampaignEdits(
    reviewed.campaigns,
    [{ ...old, date: '2025-02', evidence: [...old.evidence, { element: 'adversary', text: 'Extra', excerpt: 'Extra excerpt.', sourceRef: 'S1' }] }],
    { actorId: reviewed.id }
  );
  assert.equal(datePlusAdd[0].evidenceStatus, 'stale');

  // Editing, deleting, or reordering evidence while stale keeps stale
  const stale = dateChanged;
  const reorderedStale = mergeCampaignEdits(stale, [{ ...stale[0], evidence: [...stale[0].evidence].reverse() }], { actorId: reviewed.id });
  assert.equal(reorderedStale[0].evidenceStatus, 'stale');
  const editedStale = mergeCampaignEdits(stale, [{ ...stale[0], evidence: [{ ...stale[0].evidence[0], text: 'Tweaked' }] }], { actorId: reviewed.id });
  assert.equal(editedStale[0].evidenceStatus, 'stale');
  const deletedOneStale = mergeCampaignEdits(stale, [{ ...stale[0], evidence: [stale[0].evidence[0]] }], { actorId: reviewed.id });
  assert.equal(deletedOneStale[0].evidenceStatus, 'stale');
  assert.equal(deletedOneStale[0].evidence.length, 1);

  // Removing all evidence clears evidence/status/review while retaining history
  const cleared = mergeCampaignEdits(stale, [{ ...stale[0], evidence: [] }], { actorId: reviewed.id });
  assert.equal(cleared[0].evidence, undefined);
  assert.equal(cleared[0].evidenceStatus, undefined);
  assert.equal(cleared[0].evidenceReview, undefined);
  assert.equal(cleared[0].evidenceHistory.at(-1).event, 'evidence_removed');

  // Adding/reordering evidence on a previously current campaign transitions to pending (never stays current)
  const reorderedCurrent = mergeCampaignEdits(reviewed.campaigns, [{ ...old, evidence: [...old.evidence].reverse() }], { actorId: reviewed.id });
  assert.equal(reorderedCurrent[0].evidenceStatus, 'pending');
  assert.equal(reorderedCurrent[0].evidenceReview, undefined);

  // Transient revalidated flag is stripped and never clears stale
  const forgedRevalidated = mergeCampaignEdits(stale, [{ ...stale[0], revalidated: true }], { actorId: reviewed.id });
  assert.equal(forgedRevalidated[0].evidenceStatus, 'stale');
  assert.equal(forgedRevalidated[0].revalidated, undefined);
});

test('explicit version-bound review restores current only on exact saved context/evidence with authorized reviewer and valid sources', () => {
  const actor = baseActor();
  const camp = actor.campaigns[0];
  const ctx = computeCampaignContextVersion(actor.id, camp, actor.sources);
  const ev = computeCampaignEvidenceVersion(camp.evidence);

  // Missing confirmFullSet fails
  assert.throws(() => reviewCampaignEvidence(actor, {
    campaignId: camp.campaignId, expectedContextVersion: ctx, expectedEvidenceVersion: ev,
    decision: 'approve', confirmFullSet: false, rationale: 'Checked all items carefully.', reviewer: 'analyst-1',
  }), /complete remaining evidence/i);

  // Missing reviewer fails
  assert.throws(() => reviewCampaignEvidence(actor, {
    campaignId: camp.campaignId, expectedContextVersion: ctx, expectedEvidenceVersion: ev,
    decision: 'approve', confirmFullSet: true, rationale: 'Checked all items carefully.', reviewer: '',
  }), /reviewer/i);

  // Wrong version token fails with 409
  assert.throws(() => reviewCampaignEvidence(actor, {
    campaignId: camp.campaignId, expectedContextVersion: 'ctx-wrong', expectedEvidenceVersion: ev,
    decision: 'approve', confirmFullSet: true, rationale: 'Checked all items carefully.', reviewer: 'analyst-1',
  }), err => err.statusCode === 409);

  // Bad source date fails with 400
  const badSrcActor = structuredClone(actor);
  badSrcActor.sources[0].date = '2025-02-30';
  assert.throws(() => reviewCampaignEvidence(badSrcActor, {
    campaignId: camp.campaignId,
    expectedContextVersion: computeCampaignContextVersion(badSrcActor.id, badSrcActor.campaigns[0], badSrcActor.sources),
    expectedEvidenceVersion: ev,
    decision: 'approve', confirmFullSet: true, rationale: 'Checked all items carefully.', reviewer: 'analyst-1',
  }), err => err.statusCode === 400);

  // Legitimate approval succeeds and passes isValidEvidenceReview
  const approved = approve(actor);
  assert.equal(approved.campaigns[0].evidenceStatus, 'current');
  assert.equal(isValidEvidenceReview(approved, approved.campaigns[0]), true);

  // Rejection records rejected status
  const rejected = reviewCampaignEvidence(approved, {
    campaignId: camp.campaignId,
    expectedContextVersion: computeCampaignContextVersion(approved.id, approved.campaigns[0], approved.sources),
    expectedEvidenceVersion: computeCampaignEvidenceVersion(approved.campaigns[0].evidence),
    decision: 'reject', confirmFullSet: false, rationale: 'Excerpt does not substantiate claimed victim scope.', reviewer: 'analyst-2',
  });
  assert.equal(rejected.campaign.evidenceStatus, 'rejected');
  assert.equal(isValidEvidenceReview({ ...approved, campaigns: rejected.campaigns }, rejected.campaign), false);
});

test('Pass 2 F-01/F-02: strict campaignId matching, non-reused deleted IDs, deletion tombstones, and source locator/excerpt invalidation', async () => {
  const { mergeCampaignsWithHistory, resolveCampaignMatch } = await import('../lib/campaign-records.mjs');
  const actor = baseActor();
  actor.sources[0].locator = 'p. 1';
  actor.sources[0].excerpt = 'Original excerpt text.';
  const reviewed = approve(actor);
  const camp = reviewed.campaigns[0];

  // Missing campaignId on already-identified campaign must reject
  assert.throws(() => resolveCampaignMatch(reviewed.campaigns, [{ ...camp, campaignId: undefined }]), /stable campaignId/i);
  assert.throws(() => resolveCampaignMatch(reviewed.campaigns, [{ ...camp, campaignId: undefined, originName: camp.name }]), /stable campaignId/i);

  // Unknown campaignId for existing identified campaign without isNew rejects
  assert.throws(() => resolveCampaignMatch(reviewed.campaigns, [{ ...camp, campaignId: 'cmp-unknown-999' }]), /Unknown campaignId/i);

  // reviewCampaignEvidence without campaignId on identified campaign rejects with 400
  assert.throws(() => reviewCampaignEvidence(reviewed, {
    campaignName: camp.name,
    expectedContextVersion: computeCampaignContextVersion(reviewed.id, camp, reviewed.sources),
    expectedEvidenceVersion: computeCampaignEvidenceVersion(camp.evidence),
    decision: 'approve', confirmFullSet: true, rationale: 'Valid rationale here.', reviewer: 'analyst-1',
  }), err => err.statusCode === 400 && /stable campaignId/i.test(err.message));

  // Changing referenced source locator, excerpt, datePrecision, or nested provenance invalidates current review
  for (const patch of [
    { locator: 'p. 9' },
    { excerpt: 'Modified excerpt text.' },
    { datePrecision: 'month' },
    { provenance: { sourceType: 'revised' } },
  ]) {
    const nextSources = [{ ...reviewed.sources[0], ...patch }, reviewed.sources[1]];
    const res = mergeCampaignsWithHistory(reviewed.campaigns, [camp], {
      actorId: reviewed.id, previousSources: reviewed.sources, nextSources,
    });
    assert.equal(res.campaigns[0].evidenceStatus, 'stale', `Expected stale for patch ${JSON.stringify(patch)}`);
    assert.equal(res.campaigns[0].evidenceReview, undefined);
  }

  // Reordering actor.sources or editing unreferenced S2 preserves current review
  const reorderedAndUnref = [{ ...reviewed.sources[1], locator: 'p. 99' }, { ...reviewed.sources[0] }];
  const preserved = mergeCampaignsWithHistory(reviewed.campaigns, [camp], {
    actorId: reviewed.id, previousSources: reviewed.sources, nextSources: reorderedAndUnref,
  });
  assert.equal(preserved.campaigns[0].evidenceStatus, 'current');
  assert.equal(isValidEvidenceReview({ ...reviewed, sources: reorderedAndUnref }, preserved.campaigns[0]), true);

  // Deleting campaign preserves full tombstone provenance
  const deleted = mergeCampaignsWithHistory(reviewed.campaigns, [], {
    actorId: reviewed.id, previousSources: reviewed.sources, nextSources: reviewed.sources, deletedBy: 'analyst-1', now: '2025-04-01T00:00:00Z',
  });
  assert.equal(deleted.campaigns.length, 0);
  assert.equal(deleted.campaignHistory.length, 1);
  const tomb = deleted.campaignHistory[0];
  assert.equal(tomb.event, 'campaign_deleted');
  assert.equal(tomb.campaignId, 'cmp-0001');
  assert.equal(tomb.deletedBy, 'analyst-1');
  assert.equal(tomb.evidenceReview.reviewer, 'analyst-1');
  assert.equal(tomb.contextVersion, camp.evidenceReview.contextVersion);
  assert.equal(tomb.sources[0].locator, 'p. 1');

  // Reusing deleted campaignId rejects
  assert.throws(() => mergeCampaignsWithHistory([], [{ ...camp, evidence: [{ ...baseEvidence[0] }] }], {
    actorId: reviewed.id, existingHistory: deleted.campaignHistory,
  }), /deleted campaign/i);

  // Recreating same campaign name without ID generates a distinct new ID and stays pending
  const recreated = mergeCampaignsWithHistory([], [{
    date: '2025-05', name: 'Campaign Alpha', summary: 'Recreated [S1]', sources: ['S1'],
    evidence: [{ ...baseEvidence[0] }],
  }], {
    actorId: reviewed.id, previousSources: reviewed.sources, nextSources: reviewed.sources,
    existingHistory: deleted.campaignHistory, now: '2025-05-01T00:00:00Z',
  });
  assert.notEqual(recreated.campaigns[0].campaignId, 'cmp-0001');
  assert.equal(recreated.campaigns[0].evidenceStatus, 'pending');
  assert.equal(recreated.campaignHistory.length, 1);
});

test('Pass 3 F-01/F-03: rejects unknown unmarked campaignId, assigns stable ID without evidence, and blocks actor-only scope promotion', async () => {
  const { isCampaignScopedEvidence, mergeCampaignsWithHistory, resolveCampaignMatch } = await import('../lib/campaign-records.mjs');

  // F01-X01: unknown client campaignId without isNew rejects even on a brand-new name
  assert.throws(
    () => resolveCampaignMatch([], [{ campaignId: 'cmp-0123456789abcdef', name: 'Brand New', date: '2025-01', summary: 'New [S1]', sources: ['S1'] }]),
    /Unknown campaignId/i
  );

  // F01-X02: explicit isNew campaign without evidence receives a server-authoritative stable ID
  const created = mergeCampaignsWithHistory([], [{
    name: 'No Evidence Yet', date: '2025-01', summary: 'Summary [S1]', sources: ['S1'], isNew: true, campaignId: 'cmp-client-ignored',
  }], { actorId: 'synthetic-actor', now: '2025-06-01T00:00:00Z' });
  assert.match(created.campaigns[0].campaignId, /^cmp-[0-9a-f]{16}$/);
  assert.notEqual(created.campaigns[0].campaignId, 'cmp-client-ignored');
  assert.equal(created.campaigns[0].evidence, undefined);

  // Untouched legacy ID-less campaign stays ID-less on no-op merge
  const legacyNoop = mergeCampaignsWithHistory(
    [{ date: '2024', name: 'Legacy Camp', summary: 'Old [S1]', sources: ['S1'] }],
    [{ date: '2024', name: 'Legacy Camp', summary: 'Old [S1]', sources: ['S1'] }],
    { actorId: 'synthetic-actor', previousSources: baseSources, nextSources: baseSources }
  );
  assert.equal(legacyNoop.campaigns[0].campaignId, undefined);

  // BP-X02: actor-only evidence cannot be approved as campaign-specific evidence
  const actorOnly = baseActor();
  actorOnly.sources[0].provenance = { scope: 'actor-only', lineage: 'fixture' };
  actorOnly.campaigns[0].evidence = [{
    element: 'victim', text: 'Synthetic victim claim', excerpt: 'Actor-level sector interest only; no case or victim identified.',
    sourceRef: 'S1', scope: 'actor-only', campaignScope: 'actor-only',
  }];
  assert.equal(isCampaignScopedEvidence(actorOnly, actorOnly.campaigns[0], actorOnly.campaigns[0].evidence[0], actorOnly.sources[0]), false);
  assert.throws(() => reviewCampaignEvidence(actorOnly, {
    campaignId: actorOnly.campaigns[0].campaignId,
    expectedContextVersion: computeCampaignContextVersion(actorOnly.id, actorOnly.campaigns[0], actorOnly.sources),
    expectedEvidenceVersion: computeCampaignEvidenceVersion(actorOnly.campaigns[0].evidence),
    decision: 'approve', confirmFullSet: true, rationale: 'Attempting to approve actor-only item.', reviewer: 'analyst-1',
  }), err => err.statusCode === 400 && /actor-only/i.test(err.message));

  // Rejecting actor-only evidence still works
  const rejected = reviewCampaignEvidence(actorOnly, {
    campaignId: actorOnly.campaigns[0].campaignId,
    expectedContextVersion: computeCampaignContextVersion(actorOnly.id, actorOnly.campaigns[0], actorOnly.sources),
    expectedEvidenceVersion: computeCampaignEvidenceVersion(actorOnly.campaigns[0].evidence),
    decision: 'reject', confirmFullSet: false, rationale: 'Actor-only lead cannot substantiate campaign victim.', reviewer: 'analyst-1',
  });
  assert.equal(rejected.campaign.evidenceStatus, 'rejected');

  // BP-X03: case-specific scoped evidence approves cleanly
  const caseScoped = baseActor();
  caseScoped.sources[0].provenance = { scope: 'campaign', lineage: 'fixture' };
  caseScoped.campaigns[0].evidence = [{
    element: 'victim', text: 'Report identified the case victim.', excerpt: 'Report identified the case victim.',
    sourceRef: 'S1', scope: 'campaign', campaignScope: caseScoped.campaigns[0].campaignId,
  }];
  const approvedCase = approve(caseScoped);
  assert.equal(approvedCase.campaigns[0].evidenceStatus, 'current');
});

test('Pass 4 F-03: enforces explicit campaign scope, locator, claim-to-excerpt support, negation/contraction/hedge guards, passive interest, and foreign-actor checks', async () => {
  const { validateCampaignEvidenceItem } = await import('../lib/campaign-records.mjs');
  const mkActor = (primaryName = 'Synthetic Fixture Actor') => ({
    id: 'synthetic-bp-review',
    primaryName,
    aliases: [],
    sources: [{ ref: 'S1', title: 'Synthetic case report', publisher: 'Fixture', date: '2025-01-01', url: 'https://fixture.invalid/report', locator: 'p. 3', provenance: { scope: 'campaign', lineage: 'synthetic' } }],
    campaigns: [{ campaignId: 'cmp-case-01', name: 'Synthetic case', date: '2025', summary: 'Case [S1]', sources: ['S1'], evidence: [] }],
  });
  const baseItem = (overrides = {}) => ({
    element: 'victim',
    text: 'Synthetic Fixture Actor accessed Fixture Hospital in the synthetic case.',
    excerpt: 'Synthetic Fixture Actor accessed Fixture Hospital in the synthetic case.',
    sourceRef: 'S1',
    scope: 'campaign',
    campaignScope: 'cmp-case-01',
    actorScope: 'synthetic-bp-review',
    claimType: 'source_reported_fact',
    ...overrides,
  });

  // F03-Y01 positive exact scoped case review
  const a1 = mkActor();
  assert.equal(validateCampaignEvidenceItem(a1, a1.campaigns[0], baseItem(), a1.sources[0]).ok, true);

  // Valid short contiguous entity extraction bound to positive victim predicate
  assert.equal(validateCampaignEvidenceItem(a1, a1.campaigns[0], baseItem({
    text: 'Telecom operators',
    excerpt: 'Targeted telecom operators.',
  }), a1.sources[0]).ok, true);

  // F03-Y02 direct contradiction
  const y02 = validateCampaignEvidenceItem(a1, a1.campaigns[0], baseItem({
    text: 'Synthetic Fixture Actor compromised Fixture Hospital.',
    excerpt: 'Synthetic Fixture Actor targeted Fixture Hospital but did not compromise it.',
  }), a1.sources[0]);
  assert.equal(y02.ok, false);

  // Equivalent contraction, hedge, and unsuccessful attempt contradictions
  for (const ex of [
    "Synthetic Fixture Actor targeted Fixture Hospital but didn't compromise it.",
    'Synthetic Fixture Actor may have compromised Fixture Hospital.',
    'Synthetic Fixture Actor attempted to compromise Fixture Hospital without success.',
    'Synthetic Fixture Actor targeted Fixture Hospital. However, researchers could not confirm compromise.',
  ]) {
    const res = validateCampaignEvidenceItem(a1, a1.campaigns[0], baseItem({
      text: 'Synthetic Fixture Actor compromised Fixture Hospital.',
      excerpt: ex,
    }), a1.sources[0]);
    assert.equal(res.ok, false, `Expected reject for excerpt: ${ex}`);
  }

  // F03-Y03 omitted scope on actor-only healthcare interest
  const y03 = validateCampaignEvidenceItem(a1, a1.campaigns[0], {
    element: 'victim',
    text: 'Synthetic Fixture Actor compromised Fixture Hospital in the synthetic case.',
    excerpt: 'Synthetic Fixture Actor is interested in healthcare organizations.',
    sourceRef: 'S1',
  }, a1.sources[0]);
  assert.equal(y03.ok, false);

  // Verbatim passive interest even with forged campaign scope
  const forgedInterest = validateCampaignEvidenceItem(a1, a1.campaigns[0], baseItem({
    text: 'Synthetic Fixture Actor is interested in healthcare organizations.',
    excerpt: 'Synthetic Fixture Actor is interested in healthcare organizations.',
  }), a1.sources[0]);
  assert.equal(forgedInterest.ok, false);
  assert.equal(forgedInterest.code, 'actor_interest_only');

  // Wrong campaignScope (campaign name instead of ID, or foreign ID)
  assert.equal(validateCampaignEvidenceItem(a1, a1.campaigns[0], baseItem({ campaignScope: 'Synthetic case' }), a1.sources[0]).ok, false);
  assert.equal(validateCampaignEvidenceItem(a1, a1.campaigns[0], baseItem({ campaignScope: 'cmp-other-99' }), a1.sources[0]).ok, false);
  // Wrong actorScope
  assert.equal(validateCampaignEvidenceItem(a1, a1.campaigns[0], baseItem({ actorScope: 'fixture-beta' }), a1.sources[0]).ok, false);
  // Missing locator on both source and item
  const noLocSource = { ...a1.sources[0] };
  delete noLocSource.locator;
  assert.equal(validateCampaignEvidenceItem(a1, a1.campaigns[0], baseItem(), noLocSource).ok, false);
  assert.equal(validateCampaignEvidenceItem(a1, a1.campaigns[0], baseItem({ locator: 'p. 7' }), noLocSource).ok, true);
  // Foreign actor in excerpt
  assert.equal(validateCampaignEvidenceItem(a1, a1.campaigns[0], baseItem({
    text: 'Shadow Viper accessed Fixture Hospital.',
    excerpt: 'Shadow Viper accessed Fixture Hospital.',
  }), a1.sources[0]).ok, false);
});

test('Pass 5 F-03 Z01: requires element-specific relationship proof on exact matches, standalone sentences, and spans across all four Diamond elements', async () => {
  const { validateCampaignEvidenceItem } = await import('../lib/campaign-records.mjs');
  const actor = {
    id: 'synthetic-bp-review',
    primaryName: 'Synthetic Fixture Actor',
    aliases: [],
    sources: [{ ref: 'S1', title: 'Synthetic case report', publisher: 'Fixture', date: '2025-01-01', url: 'https://fixture.invalid/report', locator: 'p. 3', provenance: { scope: 'campaign', lineage: 'synthetic' } }],
    campaigns: [{ campaignId: 'cmp-case-z01', name: 'Synthetic case', date: '2025', summary: 'Case [S1]', sources: ['S1'], evidence: [] }],
  };
  const make = (element, text, excerpt = text) => ({
    element, text, excerpt, sourceRef: 'S1',
    scope: 'campaign', campaignScope: 'cmp-case-z01', actorScope: 'synthetic-bp-review', claimType: 'source_reported_fact',
  });
  const check = (element, text, excerpt = text) => validateCampaignEvidenceItem(actor, actor.campaigns[0], make(element, text, excerpt), actor.sources[0]);

  // Z01 exact equality contextual meeting assigned victim -> REJECT
  const z01 = check('victim', 'Synthetic Fixture Actor attended a meeting with Fixture Hospital.');
  assert.equal(z01.ok, false);
  assert.equal(z01.code, 'unsupported_element_relationship');

  // Z01 standalone sentence in multi-sentence non-conflicting excerpt -> REJECT (both neutral and unrelated valid victim sentence)
  assert.equal(check(
    'victim',
    'Synthetic Fixture Actor attended a meeting with Fixture Hospital.',
    'The report covers 2025 activity. Synthetic Fixture Actor attended a meeting with Fixture Hospital.'
  ).ok, false);
  assert.equal(check(
    'victim',
    'Synthetic Fixture Actor attended a meeting with Fixture Hospital.',
    'Synthetic Fixture Actor accessed Fixture Bank. Synthetic Fixture Actor attended a meeting with Fixture Hospital.'
  ).ok, false);

  // Positive Y01 embedded in a clean multi-sentence excerpt -> ACCEPT
  assert.equal(check(
    'victim',
    'Synthetic Fixture Actor accessed Fixture Hospital in the synthetic case.',
    'The report covers 2025 activity. Synthetic Fixture Actor accessed Fixture Hospital in the synthetic case.'
  ).ok, true);

  // Contextual meeting rejected across all four Diamond elements
  for (const el of ['victim', 'infrastructure', 'capability', 'adversary']) {
    assert.equal(check(el, 'Synthetic Fixture Actor attended a meeting with Fixture Hospital.').ok, false, `Expected reject for ${el}`);
  }

  // Element-mismatch controls
  for (const txt of [
    'Synthetic Fixture Actor deployed custom backdoor malware in the synthetic case.',
    'Synthetic Fixture Actor exploited CVE-2025-0001 in the synthetic case.',
    'Synthetic Fixture Actor operated command and control server 198.51.100.10 in the synthetic case.',
    'Synthetic Fixture Actor compromised SOHO routers.',
    'Fixture excerpt',
  ]) {
    assert.equal(check('victim', txt).ok, false, `Expected victim reject for: ${txt}`);
  }
  assert.equal(check('capability', 'Synthetic Fixture Actor accessed Fixture Hospital in the synthetic case.').ok, false);
  assert.equal(check('infrastructure', 'Synthetic Fixture Actor accessed Fixture Hospital in the synthetic case.').ok, false);
  assert.equal(check('capability', 'New capability excerpt').ok, false);

  // Verbatim negated and hedged victim claims -> REJECT
  assert.equal(check('victim', 'Synthetic Fixture Actor did not compromise Fixture Hospital.').ok, false);
  assert.equal(check('victim', 'Synthetic Fixture Actor may have compromised Fixture Hospital.').ok, false);

  // Legitimate positives across all four Diamond elements
  assert.equal(check('victim', 'Synthetic Fixture Actor accessed Fixture Hospital in the synthetic case.').ok, true);
  assert.equal(check('capability', 'Synthetic Fixture Actor deployed custom backdoor malware in the synthetic case.').ok, true);
  assert.equal(check('capability', 'Synthetic Fixture Actor exploited CVE-2025-0001 in the synthetic case.').ok, true);
  assert.equal(check('infrastructure', 'Synthetic Fixture Actor operated command and control server 198.51.100.10 in the synthetic case.').ok, true);
  assert.equal(check('infrastructure', 'Compromised SOHO routers.').ok, true);
  assert.equal(check('adversary', 'Synthetic Fixture Actor was attributed to the synthetic campaign.').ok, true);
});

test('Pass 6 F-03 W01/W02/W03: binds span claims to assigned Diamond role and rejects non-asserted modality/discussion frames', async () => {
  const { validateCampaignEvidenceItem } = await import('../lib/campaign-records.mjs');
  const actor = {
    id: 'synthetic-bp-review',
    primaryName: 'Synthetic Fixture Actor',
    aliases: [],
    sources: [{ ref: 'S1', title: 'Synthetic case report', publisher: 'Fixture', date: '2025-01-01', url: 'https://fixture.invalid/report', locator: 'p. 3', provenance: { scope: 'campaign', lineage: 'synthetic' } }],
    campaigns: [{ campaignId: 'cmp-case-w01', name: 'Synthetic case', date: '2025', summary: 'Case [S1]', sources: ['S1'], evidence: [] }],
  };
  const make = (element, text, excerpt = text) => ({
    element, text, excerpt, sourceRef: 'S1',
    scope: 'campaign', campaignScope: 'cmp-case-w01', actorScope: 'synthetic-bp-review', claimType: 'source_reported_fact',
  });
  const check = (element, text, excerpt = text) => validateCampaignEvidenceItem(actor, actor.campaigns[0], make(element, text, excerpt), actor.sources[0]);

  // W01: unrelated location assigned capability -> REJECT
  assert.equal(check('capability', 'Fixture Hospital', 'Synthetic Fixture Actor deployed malware at Fixture Hospital.').ok, false);
  // W02: valid capability span -> ACCEPT
  assert.equal(check('capability', 'malware', 'Synthetic Fixture Actor deployed malware at Fixture Hospital.').ok, true);
  // W03: discussion of possible targeting assigned victim -> REJECT (exact, multi-sentence, and span)
  assert.equal(check('victim', 'Synthetic Fixture Actor discussed how to target Fixture Hospital.').ok, false);
  assert.equal(check(
    'victim',
    'Synthetic Fixture Actor discussed how to target Fixture Hospital.',
    'The report covers 2025 activity. Synthetic Fixture Actor discussed how to target Fixture Hospital.'
  ).ok, false);
  assert.equal(check('victim', 'Fixture Hospital', 'Synthetic Fixture Actor discussed how to target Fixture Hospital.').ok, false);

  // Cross-role span binding controls
  assert.equal(check('capability', 'Synthetic Fixture Actor', 'Synthetic Fixture Actor deployed malware at Fixture Hospital.').ok, false);
  assert.equal(check('capability', 'malware', 'Synthetic Fixture Actor contacted a malware vendor using phishing.').ok, false);
  assert.equal(check('capability', 'phishing', 'Synthetic Fixture Actor contacted a malware vendor using phishing.').ok, true);
  assert.equal(check('capability', 'malware', 'Synthetic Fixture Actor used a meeting to discuss malware.').ok, false);
  assert.equal(check('infrastructure', 'Fixture Hospital', 'Synthetic Fixture Actor operated server 198.51.100.10 against Fixture Hospital.').ok, false);
  assert.equal(check('infrastructure', '198.51.100.10', 'Synthetic Fixture Actor operated server 198.51.100.10 against Fixture Hospital.').ok, true);
  assert.equal(check('infrastructure', 'malware', 'Synthetic Fixture Actor operated server 198.51.100.10 using malware.').ok, false);
  assert.equal(check('adversary', 'Fixture Hospital', 'Synthetic Fixture Actor compromised Fixture Hospital.').ok, false);
  assert.equal(check('adversary', 'Synthetic Fixture Actor', 'Synthetic Fixture Actor compromised Fixture Hospital.').ok, true);
  assert.equal(check('victim', 'malware', 'Synthetic Fixture Actor deployed malware at Fixture Hospital.').ok, false);
  assert.equal(check('victim', '198.51.100.10', 'Synthetic Fixture Actor compromised 198.51.100.10 in the synthetic case.').ok, false);
  assert.equal(check('victim', 'Synthetic Fixture Actor', 'Synthetic Fixture Actor compromised Fixture Hospital.').ok, false);

  // Non-asserted modality, planning, training, conditional, and wh-clause frames -> REJECT
  for (const [el, txt] of [
    ['victim', 'Synthetic Fixture Actor planned to compromise Fixture Hospital.'],
    ['victim', 'Synthetic Fixture Actor considered targeting Fixture Hospital.'],
    ['victim', 'Synthetic Fixture Actor was planning to target Fixture Hospital.'],
    ['victim', 'Synthetic Fixture Actor would target Fixture Hospital.'],
    ['victim', 'Synthetic Fixture Actor simulated attacking Fixture Hospital.'],
    ['victim', 'Synthetic Fixture Actor trained to compromise Fixture Hospital.'],
    ['victim', 'If activated, Synthetic Fixture Actor will target Fixture Hospital.'],
    ['victim', 'Synthetic Fixture Actor discussed when to target Fixture Hospital.'],
    ['victim', 'Synthetic Fixture Actor discussed whether to target Fixture Hospital.'],
    ['capability', 'Synthetic Fixture Actor planned to deploy malware.'],
    ['capability', 'Synthetic Fixture Actor discussed how to use malware.'],
    ['infrastructure', 'Synthetic Fixture Actor considered operating command and control server 198.51.100.10.'],
    ['adversary', 'Synthetic Fixture Actor planned to target Fixture Hospital.'],
  ]) {
    assert.equal(check(el, txt).ok, false, `Expected reject for (${el}): ${txt}`);
  }

  // Legitimate asserted positives preserved (including factive infinitive and non-modal noun modifiers)
  assert.equal(check('victim', 'Synthetic Fixture Actor accessed Fixture Hospital in the synthetic case.').ok, true);
  assert.equal(check('victim', 'Synthetic Fixture Actor continued to target Fixture Hospital.').ok, true);
  assert.equal(check('victim', 'A military training facility was compromised by Synthetic Fixture Actor.').ok, true);
  assert.equal(check('victim', 'Synthetic Fixture Actor compromised a health plan provider.').ok, true);
  assert.equal(check('victim', 'Fixture Hospital', 'Synthetic Fixture Actor compromised Fixture Hospital.').ok, true);
});

