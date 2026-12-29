import { test } from 'node:test';
import assert from 'node:assert/strict';
import { findCitationConflicts, intelligenceChanges, monitorReview, stageIntelligence } from '../lib/intelligence-update.mjs';

test('monitor artifacts expose actor leads and taxonomy independently, including partial coverage', () => {
  const item = { title: 'Lead', url: 'https://www.cisa.gov/advisory', profileUpdatesApplied: false };
  const report = { profileUpdatesApplied: false, paidAPICalls: 0, actorsMonitored: ['volt-typhoon'], coverage: 'partial',
    candidates: [
      { ...item, category: 'actor-reporting', actorIds: ['volt-typhoon'] },
      { ...item, category: 'actor-reporting', actorIds: ['salt-typhoon'] },
      { ...item, category: 'taxonomy', actorIds: [] },
      { ...item, category: 'taxonomy', url: 'javascript:alert(1)' },
    ] };
  const volt = monitorReview(report, 'volt-typhoon');
  assert.equal(volt.reporting.length, 1);
  assert.equal(volt.taxonomy.length, 1);
  assert.equal(volt.partial, true);
  assert.equal(monitorReview(report, 'flax-typhoon').monitored, false);
  assert.throws(() => monitorReview({ ...report, paidAPICalls: 1 }, 'volt-typhoon'), /weekly monitoring artifact/);
});

test('staging preserves identity, current citations and unselected sections and rejects stale or empty selections', () => {
  const ref = 'R-b1234567123442348234123456789012-1';
  const actor = { id: 'volt-typhoon', _revision: 3, primaryName: 'Volt Typhoon', aliases: [{ name: 'Alias' }],
    objectives: 'Old [S1]', capabilities: { summary: 'Curated' }, sources: [{ ref: 'S1', url: 'https://example.org', date: '2025-01-01' }] };
  const job = { actorId: actor.id, baseRevision: 3, draft: {
    findings: [{ id: 'F1', category: 'actor-reporting', actorScope: 'volt-typhoon', claim: `Volt Typhoon targeted critical infrastructure [${ref}].`, confidence: 'moderate', gap: '' }],
    sectionBindings: [{ section: 'objectives', findingIds: ['F1'] }],
    sections: { objectives: `Volt Typhoon targeted critical infrastructure [${ref}].`, capabilities: { summary: 'Curated' }, primaryName: 'Other' },
    sources: [{ ref, date: '2025-02-01', accessedAt: '2026-12-02', url: 'https://example.org/new', title: 'New report', publisher: 'CISA', locator: 'p. 2' }, { ref: 'R-b1234567123442348234123456789012-2', date: '2025-02-02', url: 'https://example.org/unused', title: 'Unused', publisher: 'CISA' }],
  } };
  assert.deepEqual(intelligenceChanges(actor, job.draft), ['objectives']);
  const next = stageIntelligence(actor, job, new Set(['objectives']));
  assert.deepEqual(next, { ...actor, objectives: job.draft.sections.objectives, sources: [...actor.sources, job.draft.sources[0]] });
  assert.equal(actor.objectives, 'Old [S1]');
  assert.throws(() => stageIntelligence(actor, job, new Set()), /Select at least one/);
  assert.throws(() => stageIntelligence(actor, job, new Set(['primaryName'])), /Select at least one/);
  assert.throws(() => stageIntelligence({ ...actor, _revision: 4 }, job, new Set(['objectives'])), /changed/);
});

test('Pass 2 F-03/F-04: staging enforces typed bindings/grounding and findCitationConflicts catches collisions before display', () => {
  const legacyRef = 'R-a1234567-1';
  const actor = {
    id: 'volt-typhoon', _revision: 1, primaryName: 'Volt Typhoon',
    objectives: 'Old [S1]',
    sources: [{ ref: legacyRef, date: '2025-01-01', url: 'https://fixture.invalid/existing', title: 'Old', publisher: 'Fixture' }],
  };
  const conflictingDraft = {
    findings: [{ id: 'F1', category: 'actor-reporting', actorScope: 'volt-typhoon', claim: `Volt Typhoon activity [${legacyRef}].`, confidence: 'moderate', gap: '' }],
    sectionBindings: [{ section: 'objectives', findingIds: ['F1'] }],
    sections: { objectives: `Volt Typhoon activity [${legacyRef}].` },
    sources: [{ ref: legacyRef, date: '2025-01-02', url: 'https://fixture.invalid/new', title: 'New', publisher: 'Fixture', locator: 'p. 1' }],
  };
  const conflicts = findCitationConflicts(actor, conflictingDraft);
  assert.equal(conflicts.length, 1);
  assert.equal(conflicts[0].ref, legacyRef);
  assert.throws(() => stageIntelligence(actor, { actorId: actor.id, baseRevision: 1, draft: conflictingDraft }, new Set(['objectives'])), /citation conflicts/);

  // Legacy untyped draft without sectionBindings is blocked at staging
  const untypedJob = {
    actorId: actor.id, baseRevision: 1,
    draft: {
      findings: [],
      sections: { objectives: 'Unbound claim [R-b1234567-1].' },
      sources: [{ ref: 'R-b1234567-1', date: '2025-01-01', url: 'https://fixture.invalid/ok', title: 'Ok', publisher: 'Fixture', locator: 'p. 1' }],
    },
  };
  assert.throws(() => stageIntelligence(actor, untypedJob, new Set(['objectives'])), /sectionBindings/);

  // Negated/reversed statement blocked at staging too
  const ref = 'R-c1234567123442348234123456789012-1';
  const reversedJob = {
    actorId: actor.id, baseRevision: 1,
    draft: {
      findings: [{ id: 'F1', category: 'actor-reporting', actorScope: 'volt-typhoon', claim: `Volt Typhoon targeted telecoms [${ref}].`, confidence: 'moderate', gap: '' }],
      sectionBindings: [{ section: 'objectives', findingIds: ['F1'] }],
      sections: { objectives: `Volt Typhoon never targeted telecoms [${ref}].` },
      sources: [{ ref, date: '2025-01-01', url: 'https://fixture.invalid/ok', title: 'Ok', publisher: 'Fixture', locator: 'p. 1' }],
    },
  };
  assert.throws(() => stageIntelligence(actor, reversedJob, new Set(['objectives'])), /not demonstrably grounded/);
});

test('Pass 3 F-03: stageIntelligence rejects omitted actorScope, speculation truncation, conference mention, taxonomy ATT&CK, and missing locator/excerpt', () => {
  const ref = 'R-d1234567123442348234123456789012-1';
  const actor = { id: 'fixture-alpha', _revision: 1, primaryName: 'Fixture Alpha', aliases: [], objectives: '', targeting: { sectors: [], regions: [], notes: '' }, attack: [], sources: [] };
  const makeJob = (section, value, finding, sourceExtra = { locator: 'p. 3' }) => ({
    actorId: actor.id, baseRevision: 1,
    draft: {
      findings: [{ id: 'F1', category: 'actor-reporting', confidence: 'moderate', gap: '', ...finding }],
      sectionBindings: [{ section, findingIds: ['F1'] }],
      sections: { [section]: value },
      sources: [{ ref, date: '2025-01-01', url: 'https://fixture.invalid/report', title: 'Report', publisher: 'Fixture', ...sourceExtra }],
    },
  });
  // F03-X02 omitted actorScope
  assert.throws(() => stageIntelligence(actor, makeJob('objectives', `Fixture Beta targeted telecom networks [${ref}].`, { claim: `Fixture Beta targeted telecom networks [${ref}].` }), new Set(['objectives'])), /actorScope/);
  // F03-X03 speculation prefix stripped
  assert.throws(() => stageIntelligence(actor, makeJob('objectives', `Fixture Alpha targeted telecom networks [${ref}].`, { actorScope: 'fixture-alpha', claim: `Researchers speculate that Fixture Alpha targeted telecom networks [${ref}].` }), new Set(['objectives'])), /not demonstrably grounded/);
  // F03-X04 conference mention promoted to sector
  assert.throws(() => stageIntelligence(actor, makeJob('targeting', { sectors: ['Telecom'], regions: [], notes: `Fixture Alpha appeared at a telecom industry conference [${ref}].` }, { actorScope: 'fixture-alpha', claim: `Fixture Alpha appeared at a telecom industry conference [${ref}].` }), new Set(['targeting'])), /established targeting relationship/);
  // F03-X05 taxonomy example promoted to ATT&CK
  assert.throws(() => stageIntelligence(actor, makeJob('attack', [{ id: 'T1070', name: 'Indicator Removal', source: `Fixture Alpha observed this technique [${ref}].`, tactics: ['stealth'] }], { actorScope: 'fixture-alpha', claim: `Fixture Alpha report discussed T1070 Indicator Removal as a taxonomy example [${ref}].` }), new Set(['attack'])), /taxonomy examples are not eligible/);
  // F03-X06 missing locator and excerpt
  assert.throws(() => stageIntelligence(actor, makeJob('objectives', `Fixture Alpha targeted telecom networks [${ref}].`, { actorScope: 'fixture-alpha', claim: `Fixture Alpha targeted telecom networks [${ref}].` }, {}), new Set(['objectives'])), /locator or excerpt/);
});

test('Pass 4 F-03: stageIntelligence enforces subject, targeting-VP, and temporal-role grounding against pre-constructed bypass drafts', () => {
  const ref = 'R-e1234567123442348234123456789012-1';
  const actor = { id: 'fixture-alpha', _revision: 1, primaryName: 'Fixture Alpha', aliases: [], identification: { summary: '', firstObserved: '', notes: '' }, targeting: { sectors: [], regions: [], notes: '' }, sources: [] };
  const makeJob = (section, value, claim) => ({
    actorId: actor.id, baseRevision: 1,
    draft: {
      findings: [{ id: 'F1', category: 'actor-reporting', actorScope: 'fixture-alpha', claim, confidence: 'moderate', gap: '' }],
      sectionBindings: [{ section, findingIds: ['F1'] }],
      sections: { [section]: value },
      sources: [{ ref, date: '2025-01-01', url: 'https://fixture.invalid/report', title: 'Report', publisher: 'Fixture', locator: 'p. 3' }],
    },
  });
  // F03-Y04 foreign actor co-mention
  assert.throws(() => stageIntelligence(actor, makeJob('targeting', { sectors: ['Telecom'], regions: [], notes: `Fixture Beta targeted telecom networks while Fixture Alpha attended a meeting [${ref}].` }, `Fixture Beta targeted telecom networks while Fixture Alpha attended a meeting [${ref}].`), new Set(['targeting'])), /different threat actor|targeting relationship/);
  assert.throws(() => stageIntelligence(actor, makeJob('targeting', { sectors: ['Telecom'], regions: [], notes: `Shadow Viper targeted telecom networks while Fixture Alpha attended a meeting [${ref}].` }, `Shadow Viper targeted telecom networks while Fixture Alpha attended a meeting [${ref}].`), new Set(['targeting'])), /different threat actor|targeting relationship/);
  // F03-Y05 contextual sector after valid predicate
  assert.throws(() => stageIntelligence(actor, makeJob('targeting', { sectors: ['Telecom'], regions: [], notes: `Fixture Alpha targeted energy networks and met telecom vendors [${ref}].` }, `Fixture Alpha targeted energy networks and met telecom vendors [${ref}].`), new Set(['targeting'])), /targeting relationship/);
  // F03-Y06 positive targeting
  assert.ok(stageIntelligence(actor, makeJob('targeting', { sectors: ['Telecom'], regions: [], notes: `Fixture Alpha targeted telecom networks [${ref}].` }, `Fixture Alpha targeted telecom networks [${ref}].`), new Set(['targeting'])).targeting.sectors.includes('Telecom'));
  // F03-Y07 publication date misused as firstObserved
  assert.throws(() => stageIntelligence(actor, makeJob('identification', { summary: `The report on Fixture Alpha was published in 2025 [${ref}].`, firstObserved: '2025', notes: '' }, `The report on Fixture Alpha was published in 2025 [${ref}].`), new Set(['identification'])), /onset|first-observed/);
  // Separate publication & onset dates
  const dual = `A 2025 report stated that Fixture Alpha was first observed operating in 2021 [${ref}].`;
  assert.throws(() => stageIntelligence(actor, makeJob('identification', { summary: dual, firstObserved: '2025', notes: '' }, dual), new Set(['identification'])), /onset|first-observed/);
  assert.equal(stageIntelligence(actor, makeJob('identification', { summary: dual, firstObserved: '2021', notes: '' }, dual), new Set(['identification'])).identification.firstObserved, '2021');
});
