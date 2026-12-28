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
    findings: [{ id: 'F1', category: 'actor-reporting', claim: `Volt Typhoon targeted critical infrastructure [${ref}].`, confidence: 'moderate', gap: '' }],
    sectionBindings: [{ section: 'objectives', findingIds: ['F1'] }],
    sections: { objectives: `Volt Typhoon targeted critical infrastructure [${ref}].`, capabilities: { summary: 'Curated' }, primaryName: 'Other' },
    sources: [{ ref, date: '2025-02-01', accessedAt: '2026-12-02', url: 'https://example.org/new', title: 'New report', publisher: 'CISA' }, { ref: 'R-b1234567123442348234123456789012-2', date: '2025-02-02', url: 'https://example.org/unused', title: 'Unused', publisher: 'CISA' }],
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
    findings: [{ id: 'F1', category: 'actor-reporting', claim: `Volt Typhoon activity [${legacyRef}].`, confidence: 'moderate', gap: '' }],
    sectionBindings: [{ section: 'objectives', findingIds: ['F1'] }],
    sections: { objectives: `Volt Typhoon activity [${legacyRef}].` },
    sources: [{ ref: legacyRef, date: '2025-01-02', url: 'https://fixture.invalid/new', title: 'New', publisher: 'Fixture' }],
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
      sources: [{ ref: 'R-b1234567-1', date: '2025-01-01', url: 'https://fixture.invalid/ok', title: 'Ok', publisher: 'Fixture' }],
    },
  };
  assert.throws(() => stageIntelligence(actor, untypedJob, new Set(['objectives'])), /sectionBindings/);

  // Negated/reversed statement blocked at staging too
  const ref = 'R-c1234567123442348234123456789012-1';
  const reversedJob = {
    actorId: actor.id, baseRevision: 1,
    draft: {
      findings: [{ id: 'F1', category: 'actor-reporting', claim: `Volt Typhoon targeted telecoms [${ref}].`, confidence: 'moderate', gap: '' }],
      sectionBindings: [{ section: 'objectives', findingIds: ['F1'] }],
      sections: { objectives: `Volt Typhoon never targeted telecoms [${ref}].` },
      sources: [{ ref, date: '2025-01-01', url: 'https://fixture.invalid/ok', title: 'Ok', publisher: 'Fixture' }],
    },
  };
  assert.throws(() => stageIntelligence(actor, reversedJob, new Set(['objectives'])), /not demonstrably grounded/);
});
