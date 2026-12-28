import { mergeCampaignsWithHistory } from './campaign-records.mjs';

export const MONITOR_ACTIONS = 'https://github.com/unclet67/Cyber-Threat-Encyclopedia/actions/workflows/weekly-monitoring.yml';
export const CITATION_REF_RE = /^R-(?:[0-9a-f]{8}|[0-9a-f]{32})-\d+$/;

export const intelligenceSources = [
  ['Microsoft Threat Intelligence', 'https://www.microsoft.com/en-us/security/blog/topic/threat-intelligence/'],
  ['MITRE ATT&CK', 'https://attack.mitre.org/resources/versions/'],
  ['CISA', 'https://www.cisa.gov/news-events/cybersecurity-advisories'],
  ['FBI', 'https://www.fbi.gov/investigate/cyber'],
  ['NSA', 'https://www.nsa.gov/Cybersecurity/Cybersecurity-Advisories-Guidance/'],
  ['Google Threat Intelligence', 'https://cloud.google.com/blog/topics/threat-intelligence'],
];

export function monitorReview(report, actorId) {
  if (!report || report.profileUpdatesApplied !== false || report.paidAPICalls !== 0 ||
      !Array.isArray(report.candidates) || !Array.isArray(report.actorsMonitored)) {
    throw new Error('Choose review-candidates.json from a weekly monitoring artifact.');
  }
  const reporting = [], taxonomy = [];
  for (const item of report.candidates) {
    if (!item || item.profileUpdatesApplied !== false || typeof item.title !== 'string') continue;
    let url;
    try { url = new URL(item.url); } catch { continue; }
    if (!['https:', 'http:'].includes(url.protocol) || url.username || url.password) continue;
    const candidate = { ...item, url: url.href };
    if (item.category === 'taxonomy') taxonomy.push(candidate);
    if (item.category === 'actor-reporting' && Array.isArray(item.actorIds) && item.actorIds.includes(actorId)) reporting.push(candidate);
  }
  return { reporting, taxonomy, monitored: report.actorsMonitored.includes(actorId), generatedAt: report.generatedAt,
    successfulFeeds: report.successfulFeeds, feedCount: report.feedCount, partial: report.coverage === 'partial',
    feedErrors: Array.isArray(report.feedErrors) ? report.feedErrors.filter(row => typeof row?.feed === 'string') : [] };
}

function sameValue(a, b) {
  if (a === b) return true;
  if (!a || !b || typeof a !== 'object' || typeof b !== 'object' || Array.isArray(a) !== Array.isArray(b)) return false;
  const keys = Object.keys(a);
  return keys.length === Object.keys(b).length && keys.every(key => Object.hasOwn(b, key) && sameValue(a[key], b[key]));
}

export function findCitationConflicts(actor, draft) {
  const conflicts = [];
  const draftSources = Array.isArray(draft?.sources) ? draft.sources : [];
  const actorSources = Array.isArray(actor?.sources) ? actor.sources : [];
  const seenDraft = new Map();
  for (const source of draftSources) {
    const ref = typeof source?.ref === 'string' ? source.ref.trim() : '';
    if (!ref) continue;
    if (seenDraft.has(ref)) {
      conflicts.push({ ref, existingUrl: seenDraft.get(ref)?.url || '', proposedUrl: source?.url || '', reason: 'duplicate ref in draft' });
      continue;
    }
    seenDraft.set(ref, source);
    const savedMatches = actorSources.filter(row => row && typeof row.ref === 'string' && row.ref.trim() === ref);
    if (savedMatches.length > 1) {
      conflicts.push({ ref, existingUrl: savedMatches[0]?.url || '', proposedUrl: source?.url || '', reason: 'ambiguous existing ref' });
    } else if (savedMatches.length === 1 && !sameValue(savedMatches[0], source)) {
      conflicts.push({ ref, existingUrl: savedMatches[0]?.url || '', proposedUrl: source?.url || '', reason: 'conflicts with existing source' });
    }
  }
  return conflicts;
}

const POLARITY_TOKENS = new Set([
  'not', 'never', 'no', 'none', 'neither', 'nor', 'without', 'unlikely', 'unconfirmed',
  'unverified', 'disputed', 'denied', 'denies', 'deny', 'false', 'cannot', 'cant',
  'didnt', 'doesnt', 'dont', 'hasnt', 'havent', 'wasnt', 'werent', 'wont', 'wouldnt',
  'shouldnt', 'couldnt', 'unattributed', 'failed',
]);

const makeRefTagRe = refPattern => {
  const body = refPattern.source.replace(/^\^|\$$/g, '');
  return new RegExp(`\\[(${body})\\]`, 'g');
};

const extractRefs = (text, refTagRe) => {
  const re = new RegExp(refTagRe.source, 'g');
  return [...String(text || '').matchAll(re)].map(m => m[1]);
};

const normalizeStrict = (text, refTagRe) => {
  const re = new RegExp(refTagRe.source, 'g');
  return String(text || '')
    .replace(re, ' ')
    .replace(/['’]/g, '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, ' ')
    .trim();
};

const polaritySignature = normText => {
  if (!normText) return '[]';
  const hits = [...new Set(normText.split(/\s+/).filter(tok => POLARITY_TOKENS.has(tok)))].sort();
  return JSON.stringify(hits);
};

const splitSentences = (text, fallbackRefs = [], refTagRe) => {
  const raw = String(text || '').trim();
  if (!raw) return [];
  const parts = raw.split(/(?<=[.!?])\s+|\n+/).map(p => p.trim()).filter(Boolean);
  return parts.map(part => {
    const ownRefs = extractRefs(part, refTagRe);
    return {
      text: part,
      refs: ownRefs.length ? [...new Set(ownRefs)] : [...new Set(fallbackRefs)],
    };
  });
};

const statementGroundedByFinding = (stmtText, finding, refTagRe) => {
  const normStmt = normalizeStrict(stmtText, refTagRe);
  const normClaim = finding.normClaim;
  if (!normStmt || !normClaim) return false;
  if (polaritySignature(normStmt) !== polaritySignature(normClaim)) return false;
  if (normStmt === normClaim) return true;
  const stmtWords = normStmt.split(/\s+/);
  const claimWords = normClaim.split(/\s+/);
  return (' ' + normClaim + ' ').includes(' ' + normStmt + ' ') &&
    stmtWords.length >= Math.ceil(claimWords.length * 0.6) &&
    (normClaim.startsWith(normStmt) || normClaim.endsWith(normStmt));
};

const atomicValueGroundedByBindings = (value, boundFindings, refTagRe) => {
  const normVal = normalizeStrict(value, refTagRe);
  if (!normVal) return false;
  return boundFindings.some(f => {
    if (polaritySignature(f.normClaim) !== '[]') return false;
    return (' ' + f.normClaim + ' ').includes(' ' + normVal + ' ');
  });
};

// Shared deterministic claim-level grounding validator enforced at parse, review, and stage/apply boundaries.
export function validateResearchGrounding(draft, options = {}) {
  const refPattern = options.refPattern || /^R\d+$/;
  const refTagRe = makeRefTagRe(refPattern);
  const actor = options.actor || null;
  const sectionsObj = draft?.sections && typeof draft.sections === 'object' ? draft.sections : {};
  const sectionsToCheck = options.sectionsToCheck
    ? [...options.sectionsToCheck]
    : Object.keys(sectionsObj).filter(k => sectionsObj[k] != null);

  if (!Array.isArray(draft?.sources) || !draft.sources.length) {
    throw new Error('Research returned an incomplete draft or no sources. Nothing was applied.');
  }
  const sourceRefs = new Set();
  const datedRefs = new Set();
  for (const s of draft.sources) {
    if (!s || typeof s !== 'object' || typeof s.ref !== 'string' || !refPattern.test(s.ref) || sourceRefs.has(s.ref)) {
      throw new Error('A research citation could not be matched to a unique valid source. No draft was applied.');
    }
    sourceRefs.add(s.ref);
    if (typeof s.date === 'string' && s.date.trim()) datedRefs.add(s.ref);
  }

  if (!Array.isArray(draft?.findings) || !Array.isArray(draft?.sectionBindings)) {
    throw new Error('Research draft requires typed findings and sectionBindings. Taxonomy and unresolved findings must stay in review notes.');
  }

  const seenFindingIds = new Set();
  const annotatedFindings = draft.findings.map(finding => {
    if (!finding || typeof finding !== 'object' || typeof finding.id !== 'string' || !/^F\d+$/.test(finding.id) || seenFindingIds.has(finding.id)) {
      throw new Error('Research findings require unique F# identifiers.');
    }
    if (!['actor-reporting', 'taxonomy', 'uncertain'].includes(finding.category)) {
      throw new Error('Research finding has an invalid category.');
    }
    seenFindingIds.add(finding.id);
    if (actor && typeof finding.actorScope === 'string' && finding.actorScope.trim()) {
      const scope = finding.actorScope.trim().toLowerCase();
      if (scope !== String(actor.id || '').toLowerCase() && scope !== String(actor.primaryName || '').toLowerCase()) {
        throw new Error('A finding actorScope does not match this actor profile.');
      }
    }
    const fRefs = [...new Set(extractRefs(finding.claim, refTagRe))];
    if (!fRefs.length || fRefs.some(r => !sourceRefs.has(r))) {
      throw new Error('A review finding lacks valid research citations.');
    }
    return {
      ...finding,
      normClaim: normalizeStrict(finding.claim, refTagRe),
      normGap: normalizeStrict(finding.gap || '', refTagRe),
      refs: fRefs,
      datedRefs: new Set(fRefs.filter(r => datedRefs.has(r))),
    };
  });

  const eligibleFindings = annotatedFindings.filter(f => f.category === 'actor-reporting' && f.datedRefs.size > 0);
  const ineligibleFindings = annotatedFindings.filter(f => f.category !== 'actor-reporting');
  const eligibleById = new Map(eligibleFindings.map(f => [f.id, f]));

  const bindingsBySection = new Map();
  for (const binding of draft.sectionBindings) {
    if (!binding || typeof binding !== 'object' || typeof binding.section !== 'string' || !Array.isArray(binding.findingIds)) {
      throw new Error('Invalid sectionBindings entry in research draft.');
    }
    if (bindingsBySection.has(binding.section)) {
      throw new Error('Duplicate section binding in research draft.');
    }
    const bound = [];
    for (const fid of binding.findingIds) {
      if (!eligibleById.has(fid)) {
        throw new Error('Taxonomy and unresolved findings must stay in review notes.');
      }
      bound.push(eligibleById.get(fid));
    }
    bindingsBySection.set(binding.section, bound);
  }

  const assertNoIneligibleMatch = (text) => {
    const normStmt = normalizeStrict(text, refTagRe);
    if (!normStmt) return;
    for (const f of ineligibleFindings) {
      if (!f.normClaim) continue;
      if (normStmt === f.normClaim || (normStmt.length >= 12 && (' ' + f.normClaim + ' ').includes(' ' + normStmt + ' '))) {
        throw new Error('Taxonomy and unresolved findings must stay in review notes.');
      }
    }
  };

  const assertSentenceGrounded = (stmt, sectionEligible, boundDatedRefs) => {
    assertNoIneligibleMatch(stmt.text);
    if (!stmt.refs.length || stmt.refs.some(r => !boundDatedRefs.has(r))) {
      throw new Error('Taxonomy and unresolved findings must stay in review notes.');
    }
    for (const ref of stmt.refs) {
      const candidates = sectionEligible.filter(f => f.datedRefs.has(ref));
      if (!candidates.some(f => statementGroundedByFinding(stmt.text, f, refTagRe))) {
        throw new Error('A proposed section is not demonstrably grounded in eligible actor-reporting findings. Taxonomy and unresolved findings must stay in review notes.');
      }
    }
  };

  for (const key of sectionsToCheck) {
    const section = sectionsObj[key];
    if (section === null || section === undefined) continue;
    const sectionEligible = bindingsBySection.get(key) || [];
    if (!sectionEligible.length) {
      throw new Error('Taxonomy and unresolved findings must stay in review notes.');
    }
    const boundDatedRefs = new Set(sectionEligible.flatMap(f => [...f.datedRefs]));
    const cited = extractRefs(JSON.stringify(section), refTagRe);
    if (!cited.some(ref => datedRefs.has(ref))) {
      throw new Error('A proposed profile section requires a dated source.');
    }
    if (cited.some(ref => !boundDatedRefs.has(ref))) {
      throw new Error('Taxonomy and unresolved findings must stay in review notes.');
    }

    if (key === 'objectives') {
      for (const stmt of splitSentences(section, extractRefs(section, refTagRe), refTagRe)) {
        assertSentenceGrounded(stmt, sectionEligible, boundDatedRefs);
      }
    } else if (key === 'identification') {
      for (const stmt of splitSentences(section.summary, extractRefs(section.summary, refTagRe), refTagRe)) {
        assertSentenceGrounded(stmt, sectionEligible, boundDatedRefs);
      }
      if (section.firstObserved?.trim() && !atomicValueGroundedByBindings(section.firstObserved, sectionEligible, refTagRe)) {
        throw new Error('Proposed identification.firstObserved is not grounded in bound actor-reporting findings.');
      }
      if (section.notes?.trim()) {
        for (const stmt of splitSentences(section.notes, extractRefs(section.notes, refTagRe), refTagRe)) {
          assertSentenceGrounded(stmt, sectionEligible, boundDatedRefs);
        }
      }
    } else if (key === 'attribution') {
      for (const k of ['sponsor', 'confidence', 'basis']) {
        if (!section[k]?.trim()) continue;
        for (const stmt of splitSentences(section[k], extractRefs(section[k], refTagRe), refTagRe)) {
          assertSentenceGrounded(stmt, sectionEligible, boundDatedRefs);
        }
      }
    } else if (key === 'targeting') {
      for (const v of [...(section.sectors || []), ...(section.regions || [])]) {
        if (!String(v || '').trim()) continue;
        assertNoIneligibleMatch(v);
        if (!atomicValueGroundedByBindings(v, sectionEligible, refTagRe)) {
          throw new Error('A proposed targeting entry is not grounded in bound actor-reporting findings.');
        }
      }
      if (section.notes?.trim()) {
        for (const stmt of splitSentences(section.notes, extractRefs(section.notes, refTagRe), refTagRe)) {
          assertSentenceGrounded(stmt, sectionEligible, boundDatedRefs);
        }
      }
    } else if (key === 'capabilities') {
      if (section.summary?.trim()) {
        for (const stmt of splitSentences(section.summary, extractRefs(section.summary, refTagRe), refTagRe)) {
          assertSentenceGrounded(stmt, sectionEligible, boundDatedRefs);
        }
      }
      for (const sw of section.software || []) {
        if (sw.name?.trim() && !atomicValueGroundedByBindings(sw.name, sectionEligible, refTagRe)) {
          throw new Error('A proposed software name is not grounded in bound actor-reporting findings.');
        }
        if (sw.id?.trim() && !atomicValueGroundedByBindings(sw.id, sectionEligible, refTagRe)) {
          throw new Error('A proposed software ID is not grounded in bound actor-reporting findings.');
        }
      }
    } else if (key === 'attack') {
      for (const tech of section || []) {
        const sRefs = extractRefs(tech.source, refTagRe);
        if (!sRefs.length || sRefs.some(r => !boundDatedRefs.has(r))) {
          throw new Error('Taxonomy and unresolved findings must stay in review notes.');
        }
        const refBound = sectionEligible.filter(f => sRefs.some(r => f.datedRefs.has(r)));
        if (!atomicValueGroundedByBindings(tech.id, refBound, refTagRe) || !atomicValueGroundedByBindings(tech.name, refBound, refTagRe)) {
          throw new Error('A proposed ATT&CK entry is not grounded in bound actor-reporting findings.');
        }
      }
    } else if (key === 'campaigns') {
      for (const c of section || []) {
        const cRefs = [...new Set([...c.sources.map(r => r.replace(/^\[|\]$/g, '')), ...extractRefs(c.summary, refTagRe)])];
        if (!cRefs.length || cRefs.some(r => !boundDatedRefs.has(r))) {
          throw new Error('Taxonomy and unresolved findings must stay in review notes.');
        }
        const cBound = sectionEligible.filter(f => cRefs.some(r => f.datedRefs.has(r)));
        for (const stmt of splitSentences(c.summary, cRefs, refTagRe)) {
          assertSentenceGrounded(stmt, cBound, boundDatedRefs);
        }
        if (c.name?.trim() && !atomicValueGroundedByBindings(c.name, cBound, refTagRe)) {
          throw new Error('A proposed campaign name is not grounded in bound actor-reporting findings.');
        }
        if (c.date?.trim() && !atomicValueGroundedByBindings(c.date, cBound, refTagRe)) {
          throw new Error('A proposed campaign date is not grounded in bound actor-reporting findings.');
        }
      }
    } else if (key === 'diamond') {
      for (const v of Object.values(section || {})) {
        if (typeof v !== 'string' || !v.trim()) continue;
        for (const stmt of splitSentences(v, extractRefs(v, refTagRe), refTagRe)) {
          assertSentenceGrounded(stmt, sectionEligible, boundDatedRefs);
        }
      }
    } else if (key === 'gaps') {
      for (const g of section || []) {
        if (typeof g !== 'string' || !g.trim()) continue;
        assertNoIneligibleMatch(g);
        const normG = normalizeStrict(g, refTagRe);
        const matchedGap = sectionEligible.some(f => f.normGap && f.normGap === normG);
        if (!matchedGap) {
          for (const stmt of splitSentences(g, extractRefs(g, refTagRe), refTagRe)) {
            assertSentenceGrounded(stmt, sectionEligible, boundDatedRefs);
          }
        }
      }
    } else if (key === 'implications') {
      for (const v of Object.values(section || {})) {
        if (typeof v !== 'string' || !v.trim()) continue;
        if (!/analyst\s+(assessment|inference)/i.test(v)) {
          throw new Error('Proposed operational implications must be explicitly labeled as analyst assessment or inference.');
        }
        for (const stmt of splitSentences(v, extractRefs(v, refTagRe), refTagRe)) {
          assertSentenceGrounded(stmt, sectionEligible, boundDatedRefs);
        }
      }
    }
  }
  return { eligibleFindings, ineligibleFindings, bindingsBySection };
}

const updateSections = ['identification', 'attribution', 'objectives', 'targeting', 'capabilities', 'attack',
  'campaigns', 'diamond', 'gaps', 'implications'];

export function intelligenceChanges(actor, draft) {
  return updateSections.filter(key => draft.sections[key] != null && !sameValue(actor[key], draft.sections[key]));
}

export function stageIntelligence(actor, job, selected) {
  if (!actor || actor.id !== job.actorId || actor._revision !== job.baseRevision) throw new Error('This profile changed after research started. Reload the profile before reviewing a fresh draft.');
  const available = intelligenceChanges(actor, job.draft);
  if (!selected.size || [...selected].some(key => !available.includes(key))) throw new Error('Select at least one changed section from this draft.');
  if (!Array.isArray(job.draft.findings) || !Array.isArray(job.draft.sectionBindings)) {
    throw new Error('This earlier draft needs a fresh review with classified findings and typed sectionBindings.');
  }
  const conflicts = findCitationConflicts(actor, job.draft);
  if (conflicts.length) throw new Error('A citation conflicts with an existing source. Review a fresh draft.');
  validateResearchGrounding(job.draft, {
    actor,
    sectionsToCheck: [...selected],
    refPattern: CITATION_REF_RE,
  });

  const edited = structuredClone(actor);
  const selectedContent = JSON.stringify([...selected].map(key => job.draft.sections[key]));
  for (const source of job.draft.sources) {
    if (!selectedContent.includes(JSON.stringify(source.ref)) && !selectedContent.includes('[' + source.ref + ']')) continue;
    const saved = edited.sources.find(row => row.ref === source.ref);
    if (saved && !sameValue(saved, source)) throw new Error('A citation conflicts with an existing source. Review a fresh draft.');
    if (!saved) edited.sources.push(structuredClone(source));
  }
  for (const key of selected) {
    const proposed = structuredClone(job.draft.sections[key]);
    if (key === 'campaigns') {
      const merged = mergeCampaignsWithHistory(
        actor.campaigns || [],
        proposed.map(c => ({ ...c, isNew: true })),
        {
          actorId: actor.id,
          previousSources: actor.sources || [],
          nextSources: edited.sources,
          existingHistory: actor.campaignHistory || [],
        }
      );
      edited.campaigns = merged.campaigns;
      if (merged.campaignHistory?.length) edited.campaignHistory = merged.campaignHistory;
    } else {
      edited[key] = proposed;
    }
  }
  return edited;
}
