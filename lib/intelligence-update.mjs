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
  'shouldnt', 'couldnt', 'unattributed', 'failed', 'fails', 'fail', 'unable',
  'unsuccessful', 'refuted', 'unproven', 'lacked', 'lacking', 'absent',
]);

const SPECULATION_TOKENS = new Set([
  'speculate', 'speculated', 'speculates', 'speculating', 'speculation',
  'rumor', 'rumored', 'rumors', 'hypothesize', 'hypothesized', 'hypothesizing',
  'conjecture', 'unsubstantiated', 'purportedly', 'allegedly', 'unconfirmed',
  'unverified', 'inconclusive', 'tentative',
]);

const HEDGING_TOKENS = new Set([
  'alleged', 'suspected', 'suspect', 'suspects', 'possibly', 'possible',
  'probable', 'probably', 'likely', 'may', 'might', 'could', 'potentially',
  'potential', 'seemingly', 'reportedly', 'unclear', 'unknown', 'uncertain',
  'attempted', 'attempt', 'attempts', 'attempting', 'tried', 'trying',
]);

const TARGETING_PREDICATE_RE = /\b(?:target(?:s|ed|ing)?|compromis(?:e[ds]?|ing)|intrud(?:e[ds]?|ing)|breach(?:ed|es|ing)?|exploit(?:s|ed|ing)?|attack(?:s|ed|ing)?|infiltrat(?:e[ds]?|ing)|victim(?:s|ized)?|operat(?:e[ds]?|ing)\s+against|focus(?:ed|es|ing)\s+on|conducted\s+(?:espionage|operations|campaigns)\s+against|directed\s+against|impacted|hit)\b/g;
const TARGETING_PREDICATE_TEST_RE = /\b(?:target(?:s|ed|ing)?|compromis(?:e[ds]?|ing)|intrud(?:e[ds]?|ing)|breach(?:ed|es|ing)?|exploit(?:s|ed|ing)?|attack(?:s|ed|ing)?|infiltrat(?:e[ds]?|ing)|victim(?:s|ized)?|operat(?:e[ds]?|ing)\s+against|focus(?:ed|es|ing)\s+on|conducted\s+(?:espionage|operations|campaigns)\s+against|directed\s+against|impacted|hit)\b/;
const PASSIVE_TARGETING_RE = /\b(?:was|were|have\s+been|has\s+been|are|is)\s+(?:targeted|compromised|breached|attacked|exploited|infiltrated|impacted|hit)\b/;
const NON_TARGET_CONTEXT_NOUNS = /\b(?:conference|summit|symposium|workshop|forum|webinar|panel|podcast|newsletter|magazine|journal|example|taxonomy|researcher|researchers|analyst|analysts|reporter|reporters|journalist|journalists|advisory|report|reports|blog|standard|standards|regulation|regulations)\b/;
const NON_TARGET_VERBS_OR_PREPS = /\b(?:met|meet|meets|meeting|attended|attend|attending|spoke|speak|speaking|talked|talk|discussed|discuss|mentioned|visited|visit|visiting|joined|hosted|published|released|cited|referenced|studied|reviewed|interested|explored|considered|evaluated|partnered|collaborated|hired|recruited|bought|purchased|acquired|used|using|leveraged|employed|abused|relied|routed|staged|worked|appeared|presented|participated|contacted|emailed|called|interacted|interviewed|wrote|reported|described|noted|analyzed|documented|tracked|identified|discovered|found|saw|seen|had|has|have|was|were|is|are|been|became|remained|stayed|left|went|came|made|took|gave|got|kept|held|ran|sent|received|began|started|stopped|continued|tried|attempted|planned|sought|wanted|via|through|during|at|about|regarding|concerning|alongside|near|beside|among|with|from)\b/;
const SAFE_ADJECTIVAL_MODIFIERS = new Set([
  'based', 'owned', 'backed', 'aligned', 'related', 'regulated', 'affiliated', 'united',
  'allied', 'integrated', 'managed', 'hosted', 'distributed', 'associated', 'selected',
  'designated', 'leading', 'emerging', 'developing', 'operating', 'manufacturing',
  'banking', 'shipping', 'mining', 'consulting', 'engineering', 'broadcasting',
  'computing', 'networking', 'trading', 'retailing', 'publishing',
]);

const ONSET_PREDICATE_RE = /\b(?:first\s+(?:observed|seen|identified|reported\s+active|active|documented\s+operating)|earliest\s+(?:observed|known|recorded|documented)\s+(?:activity|operations|campaigns|intrusions|use)|(?:active|operating|observed|tracked|in\s+operation)\s+since|(?:began|started)\s+(?:operating|operations|targeting|activity|campaigns|intrusions)|(?:emerged|originated)\s+(?:in|on|around|during)|(?:activity\s+)?dates?\s+(?:back\s+)?to)\b/;
const PUBLICATION_PREDICATE_RE = /\b(?:published|released|disclosed|reported|dated|issued|posted|updated|revised|written|authored|announced|described|documented|covered|mentioned|cited)\b/;
const PUBLICATION_NOUN_RE = /\b(?:report|reports|advisory|advisories|article|blog|paper|publication|disclosure|analysis|brief|bulletin|whitepaper|document)\b/;
const CAMPAIGN_EVENT_VERB_RE = /\b(?:abused|targeted|compromised|accessed|intruded|breached|exploited|attacked|infiltrated|deployed|operated|conducted|executed|used|leveraged|employed|launched|began|started|active|observed|occurred|ran|hit|impacted|exfiltrated|stole)\b/;

const TAXONOMY_FRAMING_RE = /\b(?:taxonomy|example|rename[ds]?|reclassif(?:y|ied|ication)|label\s+change|matrix\s+update|framework\s+update|release\s+notes|for\s+illustration|hypothetical|not\s+observed)\b/;
const ATTACK_OBSERVATION_RE = /\b(?:used|uses|using|employ(?:s|ed|ing)?|leverag(?:e[ds]?|ing)|execut(?:e[ds]?|ing)|perform(?:s|ed|ing)?|conduct(?:s|ed|ing)?|deploy(?:s|ed|ing)?|observ(?:e[ds]?|ing)|abus(?:e[ds]?|ing)|utiliz(?:e[ds]?|ing)|rel(?:ies|ied|ying)\s+on|demonstrat(?:e[ds]?|ing)|implement(?:s|ed|ing)?)\b/;

const FOREIGN_TRACKING_CODE_RE = /\b(?:APT\d+|UNC\d+|TA\d{3,4}|FIN\d+|DEV-\d+)\b/gi;
const COMMON_PREFIX_STOPWORDS = new Set(['the', 'a', 'an', 'this', 'that', 'of', 'for', 'by', 'to', 'in', 'on', 'with', 'and', 'or']);
const NON_ACTOR_PROPER_WORDS = new Set([
  'the', 'a', 'an', 'this', 'that', 'of', 'for', 'by', 'to', 'in', 'on', 'with', 'and', 'or',
  'report', 'advisory', 'campaign', 'operation', 'case', 'register', 'section', 'table', 'figure',
  'researchers', 'analysts', 'investigators', 'defenders', 'responders', 'microsoft', 'google',
  'mandiant', 'mitre', 'cisa', 'fbi', 'nsa', 'windows', 'server', 'linux', 'public', 'threat',
  'security', 'united', 'states', 'north', 'america', 'south', 'southeast', 'asia', 'middle',
  'east', 'european', 'union', 'hospital', 'bank', 'network', 'networks', 'telecom', 'energy',
  'healthcare', 'financial', 'services', 'critical', 'infrastructure', 'conference', 'summit',
  'vendor', 'vendors', 'synthetic', 'soho', 'router', 'routers',
]);
const ANAPHORIC_SUBJECT_RE = /^(?:|the\s+group|the\s+actor|the\s+threat\s+actor|this\s+actor|this\s+group|the\s+adversary|the\s+campaign|they|it)$/;
const REPORTING_LEAD_IN_RE = /^(?:(?:the\s+|a\s+|an\s+)?(?:report|advisory|researchers|analysts|cisa|fbi|nsa|microsoft|mandiant|google)\s+(?:reported|stated|noted|observed|found|said|indicated)\s+(?:that\s+)?|in\s+\d{4}(?:-\d{2}(?:-\d{2})?)?,?\s+)/i;

const escapeRe = s => String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

const expandNegativeContractions = text => String(text || '')
  .replace(/\bcan['’]t\b/gi, 'can not')
  .replace(/\bcannot\b/gi, 'can not')
  .replace(/\bwon['’]t\b/gi, 'will not')
  .replace(/\bshan['’]t\b/gi, 'shall not')
  .replace(/\b(did|does|do|was|were|is|are|has|have|had|would|could|should|must|might|need)n['’]t\b/gi, '$1 not');

const makeRefTagRe = refPattern => {
  const body = refPattern.source.replace(/^\^|\$$/g, '');
  return new RegExp(`\\[(${body})\\]`, 'g');
};

const extractRefs = (text, refTagRe) => {
  const re = new RegExp(refTagRe.source, 'g');
  return [...String(text || '').matchAll(re)].map(m => m[1]);
};

const stripRefTags = (text, refTagRe) => {
  const re = new RegExp(refTagRe.source, 'g');
  return String(text || '').replace(re, ' ');
};

const normalizeStrict = (text, refTagRe) => {
  const re = new RegExp(refTagRe.source, 'g');
  return expandNegativeContractions(String(text || '').replace(re, ' '))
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

const hasSpeculation = normText => Boolean(normText && normText.split(/\s+/).some(tok => SPECULATION_TOKENS.has(tok)));
const hasHedging = normText => Boolean(normText && normText.split(/\s+/).some(tok => HEDGING_TOKENS.has(tok)));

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

const splitClausesRaw = (text, refTagRe, splitCoord = false) => {
  const stripped = stripRefTags(text, refTagRe);
  const pattern = splitCoord
    ? /(?:[.!?;:\n]+|,\s*(?:and|or)\s+|\b(?:while|whereas|although|though|however|but|yet|meanwhile|conversely|separately|instead|rather\s+than|except|because|after|before|when|where|which|who|whom|whose|according\s+to|reported\s+by|published\s+by|that)\b)/i
    : /(?:[.!?;:\n]+|\b(?:while|whereas|although|though|however|but|yet|meanwhile|conversely|separately|instead|rather\s+than|except|because|after|before|when|where|which|who|whom|whose|according\s+to|reported\s+by|published\s+by)\b)/i;
  return stripped.split(pattern).map(p => p.trim()).filter(Boolean);
};

const extractKnownActorNames = (actor, finding, refTagRe) => {
  const names = new Set();
  const add = val => {
    const n = normalizeStrict(val, refTagRe);
    if (n) names.add(n);
  };
  if (actor) {
    add(actor.primaryName);
    add(actor.id);
    add(String(actor.id || '').replace(/-/g, ' '));
    for (const al of Array.isArray(actor.aliases) ? actor.aliases : []) add(al?.name || '');
  } else if (typeof finding?.actorScope === 'string' && finding.actorScope.trim()) {
    add(finding.actorScope);
    add(finding.actorScope.replace(/-/g, ' '));
  }
  return names;
};

const containsKnownName = (normText, knownNames) => {
  if (!normText || !knownNames.size) return false;
  const padded = ' ' + normText + ' ';
  for (const name of knownNames) {
    if (padded.includes(' ' + name + ' ')) return true;
  }
  return false;
};

const hasProperForeignActor = (rawSpan, knownNames, refTagRe) => {
  const clean = stripRefTags(rawSpan, refTagRe);
  const trackingMatches = clean.match(FOREIGN_TRACKING_CODE_RE) || [];
  for (const code of trackingMatches) {
    const cNorm = normalizeStrict(code, refTagRe);
    if (cNorm && ![...knownNames].some(n => n === cNorm || (' ' + n + ' ').includes(' ' + cNorm + ' '))) {
      return true;
    }
  }
  const properMatches = clean.match(/\b[A-Z][A-Za-z0-9-]*(?:\s+[A-Z][A-Za-z0-9-]*){1,3}\b/g) || [];
  for (const pm of properMatches) {
    const pmNorm = normalizeStrict(pm, refTagRe);
    if (!pmNorm) continue;
    if (containsKnownName(pmNorm, knownNames)) continue;
    if (/^(?:campaign|operation)\s+[a-z0-9-]+$/i.test(pm.trim())) continue;
    const words = pmNorm.split(/\s+/).filter(Boolean);
    if (words.every(w => NON_ACTOR_PROPER_WORDS.has(w))) continue;
    return true;
  }
  return false;
};

const subjectMatchesActor = (subjectRaw, actor, finding, fullClaimRaw, refTagRe) => {
  const knownNames = extractKnownActorNames(actor, finding, refTagRe);
  if (!knownNames.size) return false;
  let cleaned = String(subjectRaw || '').trim();
  while (REPORTING_LEAD_IN_RE.test(cleaned)) {
    cleaned = cleaned.replace(REPORTING_LEAD_IN_RE, '').trim();
  }
  cleaned = cleaned.replace(/^(?:that|and|or)\s+/i, '').trim();
  if (hasProperForeignActor(cleaned, knownNames, refTagRe)) return false;
  const subjNorm = normalizeStrict(cleaned, refTagRe);
  if (containsKnownName(subjNorm, knownNames)) {
    if (/\bor\b/.test(subjNorm) && ![...knownNames].some(n => n.includes(' or '))) return false;
    return true;
  }
  if (ANAPHORIC_SUBJECT_RE.test(subjNorm)) {
    return !hasProperForeignActor(fullClaimRaw, knownNames, refTagRe);
  }
  return false;
};

const statementGroundedByFinding = (stmtText, finding, refTagRe) => {
  const normStmt = normalizeStrict(stmtText, refTagRe);
  const normClaim = finding.normClaim;
  if (!normStmt || !normClaim) return false;
  if (polaritySignature(normStmt) !== polaritySignature(normClaim)) return false;
  if (hasSpeculation(normClaim)) return false;
  return normStmt === normClaim;
};

const atomicValueGroundedByBindings = (value, boundFindings, refTagRe) => {
  const normVal = normalizeStrict(value, refTagRe);
  if (!normVal) return false;
  return boundFindings.some(f => {
    if (polaritySignature(f.normClaim) !== '[]' || hasSpeculation(f.normClaim) || hasHedging(f.normClaim)) return false;
    return (' ' + f.normClaim + ' ').includes(' ' + normVal + ' ');
  });
};

const targetingValueGroundedByBindings = (value, boundFindings, refTagRe, actor = null) => {
  const normVal = normalizeStrict(value, refTagRe);
  if (!normVal) return false;
  const needle = ' ' + normVal + ' ';
  return boundFindings.some(f => {
    const claimNoRefs = stripRefTags(f.claim, refTagRe);
    const knownNames = extractKnownActorNames(actor, f, refTagRe);
    for (const rawClause of splitClausesRaw(claimNoRefs, refTagRe, false)) {
      const clauseNorm = normalizeStrict(rawClause, refTagRe);
      if (!clauseNorm) continue;
      if (polaritySignature(clauseNorm) !== '[]' || hasSpeculation(clauseNorm) || hasHedging(clauseNorm)) continue;
      const padded = ' ' + clauseNorm + ' ';
      const valIdx = padded.indexOf(needle);
      if (valIdx < 0) continue;
      const afterVal = padded.slice(valIdx + needle.length).trim().split(/\s+/).slice(0, 3).join(' ');
      if (afterVal && NON_TARGET_CONTEXT_NOUNS.test(afterVal)) continue;

      // Active voice: bind to nearest preceding targeting predicate in this clause.
      const actRe = new RegExp(TARGETING_PREDICATE_RE.source, 'g');
      let firstAct = null;
      let nearestAct = null;
      let m;
      while ((m = actRe.exec(clauseNorm)) !== null) {
        if (!firstAct) firstAct = m;
        if (m.index < valIdx) nearestAct = m;
      }
      if (nearestAct) {
        const between = clauseNorm.slice(nearestAct.index + nearestAct[0].length, valIdx).trim();
        const betweenTokens = between.split(/\s+/).filter(Boolean);
        let betweenBad = betweenTokens.length > 12 || NON_TARGET_VERBS_OR_PREPS.test(between);
        if (!betweenBad && /\b(?:and|or)\b/.test(between)) {
          const tail = between.split(/\b(?:and|or)\b/).at(-1).trim().split(/\s+/).filter(Boolean);
          if (tail.some(tok => /(?:ed|ing)$/.test(tok) && !SAFE_ADJECTIVAL_MODIFIERS.has(tok))) {
            betweenBad = true;
          }
        }
        if (!betweenBad) {
          const rawFirstMatch = new RegExp(TARGETING_PREDICATE_TEST_RE.source, 'i').exec(rawClause);
          const subjectRaw = rawFirstMatch ? rawClause.slice(0, rawFirstMatch.index).trim() : '';
          if (subjectMatchesActor(subjectRaw, actor, f, claimNoRefs, refTagRe)) return true;
        }
      }

      // Passive voice: value precedes passive targeting predicate in this clause.
      const mPass = PASSIVE_TARGETING_RE.exec(clauseNorm);
      if (mPass && valIdx < mPass.index) {
        const betweenPass = clauseNorm.slice(valIdx + normVal.length, mPass.index).trim();
        if (betweenPass.split(/\s+/).filter(Boolean).length <= 6 && !NON_TARGET_VERBS_OR_PREPS.test(betweenPass)) {
          const rawPassMatch = new RegExp(PASSIVE_TARGETING_RE.source, 'i').exec(rawClause);
          const afterPassRaw = rawPassMatch ? rawClause.slice(rawPassMatch.index + rawPassMatch[0].length).trim() : '';
          const mBy = /^by\s+(.+)/i.exec(afterPassRaw);
          if (mBy) {
            if (subjectMatchesActor(mBy[1], actor, f, claimNoRefs, refTagRe)) return true;
          } else if (containsKnownName(f.normClaim, knownNames) && !hasProperForeignActor(claimNoRefs, knownNames, refTagRe)) {
            return true;
          }
        }
      }
    }
    return false;
  });
};

const firstObservedGroundedByBindings = (value, boundFindings, refTagRe, actor = null) => {
  const normVal = normalizeStrict(value, refTagRe);
  if (!normVal || !/^(?:19|20)\d{2}(?:\s+\d{2}(?:\s+\d{2})?)?$/.test(normVal)) return false;
  const needle = ' ' + normVal + ' ';
  return boundFindings.some(f => {
    const claimNoRefs = stripRefTags(f.claim, refTagRe);
    for (const rawClause of splitClausesRaw(claimNoRefs, refTagRe, true)) {
      const clauseNorm = normalizeStrict(rawClause, refTagRe);
      if (!clauseNorm) continue;
      if (polaritySignature(clauseNorm) !== '[]' || hasSpeculation(clauseNorm) || hasHedging(clauseNorm)) continue;
      const padded = ' ' + clauseNorm + ' ';
      const valIdx = padded.indexOf(needle);
      if (valIdx < 0) continue;
      const afterVal = padded.slice(valIdx + needle.length).trim().split(/\s+/).slice(0, 3).join(' ');
      if (afterVal && PUBLICATION_NOUN_RE.test(afterVal.split(/\s+/)[0] || '')) continue;
      const mOnset = ONSET_PREDICATE_RE.exec(clauseNorm);
      if (!mOnset || mOnset.index >= valIdx) continue;
      const between = clauseNorm.slice(mOnset.index + mOnset[0].length, valIdx).trim();
      if (between.split(/\s+/).filter(Boolean).length > 8) continue;
      if (PUBLICATION_PREDICATE_RE.test(between) || PUBLICATION_NOUN_RE.test(between)) continue;
      const rawOnset = new RegExp(ONSET_PREDICATE_RE.source, 'i').exec(rawClause);
      const subjectRaw = rawOnset ? rawClause.slice(0, rawOnset.index).trim() : '';
      if (subjectMatchesActor(subjectRaw, actor, f, claimNoRefs, refTagRe)) return true;
    }
    return false;
  });
};

const campaignDateGroundedByBindings = (value, boundFindings, refTagRe) => {
  const normVal = normalizeStrict(value, refTagRe);
  if (!normVal) return false;
  const needle = ' ' + normVal + ' ';
  return boundFindings.some(f => {
    const claimNoRefs = stripRefTags(f.claim, refTagRe);
    for (const rawClause of splitClausesRaw(claimNoRefs, refTagRe, true)) {
      const clauseNorm = normalizeStrict(rawClause, refTagRe);
      if (!clauseNorm) continue;
      if (polaritySignature(clauseNorm) !== '[]' || hasSpeculation(clauseNorm) || hasHedging(clauseNorm)) continue;
      const padded = ' ' + clauseNorm + ' ';
      const valIdx = padded.indexOf(needle);
      if (valIdx < 0) continue;
      const hasPub = PUBLICATION_PREDICATE_RE.test(clauseNorm) || PUBLICATION_NOUN_RE.test(clauseNorm);
      if (hasPub && !CAMPAIGN_EVENT_VERB_RE.test(clauseNorm)) continue;
      if (hasPub) {
        const beforeVal = padded.slice(0, valIdx).trim();
        const afterVal = padded.slice(valIdx + needle.length).trim().split(/\s+/).slice(0, 3).join(' ');
        if (PUBLICATION_NOUN_RE.test(afterVal.split(/\s+/)[0] || '')) continue;
        if (PUBLICATION_PREDICATE_RE.test(beforeVal) && !CAMPAIGN_EVENT_VERB_RE.test(beforeVal.slice(beforeVal.search(PUBLICATION_PREDICATE_RE)))) continue;
      }
      return true;
    }
    return false;
  });
};

const referencesForeignActor = (finding, actor, refTagRe) => {
  if (!actor) return false;
  const primaryNorm = normalizeStrict(actor.primaryName, refTagRe);
  const idNorm = normalizeStrict(String(actor.id || '').replace(/-/g, ' '), refTagRe);
  const padded = ' ' + finding.normClaim + ' ';
  const knownNames = extractKnownActorNames(actor, finding, refTagRe);
  const claimNoRefs = stripRefTags(finding.claim, refTagRe);
  const trackingMatches = claimNoRefs.match(FOREIGN_TRACKING_CODE_RE) || [];
  for (const code of trackingMatches) {
    const cNorm = normalizeStrict(code, refTagRe);
    if (cNorm && !knownNames.has(cNorm)) {
      const matchedAlias = [...knownNames].some(n => (' ' + n + ' ').includes(' ' + cNorm + ' '));
      if (!matchedAlias) return true;
    }
  }
  // Check every clause containing an active targeting or attack predicate for a foreign actor subject.
  for (const rawClause of splitClausesRaw(claimNoRefs, refTagRe, false)) {
    const mOp = new RegExp(`(?:${TARGETING_PREDICATE_TEST_RE.source}|${ATTACK_OBSERVATION_RE.source})`, 'i').exec(rawClause);
    if (mOp) {
      const subjectRaw = rawClause.slice(0, mOp.index).trim();
      const subjNorm = normalizeStrict(subjectRaw, refTagRe);
      if (subjNorm && !ANAPHORIC_SUBJECT_RE.test(subjNorm) && !/^(?:campaign|operation)\s+[a-z0-9-]+/i.test(subjectRaw)) {
        if (!subjectMatchesActor(subjectRaw, actor, finding, claimNoRefs, refTagRe)) {
          if (hasProperForeignActor(subjectRaw, knownNames, refTagRe)) return true;
        }
      }
    }
    const mPass = new RegExp(PASSIVE_TARGETING_RE.source, 'i').exec(rawClause);
    if (mPass) {
      const mBy = /^by\s+(.+)/i.exec(rawClause.slice(mPass.index + mPass[0].length).trim());
      if (mBy && hasProperForeignActor(mBy[1], knownNames, refTagRe)) return true;
    }
  }
  const mentionsTarget = (primaryNorm && padded.includes(' ' + primaryNorm + ' ')) ||
    (idNorm && padded.includes(' ' + idNorm + ' '));
  if (primaryNorm) {
    const pWords = primaryNorm.split(/\s+/).filter(Boolean);
    if (pWords.length >= 2) {
      const firstRe = new RegExp(`\\b${escapeRe(pWords[0])}\\s+([a-z0-9]+)\\b`, 'g');
      let mFirst;
      while ((mFirst = firstRe.exec(finding.normClaim)) !== null) {
        if (mFirst[1] !== pWords[1]) {
          const pair = `${pWords[0]} ${mFirst[1]}`;
          if (![...knownNames].some(n => n === pair || (' ' + n + ' ').includes(' ' + pair + ' ')) && !mentionsTarget) {
            return true;
          }
          if (![...knownNames].some(n => n === pair || (' ' + n + ' ').includes(' ' + pair + ' ')) && mentionsTarget && !NON_ACTOR_PROPER_WORDS.has(mFirst[1])) {
            return true;
          }
        }
      }
      if (!mentionsTarget) {
        const lastRe = new RegExp(`\\b([a-z0-9]+)\\s+${escapeRe(pWords.at(-1))}\\b`);
        const mLast = lastRe.exec(finding.normClaim);
        if (mLast && mLast[1] !== pWords[0] && !COMMON_PREFIX_STOPWORDS.has(mLast[1])) return true;
      }
    }
  }
  return false;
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
  const provenancedRefs = new Set();
  for (const s of draft.sources) {
    if (!s || typeof s !== 'object' || typeof s.ref !== 'string' || !refPattern.test(s.ref) || sourceRefs.has(s.ref)) {
      throw new Error('A research citation could not be matched to a unique valid source. No draft was applied.');
    }
    sourceRefs.add(s.ref);
    if (typeof s.date === 'string' && s.date.trim()) datedRefs.add(s.ref);
    if ((typeof s.locator === 'string' && s.locator.trim()) || (typeof s.excerpt === 'string' && s.excerpt.trim())) {
      provenancedRefs.add(s.ref);
    }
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
    const findingHasProvenance = Boolean(
      (typeof finding.locator === 'string' && finding.locator.trim()) ||
      (typeof finding.excerpt === 'string' && finding.excerpt.trim())
    );
    return {
      ...finding,
      normClaim: normalizeStrict(finding.claim, refTagRe),
      normGap: normalizeStrict(finding.gap || '', refTagRe),
      refs: fRefs,
      datedRefs: new Set(fRefs.filter(r => datedRefs.has(r))),
      hasSpecificProvenance: findingHasProvenance,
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
    // Every finding bound to a non-null proposed section requires explicit actorScope,
    // matching target actor (no foreign actor substitution), and a specific locator or excerpt.
    for (const f of sectionEligible) {
      if (typeof f.actorScope !== 'string' || !f.actorScope.trim()) {
        throw new Error('Every actor-reporting finding bound to a proposed section requires an explicit actorScope.');
      }
      if (actor) {
        const scope = f.actorScope.trim().toLowerCase();
        if (scope !== String(actor.id || '').toLowerCase() && scope !== String(actor.primaryName || '').toLowerCase()) {
          throw new Error('A finding actorScope does not match this actor profile.');
        }
        if (referencesForeignActor(f, actor, refTagRe)) {
          throw new Error('A bound finding appears to reference a different threat actor than this profile.');
        }
      }
      if (f.refs.some(r => !provenancedRefs.has(r) && !f.hasSpecificProvenance)) {
        throw new Error('Every source or finding supporting a proposed section requires a specific locator or excerpt.');
      }
    }

    const boundDatedRefs = new Set(sectionEligible.flatMap(f => [...f.datedRefs]));
    const cited = extractRefs(JSON.stringify(section), refTagRe);
    if (!cited.some(ref => datedRefs.has(ref))) {
      throw new Error('A proposed profile section requires a dated source.');
    }
    if (cited.some(ref => !boundDatedRefs.has(ref))) {
      throw new Error('Taxonomy and unresolved findings must stay in review notes.');
    }
    if (cited.some(ref => !provenancedRefs.has(ref) && !sectionEligible.some(f => f.datedRefs.has(ref) && f.hasSpecificProvenance))) {
      throw new Error('Every source or finding supporting a proposed section requires a specific locator or excerpt.');
    }

    if (key === 'objectives') {
      for (const stmt of splitSentences(section, extractRefs(section, refTagRe), refTagRe)) {
        assertSentenceGrounded(stmt, sectionEligible, boundDatedRefs);
      }
    } else if (key === 'identification') {
      for (const stmt of splitSentences(section.summary, extractRefs(section.summary, refTagRe), refTagRe)) {
        assertSentenceGrounded(stmt, sectionEligible, boundDatedRefs);
      }
      if (section.firstObserved?.trim() && !firstObservedGroundedByBindings(section.firstObserved, sectionEligible, refTagRe, actor)) {
        throw new Error('Proposed identification.firstObserved requires an explicit event onset / first-observed temporal role for this actor (publication or detection dates cannot establish firstObserved).');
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
        if (!targetingValueGroundedByBindings(v, sectionEligible, refTagRe, actor)) {
          throw new Error('A proposed targeting entry is not grounded in an established targeting relationship for this actor.');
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
        const techIdNorm = normalizeStrict(tech.id, refTagRe);
        const techNameNorm = normalizeStrict(tech.name, refTagRe);
        const tacticsNorm = (Array.isArray(tech.tactics) ? tech.tactics : []).map(tc => normalizeStrict(tc, refTagRe)).filter(Boolean);
        const observed = refBound.some(f => {
          if (polaritySignature(f.normClaim) !== '[]' || hasSpeculation(f.normClaim) || hasHedging(f.normClaim)) return false;
          if (TAXONOMY_FRAMING_RE.test(f.normClaim)) return false;
          if (!ATTACK_OBSERVATION_RE.test(f.normClaim)) return false;
          const padded = ' ' + f.normClaim + ' ';
          if (!techIdNorm || !padded.includes(' ' + techIdNorm + ' ')) return false;
          if (!techNameNorm || !padded.includes(' ' + techNameNorm + ' ')) return false;
          if (!statementGroundedByFinding(tech.source, f, refTagRe)) return false;
          if (tacticsNorm.some(tc => !padded.includes(' ' + tc + ' '))) return false;
          return true;
        });
        if (!observed) {
          throw new Error('A proposed ATT&CK entry requires an observed actor-reporting finding supporting the technique ID, name, source statement, and tactics (taxonomy examples are not eligible).');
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
        if (c.date?.trim() && !campaignDateGroundedByBindings(c.date, cBound, refTagRe)) {
          throw new Error('A proposed campaign date is not grounded in an event-dated actor-reporting finding (publication dates cannot establish campaign dates).');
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
