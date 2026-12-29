// Curated, explicitly reviewed campaign evidence only. An excerpt is recorded evidence, not independent source verification.
import {
  computeCampaignContextVersion,
  computeCampaignEvidenceVersion,
  isCampaignScopedEvidence,
  isValidEvidenceDate,
  isValidEvidenceReview,
  isValidSourceForEvidence,
  validateCampaignEvidenceItem,
} from './campaign-records.mjs';

export const diamondElements = ['adversary', 'capability', 'infrastructure', 'victim'];
export const validEvidenceDate = isValidEvidenceDate;
export const safeSource = isValidSourceForEvidence;

export function createCampaignAssessmentDraft(actor, campaignName) {
  if (!actor?.id) throw new Error('Actor profile required');
  const matches = (actor.campaigns || []).filter(c => c.name === campaignName);
  if (matches.length !== 1) throw new Error('Select one uniquely identified campaign');
  const campaign = matches[0];
  const refs = new Set(campaign.sources || []);
  const sources = (actor.sources || []).filter(s => safeSource(s) && refs.has(s.ref));
  const unique = new Map(sources.filter(s => sources.filter(x => x.ref === s.ref).length === 1).map(s => [s.ref, s]));

  const contextVersion = computeCampaignContextVersion(actor.id, campaign, actor.sources || []);
  const evidenceVersion = computeCampaignEvidenceVersion(campaign.evidence || []);
  const rawEvidence = Array.isArray(campaign.evidence) ? campaign.evidence : [];
  const reviewedCurrent = isValidEvidenceReview(actor, campaign);
  const lifecycleStatus = !rawEvidence.length
    ? 'absent'
    : reviewedCurrent
      ? 'current'
      : (campaign.evidenceStatus === 'stale' || campaign.evidenceStatus === 'current')
        ? 'stale'
        : campaign.evidenceStatus === 'rejected'
          ? 'rejected'
          : 'pending';

  const unknownRationale = {
    absent: 'Actor-level fields are not campaign evidence.',
    pending: 'Recorded evidence is pending explicit analyst review against the current saved campaign version.',
    stale: 'Recorded evidence is stale after a campaign/source context change and must be revalidated before use.',
    rejected: 'Recorded evidence was rejected or disputed during analyst review.',
  }[lifecycleStatus];

  const unknownGap = {
    absent: 'Obtain a dated original source and campaign-linked excerpt.',
    pending: 'Review and explicitly approve all campaign evidence items for this saved campaign version.',
    stale: 'Revalidate all remaining evidence items against the updated campaign context and cited sources.',
    rejected: 'Replace or resolve disputed evidence and submit for fresh analyst review.',
  }[lifecycleStatus];

  const withheldReasons = [];
  const diamond = Object.fromEntries(diamondElements.map(element => {
    const elementItems = rawEvidence.filter(e => e?.element === element);
    const elementFailures = [];
    const claims = reviewedCurrent
      ? elementItems
          .filter(e => {
            const check = validateCampaignEvidenceItem(actor, campaign, e, unique.get(e?.sourceRef));
            if (!check.ok) {
              elementFailures.push(check.reason);
              withheldReasons.push(`${element}: ${check.reason}`);
              return false;
            }
            return isCampaignScopedEvidence(actor, campaign, e, unique.get(e.sourceRef));
          })
          .map(e => {
            const src = unique.get(e.sourceRef);
            return {
              text: e.text,
              classification: 'sourced_fact',
              claimType: e.claimType || 'source_reported_fact',
              review_status: 'current',
              reviewed_by: campaign.evidenceReview.reviewer,
              reviewed_at: campaign.evidenceReview.reviewedAt,
              confidence: 'Not independently assessed',
              confidence_rationale: 'Structurally linked, explicitly analyst-reviewed source-reported evidence; not independently verified truth.',
              source_ids: [e.sourceRef],
              source_title: src.title,
              source_publisher: src.publisher || '',
              source_url: src.url,
              source_date: src.date,
              evidence_excerpt: e.excerpt,
              gaps: [],
            };
          })
      : [];
    if (!claims.length) {
      const hasUnusableForElement = elementItems.length > 0;
      if (!reviewedCurrent && hasUnusableForElement) {
        for (const e of elementItems) {
          const check = validateCampaignEvidenceItem(actor, campaign, e, unique.get(e?.sourceRef));
          if (!check.ok) {
            elementFailures.push(check.reason);
            withheldReasons.push(`${element}: ${check.reason}`);
          }
        }
      }
      const uniqueFailures = [...new Set(elementFailures)];
      const rationale = !hasUnusableForElement
        ? 'Actor-level fields are not campaign evidence.'
        : uniqueFailures.length
          ? `${unknownRationale} Withheld as unknown: ${uniqueFailures.join(' ')}`
          : unknownRationale;
      const gapText = !hasUnusableForElement
        ? 'Obtain a dated original source and campaign-linked excerpt.'
        : uniqueFailures.length
          ? `Withheld as unknown: ${uniqueFailures.join(' ')}`
          : unknownGap;
      claims.push({
        text: hasUnusableForElement
          ? `Research Required — campaign evidence is ${lifecycleStatus}`
          : 'Research Required — no validated campaign-specific evidence',
        classification: 'unknown',
        review_status: hasUnusableForElement ? lifecycleStatus : 'absent',
        confidence: 'Not assessed',
        confidence_rationale: rationale,
        source_ids: [],
        source_date: null,
        evidence_excerpt: '',
        gaps: [gapText],
      });
    }
    return [element, { claims }];
  }));

  const gaps = diamondElements
    .filter(k => diamond[k].claims[0].classification === 'unknown')
    .map(k => 'Confirm campaign-specific ' + k + ' using original reporting.');
  for (const ref of refs) if (!unique.has(ref)) gaps.push('Validate campaign source ' + ref + ' before citing it.');
  if (rawEvidence.length && !reviewedCurrent) {
    gaps.push(`Campaign evidence lifecycle status is "${lifecycleStatus}": ${unknownGap}`);
  }
  for (const reason of [...new Set(withheldReasons)]) {
    gaps.push(`Withheld as unknown: ${reason}`);
  }
  const cited = [...String(campaign.summary || '').matchAll(/\[([^\]]+)\]/g)].map(m => m[1]);
  return {
    actorId: actor.id,
    actorName: actor.primaryName,
    campaign: campaign.name,
    campaignId: campaign.campaignId || null,
    generatedAt: new Date().toISOString(),
    status: 'draft',
    requiresAnalystReview: true,
    publishable: false,
    evidenceLifecycle: {
      status: lifecycleStatus,
      contextVersion,
      evidenceVersion,
      review: campaign.evidenceReview || null,
    },
    diamond,
    campaignSummary: (cited.length ? cited.every(r => unique.has(r)) : refs.size > 0 && [...refs].every(r => unique.has(r)))
      ? campaign.summary + ' ' + [...unique.keys()].filter(r => !cited.includes(r)).map(r => '[' + r + ']').join(' ')
      : 'Research Required — campaign summary lacks validated dated citations.',
    sources: [...unique.values()],
    gaps,
    analyticJudgments: [],
    jipoe: {
      operational_implications: [{
        classification: 'analytic_inference',
        text: 'Assess whether the documented campaign could affect mission dependencies; this draft does not establish access to your environment.',
        confidence_rationale: 'Planning prompt, not a finding about friendly exposure.',
      }],
      pirs: ['Could this documented campaign affect mission-critical dependencies during the planning period?'],
      eeis: gaps.map(g => 'Collection question: ' + g),
      intelligence_gaps: gaps,
    },
    cautions: [
      'The sourced_fact label indicates structurally linked, explicitly analyst-reviewed source-reported evidence — not independently verified truth.',
      'Actor-level infrastructure, capabilities and victims are never promoted automatically.',
      'Pending, stale, rejected, or unreviewed legacy evidence cannot substantiate current sourced claims.',
      'Approval accepts this assessment only and does not publish or modify a profile.',
    ],
  };
}
