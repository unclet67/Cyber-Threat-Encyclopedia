# Intelligence Update workflow — implementation specification

Status: proposed, non-deployed. Branch: `feature/intelligence-update-workflow`.

## Inspection findings (2026-12-02)
- Existing per-actor `Research actor` button in `app/index.html` and `index.html` calls the private Site research flow.
- `server/research.mjs` requires authentication, a D1 database and server-side `OPENAI_API_KEY`; it starts provider-backed research and returns a sourced draft, not a published edit.
- `server/enrichment.mjs` supports versioned MISP Galaxy relationship reviews, deliberately separate from profile writes.
- `scripts/monitor-watchlist.py` and `.github/workflows/weekly-monitoring.yml` already produce read-only, no-paid-model review candidates.
- `docs/RESEARCH_FEATURES.md` describes budgets, review gates, reports, and the difference between static GitHub Pages and the authenticated private Site.

## Target workflow
1. From an actor profile, select **Update Intelligence** (rename/extend existing **Research actor**, do not add a parallel provider pipeline).
2. Show existing last-updated date, source dates, revision, and the available monitoring candidates. Distinguish new reporting from ATT&CK taxonomy-only changes.
3. Let the analyst start a scoped research run **only after** showing API availability and remaining budget. The no-cost path is to review existing monitor artifacts and source links.
4. Present a section-by-section proposed diff: current claim, suggested claim, citation URL, source publication date, access date, confidence, and intelligence gap. Keep Microsoft naming primary; label other vendor relationships as candidate, overlapping, related, distinct, or unresolved.
5. Require analyst selection and an explicit **Apply selected changes** action in the authenticated editor. Preserve the current profile revision and reject stale writes. No unattended profile modifications.
6. Keep deployment and merge as separate owner-authorized actions. Never put an API key in the client or repository.

## Implementation order
- Verify actual UI research/editor handlers in both `app/index.html` and `index.html` and their parity.
- Add focused tests for permissions, missing API configuration, budget exhaustion, stale revision, empty diffs, and no automatic writes.
- Reuse the existing research API and editor; introduce only the smallest UI adapter necessary for a consolidated review screen.
- Run `npm test` and `npm run build` in a working checkout or CI before proposing a merge.
- Verify private Site behavior after explicit deployment approval; GitHub Pages remains read-only.

## Safety and acceptance criteria
- A scan, draft, or analyst approval never automatically updates a profile.
- No paid model call without an explicit user start.
- No automatic alias merges, ATT&CK technique assertions, or unverified campaign attribution.
- Proposed changes show provenance and distinguish observed activity, reporting dates, and taxonomy changes.
- Existing actor data, private D1 profiles, watchlists, and review histories remain intact.
- A pull request is reviewable without merging or deploying.
