# Update Intelligence

An actor profile’s **Update Intelligence** screen supports free public-source review and authenticated AI research. The branch adds no database migration or scheduled job.

## Repository inspection

| Component | Responsibility |
| --- | --- |
| `app/index.html` and generated `index.html` | Shared actor UI for the private Site and the public snapshot |
| `scripts/monitor-watchlist.py` and the Weekly actor monitoring workflow | Public feed screening and downloadable review candidates |
| `server/research.mjs`, `research-schema.mjs`, and `research-budget.mjs` | Private draft storage, evidence validation, authenticated provider requests, and atomic budget reservation |
| `server/profiles.mjs` and D1 `profiles` | Same-origin private profile changes with atomic revision checks |

## Implementation plan

1. **Open the review from an actor profile.** Show its current revision and date, list its existing citations, and link to the six priority sources. Keep the public snapshot useful for evidence review.
2. **Reuse the existing monitoring output.** Load the extracted `review-candidates.json` locally, filter reporting to the selected actor ID, and show ATT&CK release notices across actors. Report incomplete coverage and actors outside the shared watchlist. No scan, GitHub credential, or Site storage is needed to open an artifact.
3. **Reuse the research assistant.** Read persisted jobs and budget separately from provider polling. Show availability and current limits before the user approves a paid run. Keep user identity, same-origin writes, idempotency, atomic limits and server-only credentials. Resuming a queued job is an explicit status check for the previously started run.
4. **Preserve provenance.** Prioritize Microsoft, MITRE ATT&CK, CISA, FBI, NSA and Google Threat Intelligence. Label reported behavior, taxonomy revisions and unresolved claims separately. Draw attention to reporting that describes earlier activity. Keep taxonomy and unresolved references out of proposed replacements. Display confidence, gaps, publication dates and research-access dates. A search result URL match proves the link appeared in research evidence. The reviewer still checks the source against each claim.
5. **Require deliberate application.** Compare changes side by side, select sections and confirm **Apply selected changes**. Use the existing private profile PUT and expected revision. Carry forward the current actor identity, aliases, citations and unselected sections. For campaigns retained under the same name, preserve evidence and mark it stale when the core record changes. Earlier research drafts are readable but need a fresh classified review before application.
6. **Validate without spending or publishing.** Test authorization, budgets, local artifact parsing, taxonomy isolation, unchanged sections, and profile revision conflicts. Build both views and verify the actor bundle remains unchanged. Open a PR against `main` for the owner’s review.

## Analyst workflow

For a free review, download the weekly artifact under **Actions → Weekly actor monitoring**, extract it, and choose `review-candidates.json` on the actor’s Update Intelligence screen. The latest artifact may be unavailable or cover only some feeds. A match is a monitoring lead. Check the publication date, date of activity, source scope, and attribution before treating it as an intelligence update.

On the authenticated Site, review available starts and optionally narrow the focus. **Start paid research** asks you to approve one run. The assistant saves a private draft. Review its citations and choose any sections to replace. **Review selected changes** stages them for approval. **Apply selected changes** saves only to your private profile at the displayed revision. A conflicting update requires fresh research or a separate manual edit.

Public GitHub Pages supports the local artifact review and the source links. It does not support private application. ATT&CK taxonomy maintenance remains a separately reviewed data change.

## Validation scope

Run `npm test`, `npm run build`, and `python3 scripts/validate_bundle.py`. Research tests use simulated provider responses and in-memory SQLite. The signed-in Site and real provider integration require separately authorized deployment or live testing.
