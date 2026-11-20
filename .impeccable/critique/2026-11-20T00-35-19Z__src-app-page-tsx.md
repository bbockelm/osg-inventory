---
target: OSG Inventory site for security analysts
total_score: 22
max_score: 40
na_heuristics: 
p0_count: 1
p1_count: 2
target_identity: "file:/Users/derekweitzel/git/osg-inventory/src/app/page.tsx"
target_fingerprint: "sha256:80e1a80924b1afc47404faa2e6ea04307a87459b7af8809f5747d50c49f9c5e9"
target_path: /Users/derekweitzel/git/osg-inventory/src/app/page.tsx
timestamp: 2026-11-20T00-35-19Z
slug: src-app-page-tsx
---
# Critique: OSG Inventory (src/app/page.tsx), security-analyst usability

Method: dual-agent (A: design review · B: detector + browser evidence)

## Design Health Score
| # | Heuristic | Score | Key Issue |
|---|---|---|---|
| 1 | Visibility of System Status | 2 | Scanning-off only on /status; results never say how much was checked |
| 2 | Match System / Real World | 3 | Query speaks analyst language; ops jargon leaks (render errors, svc:*, inferred) |
| 3 | User Control and Freedom | 3 | URL state + Clear; row click toggles on text selection |
| 4 | Consistency and Standards | 2 | Amber means seven things; inline styles bypass tokens |
| 5 | Error Prevention | 2 | host:8443 parsed as software; unscanned/low-confidence rows silently dropped from version queries |
| 6 | Recognition Rather Than Recall | 2 | Only 4 example queries; confidence/evidence hover-only |
| 7 | Flexibility and Efficiency | 2 | No export/copy/sort/permalink/shortcut |
| 8 | Aesthetic and Minimalist Design | 2 | Emphasis inverted: 34px label, 616px image column, answer column off-screen |
| 9 | Error Recovery | 2 | No-match always blames spelling |
| 10 | Help and Documentation | 2 | No operator legend, no explanation of inferred/confidence/important |
| **Total** | | **22/40** | **Acceptable** |

## Design Specificity Verdict
Language and query model are product-specific (query as hero, version operators, confirmed vs version-unknown split, evidence-first details). Results surface is a generic 6-column admin table whose loudest color encodes endpoint type; matched version, confidence, coverage and owner are muted or off-screen. Detector: CLI 1 finding (side-tab on .caret, false positive). Overlay: chip cramped-padding (416+, real), detail line-length (real), flat type hierarchy (real), skipped heading h1→h3 (real), dark-mode neon badge palette (judgement), table-wrap padding/edge hits (false positives).

## Priority Issues
- [P0] Zero result reads as all-clear while coverage gaps (unscanned endpoints, scanning off, failed renders, low-confidence out-of-range) are hidden. Fix: verdict bar + Confirmed / Can't tell / Not checked / Missing sections; coverage line; scanning-off banner on main page.
- [P1] Answer column off-screen at 1440 and 390 (table 1637px in 1358px wrap; .image max-width on inline span; @sha256 tags); sticky header broken by overflow-x wrapper. Fix: reorder columns, drop Summary, block+ellipsis image, break hostnames at dots, page-level scroll.
- [P1] No hand-off: no CSV/copy/permalink; row click toggles on text selection. Fix: Download CSV, Copy addresses, #ep-<id> permalinks, toggle from toggle cell only.
- [P2] Query grammar invisible/fragile (host:port parsed as software; 107 vs 27 unreconcilable). Fix: Interpreted-as line, text heuristics for / and dotted names, software datalist, operator legend, distinct empty states.
- [P2] Accessibility: toggles named by type only; confidence in title only; selects submit on change; field borders 1.76:1, focus halo 1.19:1; amber 4.21/4.45; skipped heading; identical page titles.

## Persona Red Flags
- Morgan (security analyst, CVE triage): 0 confirmed with no coverage caveat; must expand 27 rows; no owner/export; host:8443 → "check spelling"; 107 vs 27.
- Alex (power user): horizontal scroll every search; no / shortcut, no sort; filters reload page each; namespace list not narrowed by cluster.
- Sam (keyboard/screen reader): 373 identical toggle names; hover-only confidence; select onChange submit; useless aria-live; identical titles.

## Minor Observations
Hero-sized label (~300px before first row); 1px chip padding; unexplained "inferred"; unscanned rows look like scanned-with-nothing; detail panel spans scrolled width; 241+131≠373; /status lists ~98 OK roots before failures and overflows 14px at 390px.

## Questions to Consider
- What if a version query returned a verdict before a table?
- Should the tool refuse to show a bare "0" while scanning is off?
- Why does endpoint type get the strongest color when version, confidence and owner matter?
