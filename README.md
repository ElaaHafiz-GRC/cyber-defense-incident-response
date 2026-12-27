# Cyber defense & incident response

**Which alerts should an analyst investigate first, and what evidence would justify closing a case?**

**[Live Demo](https://elaahafiz-grc.github.io/cyber-defense-incident-response/)** · [Offline HTML](docs/index.html) · [Example executive PDF](example.pdf) · [Mobile view](mobile.png) · [Original lab](README-v1.md)

Open the self-contained demo locally by downloading `docs/index.html` and opening it in a browser. GitHub file view displays source.

The public demo runs entirely in your browser with synthetic records. Review flags are temporary. Use the local FastAPI edition to edit source records and save revisions.

![Running application dashboard](dashboard.png)

## Case study

Northstar Paper is fictional. This exercise uses synthetic data to demonstrate a decision process.

**Skills demonstrated** — Rule tuning, incident triage, chronological reconstruction, ATT&CK context and executive reporting

Inspect FIN-07 in the event register and open case 4. Compare the account creation at 09:20 with the logging interruption at 09:26. Ask for a change authorization before inferring intent. In local mode record the analyst rationale, resolve both linked alerts and log recovery before closure. Raise the sign-in threshold from 8 to 15 and assess which alert disappears.

## Snapshot findings

74 of 1,000 event batches match rules. Only five remain active across the queue. Two cases remain open. Match volume alone would exaggerate analyst workload.

**Recommended next step** — Review the two FIN-07 events together and compare them with the change calendar. Preserve the original times, record competing explanations and validate logging recovery.

These results describe the bundled synthetic exercise. Time-based values can change on local refresh or rebuild.

## Guided review

1. Use the summary and chart to identify the largest concentration. Select a nonempty bar to inspect its records.
2. Open a record, inspect the fields and set an analyst disposition. Close the detail pane. Export JSON to retain the full filtered selection with decisions.
3. Export the PDF to brief a stakeholder. It summarizes the portfolio and up to seven priority records from the selection. Reset the demo to clear the review.
4. For changes to the underlying records, run the local service below. Save a change and reopen the record to inspect revision history.

## How to interpret the metrics

The 1,000 synthetic records are event batches. The Count field measures observations per batch. An enabled rule matches the same signal at or above its threshold. Priority is the maximum matching rule weight. False positives and resolved alerts have zero active priority. The signal chart shows active alerts over all batches of each type. The UTC chart counts matched batches, including historical decisions. Cases display linked events in UTC order. Replaying thresholds can reclassify historical events.

The analysis and demo fixtures are in [domain.py](domain.py). Reference material is provided for context. Local scoring choices and illustrative mappings have no official standing.

[MITRE ATT&CK T1110](https://attack.mitre.org/techniques/T1110/) · [T1136](https://attack.mitre.org/techniques/T1136/) · [T1685.001](https://attack.mitre.org/techniques/T1685/001/) · [MITRE detection strategy DET0187](https://attack.mitre.org/detectionstrategies/DET0187/)

## Architecture

```mermaid
flowchart LR
  UI[React and TypeScript] --> API[FastAPI validation]
  API --> Rules[Python analysis]
  API --> DB[(SQLite and revisions)]
  Fixtures[Synthetic fixtures] --> Rules
  Rules --> Snapshot[Build-time snapshot]
  Snapshot --> Static[Isolated HTML demo]
```

The browser demo has no backend or network dependency. It uses a build-time snapshot. Review flags live in the current tab and disappear on reload. Reset clears those flags and filters. The full-stack edition supports validated edits, optimistic version checks, transactional revisions and recalculation. Review flags remain temporary in both editions. V2 defaults to `portfolio-v2.sqlite`, leaving the original database alone. Use a new LAB_DB path for a separate exercise. Do not reuse a V1 file.

## Installation

Use Python 3.12 in a fresh activated virtual environment and Node 24 or newer with npm. From the repository root run

```sh
python -m pip install -r requirements.txt
npm ci
npm run build
python -m uvicorn server:app --host 127.0.0.1 --port 8917
```

Open http://127.0.0.1:8917. The build uses Python to generate the browser snapshot directly from the fixtures. It does not export your SQLite database.

## Tests and evidence

```sh
python -m pytest -q
python -m playwright install chromium
python capture.py
python verify_demo.py
```

Local Windows result — 7 passed, 1 warning in 4.90s. The Starlette test client emitted a deprecation warning. Both Chromium scripts passed. The local review also ran axe-core on the initial browser dashboard and parsed the downloaded PDF. The CI workflow repeats the build, pytest and browser scripts. [View GitHub Actions runs](https://github.com/ElaaHafiz-GRC/cyber-defense-incident-response/actions/workflows/verify.yml). Running the scripts regenerates screenshots and the PDF.

## Boundaries and authorship

Technique identifiers are investigative hypotheses. A logging gap alone cannot attribute intent. This offline replay processes no live logs and never executes response actions. The lab assumes Windows for its event log scenario.

Synthetic, single-user loopback exercise only. No login, tenant isolation, tamper-proof history, live enforcement or assurance opinion. Keep sensitive information out of forms and downloads. PDF output uses a short ASCII summary. Use JSON for full text. The portfolio was developed with AI assistance for implementation, documentation, fixtures and testing. It represents a simulated case study and makes no claim of employment, audit authority or certification.
