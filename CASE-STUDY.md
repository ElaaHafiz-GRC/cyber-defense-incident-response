# Incident command

## Business question

What justifies escalation when an unexpected account and a logging interruption coincide?

## Walkthrough

On FIN-07 inspect the three telemetry sources. Challenge premature closure. Record the authorization check, escalate and preserve an evidence reference. Note impact, removal, recovery validation and a follow-up owner before closure. Compare with a known exercise signal.

## Decision logic

The 1,000 original batches and 24 boundary examples are replayed in timestamp order. One batch matches when count meets an enabled threshold. The highest matching priority sets initial severity (90 critical, 70 major). Correlate within 15 minutes on the same asset. The independent replay starts with fresh decisions and retains them on rewind. The register preserves original triage.

## Challenge the conclusion

Rules do not establish cause or attribute intent. Identity and endpoint labels on seed events are illustrative. Supplemental thresholds are local policy. Evidence records are in-memory copies without chain-of-custody guarantees. No command execution, real containment or enforcement.

## References

MITRE Enterprise ATT&CK technique versions checked individually — [T1110 v2.8](https://attack.mitre.org/techniques/T1110/), [T1136 v2.6](https://attack.mitre.org/techniques/T1136/) and [T1685.001 v1.0](https://attack.mitre.org/techniques/T1685/001/). [Version history](https://attack.mitre.org/resources/versions/). References indicate investigative hypotheses only.

References identify relevant subject matter. The policy thresholds, scoring weights, record associations and scenarios are original illustrations. They do not constitute framework equivalence or an assurance opinion.

## Reproduce

Run the [setup and tests](README.md). [Workspace implementation](workspace.tsx) · [Persistent register logic](domain.py) · [Scenario assertions](scenario_test.py) · [Example deliverable](case-report.pdf)
