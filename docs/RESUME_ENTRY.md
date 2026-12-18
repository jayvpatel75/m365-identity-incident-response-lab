# Verified resume entry for Falcon Complete Analyst I

**Microsoft 365 Identity & Email Incident Response Lab (AI-assisted synthetic lab)**

Python, Microsoft Entra ID sign-in JSON, Exchange Online audit JSON/CSV, MITRE ATT&CK, Ollama, GitHub Actions

- Built five Python detection and correlation rules across Entra ID sign-in and Exchange Online audit exports to triage suspected BEC, external forwarding, mailbox delegation, authentication failures, and possible session abuse.
- Produced account-scoped incident timelines, evidence-linked customer communications, and containment/remediation playbooks; validated three synthetic cases with 16 events and 8 investigation leads using 39 automated tests.
- Integrated local Ollama investigation drafting with minimized inputs and account-scoped citation validation; passed seven deterministic guardrail checks and reviewed a live Mistral run against source evidence.

## Evidence

| Claim | Verification |
|---|---|
| Five rules | `lab.py` RULES and `tests/test_lab.py` |
| Native-shaped export parsing | Graph JSON and Purview AuditData CSV fixtures; equivalence test |
| Three cases / 16 events / 8 leads | `fixtures/expected.json`, `examples/demo-summary.json`, `demo.py` |
| 39 tests | `python -m unittest discover -s tests -v`; GitHub Actions workflow |
| Seven guardrail checks | `examples/guardrails.json`, `evaluate.py` |
| Actual local model run | `examples/live-ai/draft.json`, `docs/live-review.md` |
| Customer response guidance | Generated customer reports and `docs/response-playbook.md` |

Use the synthetic-lab qualifier. Do not claim production customer incidents, confirmed AITM detection, executed containment, prevented financial loss, real-tenant validation, Falcon experience, or NG-SIEM integration. PowerShell collection is not implemented in this repository. No time-savings or production accuracy percentage was measured. Built with AI assistance; reproduce the cases and understand the code before discussing personal implementation experience.
