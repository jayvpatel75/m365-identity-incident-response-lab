# Microsoft 365 Identity & Email Incident Response Lab

[![Tests](https://github.com/jayvpatel75/m365-identity-incident-response-lab/actions/workflows/tests.yml/badge.svg)](https://github.com/jayvpatel75/m365-identity-incident-response-lab/actions/workflows/tests.yml)

Investigate Microsoft Entra ID sign-in and Exchange Online audit exports, reconstruct account activity, and prepare evidence-linked customer communications and containment recommendations.

**Built by Jay Patel with AI assistance. All committed telemetry is synthetic.** This defensive portfolio lab produces investigation leads. It does not establish production SOC experience, a confirmed compromise, or CrowdStrike Falcon / NG-SIEM integration. No live tenant or paid API is needed for the offline demo.

## Run in two minutes

Python 3.11+; standard library only. No pip installation required.

```sh
git clone https://github.com/jayvpatel75/m365-identity-incident-response-lab.git
cd m365-identity-incident-response-lab
python -m unittest discover -s tests -v
python demo.py
python evaluate.py
```

Open `reports/bec/customer-report.md`, then compare the session-abuse and benign reports. Committed [examples](examples/) contain the same reproducible output. Expected: **39 tests**, **16 events / 8 leads**, and **7 deterministic AI guardrail checks**. These are authored behavior fixtures, not real-world accuracy estimates.

| Case | Events | Leads | Analyst decision |
|---|---:|---:|---|
| [Suspected BEC](docs/cases.md#suspected-bec) | 5 | 4 | Investigate forwarding, mailbox access, and a separate delegate change; scope by affected account |
| [Possible session abuse](docs/cases.md#possible-session-abuse) | 7 | 2 | Investigate failed authentication and distinct-IP successes; AITM remains unconfirmed |
| [Benign lookalikes](docs/cases.md#benign-lookalikes) | 4 | 2 | Verify approved VPN and archiving; retain leads for transparent false-positive review |

## Investigation workflow

```mermaid
flowchart LR
  A[Graph sign-in JSON] --> C[Validate export tenant and normalize]
  B[Exchange JSON or Purview AuditData CSV] --> C
  C --> D[Account-scoped detection and timeline]
  D --> E[Evidence-linked findings and customer drafts]
  D --> F[Minimized aliases and trusted rule metadata]
  F --> G[Optional local Ollama drafting]
  G --> H[Schema and account-citation checks]
  E --> I[Analyst validates evidence and authorization]
  H --> I
  I --> J[Review-gated response plan and verification]
```

## Detection content

| Rule | Behavior | ATT&CK hypothesis | Common alternative |
|---|---|---|---|
| M365-001 | Successful, enabled inbox rule forwards to an external domain | T1114.003 | Approved archiving |
| M365-002 | Successful FullAccess delegate grant without Deny | T1098.002 | Authorized delegation |
| M365-003 | Same account has successful sign-ins from different IPs within 15 minutes | Unmapped anomaly | VPN, proxy, mobile network |
| M365-004 | At least five failed sign-ins for one account within 10 minutes | T1110 | User error or stale credentials |
| M365-005 | Same acting account signs in, configures external forwarding, then accesses mailbox within 30 minutes | T1114 | Authorized automation |

Mappings describe possible adversary behavior, not confirmed attacker intent. One distinct-IP pair and one failed-login window are emitted per account per input batch. Each qualifying forwarding event can create a sequence lead. `correlationId` is a request identifier, **not a session ID**, and is not used to infer token replay.

## Analyze supported exports

```sh
python lab.py --signins fixtures/bec/signins.json --audit fixtures/bec/audit.csv --tenant 11111111-1111-4111-8111-111111111111 --accepted-domain example.test --out reports/my-case
```

Use `--accepted-domain` repeatedly for multiple accepted domains. Without domain context, forwarding classification and its sequence rule are disabled with a warning. Graph JSON accepts an array or `value` envelope; Purview CSV must contain `AuditData` JSON. The supported subset and unresolved-recipient handling are documented in [the input contract](docs/input-contract.md). This is export parsing, not a live Microsoft Graph connector or comprehensive Unified Audit Log parser.

For real authorized exports, keep inputs **and outputs** under ignored `private-data/`. The operator must verify the Graph export tenant; individual records do not establish its provenance. Audit OrganizationId must match that tenant. Missing Graph pages produce a warning; the tool never follows nextLink URLs. Real Graph sign-in collection requires appropriate permissions and licensing, which the offline demo avoids.

## Optional AI drafting

Install Ollama separately and use an already installed local model:

```sh
python ai.py examples/bec/investigation.json --mode template --out reports/template
python ai.py examples/bec/investigation.json --mode ollama --model mistral:latest --out reports/model
```

Template mode performs deterministic formatting, not inference. Model mode calls the local `/api/chat` endpoint and fails visibly if unavailable or invalid. Only code-defined rule metadata and opaque subject/evidence aliases enter the prompt. Raw logs, IPs, usernames, mailbox destinations, and tenant IDs remain outside the model packet. The evidence map contains sensitive source references and must remain private with real inputs.

Validation checks account-scoped citation membership; it cannot establish semantic truth. A deliberately false observation with a valid citation passes the documented negative control. Free-text summary/hypothesis fields still require review for mixed identities and unsupported claims. No tool execution or automatic remediation occurs. See [AI evaluation](docs/ai-evaluation.md).

A [recorded local Mistral run](docs/live-review.md) passed structural/account-citation checks; its four observations were reviewed against the synthetic source records. It demonstrates constrained drafting from detector summaries, not independent model investigation or production accuracy.

## Portfolio evidence

- [Three investigation case studies](docs/cases.md)
- [Containment and verification playbook](docs/response-playbook.md)
- [Validation evidence and limitations](docs/validation.md)
- [Five-minute interview demonstration](docs/interview-guide.md)
- [Resume wording and evidence](docs/RESUME_ENTRY.md)

The project extends the investigation concepts in Jay Patel's earlier local SOC Incident Response Portfolio. Local-model transport patterns were adapted from [Evidence-Based AI Investigation Assistant](https://github.com/jayvpatel75/evidence-based-ai-investigation-assistant), with account-scoped validation added here. Code and original synthetic fixtures are MIT licensed.

## References

- [Microsoft Graph signIn resource](https://learn.microsoft.com/en-us/graph/api/resources/signin?view=graph-rest-1.0)
- [Purview audit export properties](https://learn.microsoft.com/en-us/purview/audit-log-detailed-properties)
- [Management Activity API schema](https://learn.microsoft.com/en-us/office/office-365-management-api/office-365-management-activity-api-schema)
- [Microsoft compromised account response](https://learn.microsoft.com/en-us/defender-office-365/responding-to-a-compromised-email-account)
- [Microsoft token theft investigation](https://learn.microsoft.com/en-us/security/zero-trust/security-operations-playbook-token-theft)
- [MITRE Email Forwarding Rule](https://attack.mitre.org/techniques/T1114/003/), [Additional Email Delegate Permissions](https://attack.mitre.org/techniques/T1098/002/), [Brute Force](https://attack.mitre.org/techniques/T1110/), [Email Collection](https://attack.mitre.org/techniques/T1114/)
