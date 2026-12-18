# Identity & Email Investigation

**Status: analyst review pending.**

Offline investigation leads; not proof of BEC, AITM, exfiltration or remediation.

Export tenant: 11111111-1111-4111-8111-111111111111

## Data quality

- No parser warnings; export completeness is not established.

## Scope and findings

Scope is limited to observed accounts and supplied time ranges. No tenant-wide compromise conclusion is supported.

- F0001 / M365-003: Successful sign-ins from distinct IPs within 15 minutes; mailbox/account alex@example.test; evidence signin:s-good1, signin:s-good2; ATT&CK unmapped anomaly. Authorization unverified.
- F0002 / M365-004: Repeated failed authentication within 10 minutes; mailbox/account alex@example.test; evidence signin:s-f0, signin:s-f1, signin:s-f2, signin:s-f3, signin:s-f4; ATT&CK T1110. Authorization unverified.

## Timeline

| UTC | Operation | Actor | Affected mailbox/account | Evidence |
|---|---|---|---|---|
| 2026-12-18T09:00:00+00:00 | signin | alex@example.test | alex@example.test | signin:s-f0 |
| 2026-12-18T09:01:00+00:00 | signin | alex@example.test | alex@example.test | signin:s-f1 |
| 2026-12-18T09:02:00+00:00 | signin | alex@example.test | alex@example.test | signin:s-f2 |
| 2026-12-18T09:03:00+00:00 | signin | alex@example.test | alex@example.test | signin:s-f3 |
| 2026-12-18T09:04:00+00:00 | signin | alex@example.test | alex@example.test | signin:s-f4 |
| 2026-12-18T09:06:00+00:00 | signin | alex@example.test | alex@example.test | signin:s-good1 |
| 2026-12-18T09:12:00+00:00 | signin | alex@example.test | alex@example.test | signin:s-good2 |

## Hypotheses and evidence gaps

- External forwarding and delegation can be authorized. Confirm changes with the account owner and administrator.
- Distinct-IP sign-ins can reflect VPNs, proxies or mobile networks. They do not establish a shared session, cookie theft, or AITM.
- Graph correlationId is a request identifier and is not used as a session identifier.
- MailItemsAccessed is access context; these records alone do not prove message content theft or financial loss.
- Obtain surrounding sign-ins, device/Conditional Access context, message trace, rule state and authorization records.

## Response plan

- Analyst/customer approval required before changes. Preserve relevant logs and verify account ownership and business impact.
- If compromise is confirmed, coordinate account access restriction, credential reset and session revocation; review authentication methods, devices and application consent.
- Verify rule/permission state and new sign-ins after response. Record timestamps, action owners, remaining token/session risks, and monitoring results before closure.

## Customer communication drafts

**Initial:** We are reviewing identity and email activity in the supplied logs. Please confirm recent account access and mailbox changes. No containment action has been performed by this tool.

**Progress:** Our review identified 2 investigation leads. The evidence references and account scope appear above. We are validating authorization and collecting missing context; BEC/AITM remains unconfirmed.

**Final investigation handoff:** Findings and evidence gaps are documented above. Customer validation and response execution remain pending. Keep the case open until remediation evidence and follow-up monitoring have been reviewed.
