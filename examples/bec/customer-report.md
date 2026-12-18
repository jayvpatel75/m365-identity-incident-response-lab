# Identity & Email Investigation

**Status: analyst review pending.**

Offline investigation leads; not proof of BEC, AITM, exfiltration or remediation.

Export tenant: 11111111-1111-4111-8111-111111111111

## Data quality

- No parser warnings; export completeness is not established.

## Scope and findings

Scope is limited to observed accounts and supplied time ranges. No tenant-wide compromise conclusion is supported.

- F0001 / M365-001: External inbox forwarding configured; mailbox/account alex@example.test; evidence audit:b-forward; ATT&CK T1114.003. Authorization unverified.
- F0002 / M365-002: Mailbox delegate permission added; mailbox/account finance@example.test; evidence audit:b-delegate; ATT&CK T1098.002. Authorization unverified.
- F0003 / M365-003: Successful sign-ins from distinct IPs within 15 minutes; mailbox/account alex@example.test; evidence signin:b-s1, signin:b-s2; ATT&CK unmapped anomaly. Authorization unverified.
- F0004 / M365-005: Sign-in followed by forwarding and mailbox access; mailbox/account alex@example.test; evidence signin:b-s2, audit:b-forward, audit:b-access; ATT&CK T1114. Authorization unverified.

## Timeline

| UTC | Operation | Actor | Affected mailbox/account | Evidence |
|---|---|---|---|---|
| 2026-12-18T09:00:00+00:00 | signin | alex@example.test | alex@example.test | signin:b-s1 |
| 2026-12-18T09:04:00+00:00 | signin | alex@example.test | alex@example.test | signin:b-s2 |
| 2026-12-18T09:06:00+00:00 | New-InboxRule | alex@example.test | alex@example.test | audit:b-forward |
| 2026-12-18T09:08:00+00:00 | MailItemsAccessed | alex@example.test | alex@example.test | audit:b-access |
| 2026-12-18T09:10:00+00:00 | Add-MailboxPermission | admin@example.test | finance@example.test | audit:b-delegate |

## Hypotheses and evidence gaps

- External forwarding and delegation can be authorized. Confirm changes with the account owner and administrator.
- Distinct-IP sign-ins can reflect VPNs, proxies or mobile networks. They do not establish a shared session, cookie theft, or AITM.
- Graph correlationId is a request identifier and is not used as a session identifier.
- MailItemsAccessed is access context; these records alone do not prove message content theft or financial loss.
- Obtain surrounding sign-ins, device/Conditional Access context, message trace, rule state and authorization records.

## Response plan

- Analyst/customer approval required before changes. Preserve relevant logs and verify account ownership and business impact.
- If compromise is confirmed, coordinate account access restriction, credential reset and session revocation; review authentication methods, devices and application consent.
- Verify external recipient and rule authorization. If malicious, remove the forwarding rule and inspect other forwarding settings and hidden rules.
- Confirm delegate permissions with the mailbox owner. Remove unauthorized grants and review adjacent permission changes.
- Verify rule/permission state and new sign-ins after response. Record timestamps, action owners, remaining token/session risks, and monitoring results before closure.

## Customer communication drafts

**Initial:** We are reviewing identity and email activity in the supplied logs. Please confirm recent account access and mailbox changes. No containment action has been performed by this tool.

**Progress:** Our review identified 4 investigation leads. The evidence references and account scope appear above. We are validating authorization and collecting missing context; BEC/AITM remains unconfirmed.

**Final investigation handoff:** Findings and evidence gaps are documented above. Customer validation and response execution remain pending. Keep the case open until remediation evidence and follow-up monitoring have been reviewed.
