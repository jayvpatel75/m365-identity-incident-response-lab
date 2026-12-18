# Synthetic investigation case studies

These are invented training cases, not actual customers. Case notes are analyst context and do not enter detection or AI prompts. Automated outputs remain unreviewed drafts. Below are the manual case interpretations.

## Suspected BEC

**Trigger:** `audit:b-forward` creates external forwarding for alex@example.test. The same account has two successful sign-ins from different documentation IPs, then mailbox access. A separate admin grants FullAccess to a delegate on finance@example.test.

**Evidence:** [Timeline and communications](../examples/bec/customer-report.md), [machine-readable findings](../examples/bec/investigation.json). Expected: five events, four leads (001, 002, 003, 005). Rule 005 links b-s2 → b-forward → b-access; it does not combine the finance delegate grant into Alex's sequence.

**Assessment:** Prioritize external forwarding and validate Alex's recent access. Review Finance's delegate change with its mailbox owner separately. The supplied records do not prove that the two subjects share an attacker, that a phishing proxy was involved, that message content was exfiltrated, or that money was lost.

**Customer request:** Confirm forwarding/delegation authorization through a trusted channel, provide surrounding sign-ins and message trace, and preserve current/hidden inbox rules. If compromise is confirmed, obtain response approval and execute the applicable playbook. **Status:** investigation handoff, no containment or closure verified.

## Possible session abuse

**Trigger:** Five failed sign-ins for Alex within four minutes, followed by two successful sign-ins from different IPs six minutes apart. Expected: seven events, two leads (003, 004).

**Assessment:** The failed logins can reflect guessing or stale credentials; different-IP successes can reflect VPN use. There is no session identifier, cookie capture, or token replay confirmation in these inputs. AITM is a hypothesis to investigate, not a detector verdict.

**Next evidence:** device context, authentication method details, risk detections where available, known VPN egress, surrounding audit activity and customer confirmation. [Generated report](../examples/session-abuse/customer-report.md). **Status:** review pending, compromise undetermined.

## Benign lookalikes

**Trigger:** Different-IP sign-ins and external archiving forwarding. Expected: four events, two leads (001, 003). Internal forwarding to example.test does not create an external-forwarding lead.

**Analyst context supplied by the synthetic scenario:** the user switched to approved VPN egress; the external partner archive was approved. No mailbox-access record exists, so there is no sequence lead.

**Disposition after checking this context:** authorized activity / benign positive. Keep the leads and document the authorization basis. Do not introduce a broad partner-domain or IP allowlist from one example. The engine does not read labels or suppress these matches. [Generated report](../examples/benign/customer-report.md). This case demonstrates false-positive handling; it is not a real-world precision measurement.
