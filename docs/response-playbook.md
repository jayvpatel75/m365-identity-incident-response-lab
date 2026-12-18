# Account and mailbox response playbook

Recommendations require analyst/customer review. The lab never changes an account or mailbox. Generated communications explicitly say response execution is pending.

1. **Triage and preserve:** verify export directory, timestamps, missing pages, retention gaps, identity and target mailbox. Preserve original exports; record hashes, analyst, collection method and time separately. Prioritize against customer impact and evidence, not solely rule count.
2. **Scope:** inspect relevant sign-ins and mailbox changes, resolve recipients, obtain message trace and current rule/permission state. Determine which identities acted and which mailboxes were affected. Do not assume the administrative actor owns the modified mailbox.
3. **Validate:** confirm with the owner/admin using a trusted channel. Distinguish approved VPN activity, archiving and delegation from unauthorized actions. Treat AITM/token replay as unconfirmed until supporting evidence exists.
4. **Contain confirmed compromise:** coordinate account restriction, credential reset and session revocation with the account owner and administrator. Consider business disruption and residual session/token risks. Review MFA methods, devices, applications/consents and adjacent activity as appropriate. A password reset alone is not the entire response plan.
5. **Remove unauthorized persistence:** inspect and remove malicious forwarding/hidden inbox rules and mailbox grants. Confirm both resulting state and audit outcomes. These are manual response tasks, not implemented API actions.
6. **Recover and verify:** obtain post-action exports and current configuration evidence, confirm expected authentication, monitor for recurrence, and document outstanding gaps. Current fixtures do not demonstrate executed remediation or restored security.
7. **Communicate and close:** send initial acknowledgement, factual progress update and final findings with evidence, scope, actions actually performed, verification results and owner-approved next steps. Do not mark closed when response/monitoring is still pending.

Reference: [Microsoft compromised account response](https://learn.microsoft.com/en-us/defender-office-365/responding-to-a-compromised-email-account) and [token theft playbook](https://learn.microsoft.com/en-us/security/zero-trust/security-operations-playbook-token-theft). The code generates a plan selected by matched rule families; this document supplies manual execution and closure criteria.
