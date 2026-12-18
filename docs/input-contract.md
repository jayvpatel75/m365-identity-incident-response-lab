# Supported input contract

This lab implements a bounded schema subset, tested with original synthetic exports shaped like documented Microsoft records. No real-tenant compatibility test is claimed. Inputs are loaded in memory; this is not an enterprise streaming system. Only use trusted, reasonably sized exports.

## Microsoft Graph sign-in JSON

Supply an array or `{ "value": [...] }`. Required: `id`, `createdDateTime` with timezone. `userPrincipalName` must resolve to a UPN; `status.errorCode` must be an integer (zero is success). Missing identity/outcome is retained with a warning and excluded from correlation. Fields retained as context: `appDisplayName`, `deviceDetail`, `conditionalAccessStatus`. Missing or unparseable IP disables IP correlation for that event. `correlationId` is not a session key and is not used. Authentication methods, risk detections, ASN, geo-velocity, and device baselines are not implemented.

The required CLI `--tenant` is the export's verified directory, supplied by the operator. B2B `resourceTenantId` is not used as export provenance. Graph records have no reliable export-directory binding in this subset. Never combine exports from multiple directories. `@odata.nextLink` triggers a missing-pages warning and is never fetched.

## Exchange audit JSON / Purview CSV

JSON must be an array of audit records. CSV must contain `AuditData`, with one JSON audit object per row. CSV BOM is accepted. Required record fields: `Id`, `CreationTime`, `OrganizationId`, `Operation`. Audit CreationTime without an offset is interpreted as UTC, following the documented audit schema. OrganizationId must equal the operator's export tenant. Events with missing outcome/mailbox are retained with a warning and excluded from the relevant rules.

Successful Exchange outcomes supported: string `True`, `Succeeded`, `Success` (case insensitive), or boolean true. False/Failed is failure; other states, including PartiallySucceeded, are unknown. This outcome interpretation is restricted to Exchange operations and is not applied to Entra authentication audit events.

`Parameters` must be an array of unique `{Name, Value}` entries, matched case-insensitively. Unknown operations remain in the timeline with warnings. This parser does not support every UAL operation or parameter encoding.

| Operation | Mailbox resolution | Supported parameters / fields |
|---|---|---|
| New-InboxRule / Set-InboxRule | Parameters.Mailbox UPN, otherwise ObjectId UPN or `mailbox\\rule` | ForwardTo, RedirectTo, ForwardAsAttachmentTo: UPN string, semicolon list, or string array; optional SMTP prefix. Enabled: true/false string or boolean |
| Add-MailboxPermission | Parameters.Identity UPN, otherwise ObjectId UPN | User UPN, AccessRights FullAccess string/array; Deny must be absent/false |
| MailItemsAccessed | MailboxOwnerUPN | UserId identifies the actor; access detail is not interpreted as content exfiltration |

Display names, directory GUID recipients and complex Exchange recipient strings require external resolution; unresolved forwarding recipients produce warnings. Non-UPN mailbox identifiers produce missing-mailbox warnings. The tool never substitutes the actor for an unresolved target. New-InboxRule defaults Enabled to true; Set-InboxRule requires explicit Enabled evidence to classify forwarding. Inspect current rule state separately before response. Set-Mailbox forwarding, UpdateInboxRules, SendAs/SendOnBehalf, OAuth consent and hidden-rule collection are outside this version.

Evidence IDs are namespaced `signin:<id>` and `audit:<Id>` and must be unique per investigation. Duplicate records are rejected instead of silently deduplicated. Times normalize to UTC; ordering uses time then evidence ID. Sequence rules require strict timestamp ordering, so equal-time events do not prove a sequence. Input SHA-256 values identify files, not a forensic chain of custody. Markdown source fields are escaped for display; JSON remains untrusted data.
