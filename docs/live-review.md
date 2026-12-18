# Recorded local Mistral run and source review

A real local `mistral:latest` inference run completed on December 18, 2026, in approximately 81 seconds. It used the synthetic BEC investigation, temperature 0, seed 42, and the committed system prompt/JSON output schema. No model was downloaded. Raw [draft](../examples/live-ai/draft.json), [minimized packet](../examples/live-ai/prompt-packet.json) and [local evidence map](../examples/live-ai/evidence-map.json) are retained. This is one exploratory run, not a model benchmark.

Structural outcome: valid JSON; all four observations used known subject aliases and account-scoped evidence references. Source review by the coding assistant checked these observations against the synthetic exports:

| Observation | Evidence alias | Source record | Review |
|---|---|---|---|
| External forwarding, subject-1 | E0001 | audit:b-forward | Supported: successful New-InboxRule with external ForwardTo |
| Distinct-IP sign-ins, subject-1 | E0003, E0004 | signin:b-s1, signin:b-s2 | Supported: successful sign-ins four minutes apart; no shared session claim warranted |
| Sign-in, forwarding, mailbox access, subject-1 | E0004, E0001, E0005 | b-s2, b-forward, b-access | Supported ordered account-level sequence; no proof of content exfiltration |
| Delegate permission, subject-2 | E0002 | audit:b-delegate | Supported FullAccess grant on Finance by a separate administrator; not evidence Alex changed Finance |

The model described authorization and compromise as unconfirmed. Its hypotheses about unauthorized configuration and unverified delegates remain hypotheses, not findings of fact. Recommendations require analyst/source review and customer authorization. The generic summary adds no verified business impact or severity. No automatic response or message delivery occurred.

The raw draft retains its unreviewed label to preserve the original output. This review applies only to the recorded synthetic run. Citation validation alone would also accept unsupported prose with a real reference, as shown by the deterministic negative control. The model saw trusted rule summaries, not original logs, so this demonstrates constrained drafting rather than independent incident investigation.
