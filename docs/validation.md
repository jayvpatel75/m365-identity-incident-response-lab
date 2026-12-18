# Validation and practical limits

Local verification: **39 unittest tests passed on Windows / Python 3.14**. Three frozen cases reproduce **16 events / 8 leads**, with **7/7 deterministic AI guardrail checks**. The CI workflow runs Python 3.11 and 3.14 on Ubuntu and Windows and checks that regenerated fixtures/examples match version control. Consult the Actions badge for the actual remote status.

Tests cover native-shaped Graph JSON and AuditData CSV equivalence, tenant mismatch, duplicates, unknown outcomes, malformed input, missing mailbox/domain context, recipient handling, enabled state, FullAccess deny grants, request-ID/account separation, exact time boundaries, total sequence window, strict ordering, missing telemetry, benign alternatives, report escaping, CLI failure, local HTTP transport, input minimization and account-scoped citation rejection. A negative control proves valid citations cannot establish semantic truth.

Reproduce:

```sh
python -m unittest discover -s tests -v
python build_fixtures.py
python demo.py --out examples
python evaluate.py
git diff --exit-code -- fixtures examples
```

The fixture labels and rules were authored together. No independent representative dataset, real tenant validation, live Graph collection, benchmark against Falcon, production detection accuracy, MTTR reduction or prevented loss is claimed. Missing logs and unimplemented operation/recipient forms can hide relevant activity. The tool cannot infer session continuity, attack attribution, full tenant scope or successful remediation. Hash manifests show input identity only. Account-level UPN matching does not resolve aliases, renamed identities, guest objects or immutable object IDs. In-memory pair searches are suitable for small offline cases, not high-volume NG-SIEM processing.
