# AI evaluation and review contract

The local adapter follows the companion Evidence-Based AI Investigation Assistant's minimization and HTTP patterns (MIT), extended with per-account observations and citation checks.

`prepare` validates the report tenant, supported rules and evidence-to-account ownership. It sends trusted rule titles, rule IDs, opaque subject aliases and evidence aliases. Raw event context, identity strings, destinations and input titles are excluded. The reversible evidence map stays outside inference. Aliasing minimizes data; it does not guarantee anonymity.

`validate` rejects unexpected top-level/action fields, unknown subjects, missing or invented citations, references belonging to another account, malformed types, and excessive text/list sizes. The local HTTP adapter accepts only HTTP loopback origins, disables proxies and redirects, bounds response bytes, and uses a JSON output schema. The model cannot execute tools through this program.

`python evaluate.py` records seven authored checks in [guardrails.json](../examples/guardrails.json). These are deterministic validation tests, not seven live model evaluations. Tests use a local mock HTTP server for transport. Template mode is fixed formatting and must not be described as AI inference.

**Known failure:** an observation falsely claiming all corporate funds were stolen can pass if it cites a valid reference. Citation membership and account ownership do not prove the content of a sentence. Summaries and hypothesis prose can still mix identities or invent unsupported implications. Analysts must compare each claim to the original record, distinguish facts from hypotheses, and correct it before external use. No customer message is sent automatically.

Any recorded real-model run is separately labeled with model/mode and a manual semantic review. A small synthetic run cannot establish reliable BEC/AITM reasoning or production prompt-injection resistance.
