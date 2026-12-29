# Customer inputs: Shadow AI Detector

Copy [config/customer-config.json](config/customer-config.json) to a private policy file before production. Use `--config` to point to it. The bundled policy is a demo, not an approval. Replace all `REPLACE_ME` values and example hostnames/aliases; keep approved and internal host lists scoped. Do not put secrets in this file.

| Input | Where to edit | What to provide |
| --- | --- | --- |
| Organization | `organization` | Legal/business name or safe identifier used in output. |
| Environment | `environment` | `lab`, `staging`, `production`, or your approved label. Event `environment` overrides when supplied. |
| Telemetry sources | `fields.source`, `fields_by_source`, `--source` | Identify proxy, DNS, and gateway exports; set source mapping or use `--source` for missing source fields. |
| Field mapping | `fields` and `fields_by_source` | Map hostname/query name, URL (if needed), optional model, event ID, timestamp and pseudonymous source ID. Dotted names support nested JSON. |
| Internal domains | `internal_domains` | Owned domains that should not be flagged as unknown external; exact domains include subdomains, while `*.domain` excludes the apex. |
| Approved endpoints | `approved_provider_endpoints` | Provider label plus approved exact hostnames or narrow wildcard patterns. Include resource-specific Azure/custom endpoints. |
| Approved models | `approved_provider_endpoints[].allowed_models` | Exact approved model IDs per endpoint. Empty list + `allow_unlisted_models: false` means no observed model is approved. |
| Model denials | `denied_models`, `approved_provider_endpoints[].denied_models` | Global and provider-specific denied IDs. Explicit denials win over `allow_unlisted_models`. |
| Model aliases | `approved_provider_endpoints[].model_aliases` | Mapping from verified deployment/alias to canonical model. Do not guess Azure deployment mappings. |
| Path-based model extraction | `approved_provider_endpoints[].model_path_patterns` | Only if a path reliably identifies a model or a verified alias; Python regex with named `(?P<model>...)` capture. Leave empty when uncertain. |
| Known unapproved LLMs | `known_llm_endpoints` | Review bundled examples and add known vendors/internal LLM hosts; exact AWS Bedrock regional endpoints are examples, not exhaustive. Shared Google Vertex `aiplatform.googleapis.com` is intentionally omitted; only add with suitable model/path evidence. Remove false-positive or out-of-policy entries. |
| Unknown external policy | `flag_unknown_external_hosts` | Keep `false` for mixed network feeds; set `true` only for a pre-filtered/candidate feed if broad triage is intentional. |
| Unlisted models | `allow_unlisted_models` | Keep `false` for fail-closed policy; set `true` only when unlisted models are intentionally permitted (explicit denials still alert). |
| Exceptions | `allowlist` | Unique ID, host(s), reason, expiry (UTC), allowed `rule_ids`; optional source/environment/canonical model restrictions. Empty arrays are unrestricted for that dimension. |
| Review owner | `review_policy.owner` | Named security/on-call owner or approved alias; do not use a fictional address. |
| Triage SLA | `review_policy.triage_sla_hours` | Positive integer hours; a documented process expectation, not an automated SLA. |
| Escalation | `review_policy.escalation` | Teams and process for high-severity findings, including asset and application owners. |
| Exception process | `review_policy.allowlist_change_process` | Ticket, evidence, approver, expiry and renewal procedure. |
| Evidence minimum | `review_policy.minimum_evidence` | Host, source, pseudonymous asset ID, model if visible, and policy reference; explicitly forbid raw prompts. |
| False-positive process | `review_policy.false_positive_actions` | Confirm domain/alias, check source visibility, then request a scoped expiring exception if justified. |

## Customer checklist

1. [ ] Replace example organization/environment, review owner and contact/escalation process.
2. [ ] List only approved provider hosts and models; confirm ownership and model/deployment aliases with their owners.
3. [ ] List known unapproved/internal LLM hosts and internal domains; verify wildcard boundaries.
4. [ ] Confirm model telemetry exists (gateway metadata or a verified path); do not assume DNS/SNI supplies it.
5. [ ] Configure exporter field mappings and minimize inputs; never export prompts, responses, tokens, cookies or raw query strings.
6. [ ] Review all exceptions, expiry dates and permitted rule IDs; decide whether any exception may ever suppress a denied model.
7. [ ] Run baseline, alert and allowlist fixtures plus unit tests; then run a sanitized real sample in shadow mode.
8. [ ] Record approver, review date, and policy version outside this template in your change-control system.

## Copyable exception template

```json
{
  "id": "REPLACE_ME: unique change-ticket ID",
  "hosts": ["pilot-llm.example.net"],
  "sources": ["gateway"],
  "environments": ["lab"],
  "models": [],
  "rule_ids": ["UNAPPROVED_ENDPOINT"],
  "reason": "REPLACE_ME: business reason and approver reference",
  "expires_at": "2030-01-01T00:00:00Z"
}
```

Replace the example host and use an actual future timestamp; the example is not an instruction to grant an exception. The bundled pilot example uses two separate exceptions: endpoint and a specific pilot model. An unknown model on that endpoint can still alert; an explicitly denied model is not exempted.
