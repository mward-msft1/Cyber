# Shadow AI Detector

An offline, defensive Python 3.10+ project that flags unapproved LLM endpoints and observed model usage from sanitized proxy, DNS, and gateway telemetry. It is a review aid, not a blocking product or a guarantee of complete network visibility. It uses only the Python standard library, makes no outbound requests, and never requires API keys or a cloud service.

## 1. Decide what to deploy and what to protect

1. Start on a laptop or a controlled workstation with Python 3.10 or newer. No package installation, virtual environment, or network access is required. Do not run it as root.
2. Use synthetic fixtures first. For real telemetry, obtain authorization, follow local policy, and minimize fields before exporting. Keep output access-controlled; host, source ID, and model can still reveal sensitive business activity.
3. Choose a security owner and an application/network owner. Document review, escalation and exception expiry in [CUSTOMER-INPUTS.md](CUSTOMER-INPUTS.md).
4. Use [config/customer-config.json](config/customer-config.json) as an explicit customer-editable template. It contains fictitious organization/environment/review values and example policy; it is **not** production approval. No finding here constitutes proof of misuse.

## 2. Get and inspect the project

1. Download or clone the repository using your normal approved process, then open a terminal in `shadow-ai-detector/`. All commands below assume this working directory.
2. Check Python: `python3 --version`. If `python3` is not available, try `python` (Windows: `py -3`). If the default is below 3.10, select an installed supported interpreter explicitly, such as `python3.13 --version`, and substitute that executable for `python3` in all commands.
3. Inspect `shadow_detector.py`, `config/customer-config.json`, and the three JSONL files in `fixtures/`. The fixtures are synthetic and contain clearly marked fake prompt/query values to verify they do not leak.
4. No third-party dependencies are used. The script does not resolve DNS, contact providers, fetch allowlists, or call LLM APIs.
5. Node.js 26.15.1 (LTS) is the standard for tooling and CI; it is optional for running these Python examples and tests. If you use nvm, run `nvm use` in this folder, then `node --version` to verify `v26.15.1`. No npm installation is needed.

## 3. Run the baseline and alert scenarios

1. Run the baseline (expected exit `0`):

   ```bash
   python3 shadow_detector.py --as-of 2026-01-15T12:00:00Z --input fixtures/baseline.jsonl
   ```

   Expected: 7 events, 5 approved-endpoint events, 3 approved-model events, 2 LLM events without a model, 0 active findings, 2 suppressed findings. Approved endpoint traffic is not an alert merely because it was observed. The pilot endpoint and its model are separately allowlisted in the example.

2. Run the alerts (expected exit `1`):

   ```bash
   python3 shadow_detector.py --as-of 2026-01-15T12:00:00Z --input fixtures/alerts.jsonl
   ```

   Expected: 9 events, 10 active findings: 5 `UNAPPROVED_ENDPOINT`, 3 `UNAPPROVED_MODEL`, 2 `DENIED_MODEL`; 1 IP-only record skipped. It includes unapproved Groq/Mistral/Cohere/internal/pilot endpoints, an unapproved OpenAI model, a globally denied model, an internal LLM endpoint, and an unknown external host (not flagged under the default policy). The DNS event intentionally contains a fake model; it is ignored.

3. Inspect scoped exceptions (expected exit `1`, because other records are not exempt):

   ```bash
   python3 shadow_detector.py --as-of 2026-01-15T12:00:00Z --input fixtures/allowlist.jsonl --include-suppressed
   ```

   Expected: 5 events, 3 active findings and 4 suppressed findings. The example gateway/lab pilot exceptions suppress its endpoint and `pilot-model` rules; proxy source, production environment, and an unlisted pilot model are not exempt. The final gateway/lab event without a model still suppresses only the endpoint rule. `--include-suppressed` emits a `suppressed` JSON array with `allowlist_id`; without it, only the summary count is shown. The event timestamp does not control exception expiry; current UTC or `--as-of` does. To see exact expiry behavior (expected exit `1`, 7 active findings, 0 suppressed):

   ```bash
   python3 shadow_detector.py --as-of 2030-01-01T00:00:00Z --input fixtures/allowlist.jsonl
   ```

4. Try CSV (expected exit `1` for alerts):

   ```bash
   python3 shadow_detector.py --input fixtures/alerts.jsonl --format csv --output findings.csv
   ```

   CSV includes findings only (plus suppressed findings when requested), not summary or review policy. CSV is UTF-8 with a header, and formula-like leading characters in field values are escaped. Use `--output -` or omit it for stdout. Do not write output to an input path; output files are overwritten.

5. See help and run tests:

   ```bash
   python3 shadow_detector.py --help
   python3 -m unittest discover -s tests -v
   ```

   Exit codes: `0` = no active findings (including an empty input); `1` = one or more active findings; `2` = invalid configuration/input, I/O error, or command usage. Suppressed findings alone return `0`. Findings output is not emitted for invalid input; errors go to stderr, without raw event contents. For shell pipelines, capture the detector exit status before piping to another command. To combine sources, repeat `--input` (or pipe JSONL and use `--input -`); an optional `--source proxy|dns|gateway` fills in a missing event source, not an explicit mismatched source. The detector reads each JSONL record line-by-line and rejects a record exceeding 64 KiB (65,536 UTF-8 bytes, including its line ending); policy files are limited to 1 MiB (1,048,576 UTF-8 bytes). Duplicate JSON object keys and nesting beyond 128 containers are rejected.

6. Read stdin and explicitly use the stdout destination (expected exit `0`):

   ```bash
   cat fixtures/baseline.jsonl | python3 shadow_detector.py --as-of 2026-01-15T12:00:00Z --input - --output -
   printf '%s\n' '{"host":"api.openai.com"}' | python3 shadow_detector.py --source proxy --input -
   ```

## 4. Customize for your organization

1. Copy the template before editing for a real environment:

   ```bash
   cp config/customer-config.json config/my-policy.json
   python3 shadow_detector.py --config config/my-policy.json --input fixtures/baseline.jsonl
   ```

   The copy and baseline run both succeed (baseline exits `0`). Alternatively edit `config/customer-config.json` directly in your private copy. `--config` selects a file; otherwise the bundled template is used.

2. Fill in the exact placeholders in [CUSTOMER-INPUTS.md](CUSTOMER-INPUTS.md). Set `organization` and `environment`; identify each approved provider, its exact hostnames (and narrow wildcard patterns only if owned/understood), allowed model IDs, denied models and aliases. Replace example Azure and pilot hosts. Set `review_policy` owner, SLA, escalation, exception process, evidence minimum and false-positive actions.
3. Set `internal_domains`: an exact internal domain matches itself and its subdomains; `*.domain` matches subdomains only, not the apex. Add owned/managed internal LLM hosts to `known_llm_endpoints` if they must be flagged when unapproved; explicitly known entries are checked before internal exclusions. Add only actual LLM hosts to known lists. The AWS examples use exact Bedrock hosts, not `*.amazonaws.com`; add your regions and dedicated endpoints explicitly. Google Vertex `aiplatform.googleapis.com` is shared by LLM and non-LLM services and is intentionally omitted from hostname-only detection; add only when policy or model/path evidence makes it appropriate.
4. Set `denied_models` globally and optional provider `denied_models`. Model matching is case-insensitive; alias targets are canonical IDs. An empty `allowed_models` with `allow_unlisted_models: false` flags every observed model (fail closed). Set `allow_unlisted_models: true` only if policy intentionally permits unlisted models; explicit denials still alert. Do not approve an endpoint solely because it is a popular provider.
5. Leave `flag_unknown_external_hosts: false` initially to avoid broad alerts for ordinary external traffic. Set it to `true` only for a pre-filtered LLM-candidate feed or a controlled environment; `UNKNOWN_EXTERNAL_ENDPOINT` is a triage lead, not proof of LLM use. Unknown external hosts with an explicitly observed model still produce `UNAPPROVED_MODEL` under the default policy.
6. Configure field mapping in `fields` (defaults: `source`, `timestamp`, `event_id`, `source_id`, `environment`, `host`, `url`, `path`, `model`). Dotted paths map nested objects, e.g. `request.host`. `fields_by_source` can override fields except `source` per `proxy`, `dns`, or `gateway`; `source` is read from the global mapping, or provided with `--source` when missing. `source_id` should be a stable pseudonym or a team-approved asset ID; do not use email, names, raw IPs or secrets without an approved need.
7. Add scoped `allowlist` entries only with an ID, hosts, reason, expiry and explicit `rule_ids`. Optional `sources`, `environments` and `models` constrain exceptions; empty arrays mean unrestricted for that dimension. For a model-specific exception, use the canonical model ID (aliases are resolved first for approved providers). An exception never changes the policy; `DENIED_MODEL` should not be exempted without explicit approval. Expiry is exclusive: at or after the timestamp it is inactive. Set `--as-of` only for reproducible tests; production uses current UTC.
8. For approved providers that expose an identifier in a path, configure `model_path_patterns` as Python regular expressions with a named `(?P<model>...)` capture. The bundled Azure example extracts a deployment ID and maps `my-mini-deployment` to `gpt-4o-mini`. A deployment alias is **not** the underlying model without a verified mapping; remove the pattern/alias or treat the alias as an approved identifier only if that is your policy. Proxy/gateway path extraction is opt-in per approved provider; DNS never extracts models. The raw path/query is never exported.

## 5. Prepare and feed sanitized telemetry

1. Export one UTF-8 JSON object per line (JSONL); empty lines are ignored. Keep a separate sanitized export for this detector. The project does not enforce upstream collection minimization: configure your exporter to discard raw prompts, responses, headers, tokens, cookies, query strings, user identifiers and unrelated fields before they reach this tool. A field may be present in input and ignored; it is still read into process memory, so never send real secrets or prompts.
2. Canonical example (all values synthetic):

   ```json
   {"source":"gateway","timestamp":"2026-01-15T10:00:00Z","event_id":"example-1","source_id":"gateway-01","environment":"lab","host":"api.openai.com","model":"gpt-4o-mini"}
   ```

   `source` and a destination are operationally required for classification; `host` (ASCII DNS name/Punycode, not scheme/path) or an absolute `http(s)` `url` supplies it. Host may include a port; URL userinfo (`user:password@host`) is rejected. If both are supplied, hosts must agree. `url` may be provided to extract host/path; only the host and an explicitly configured model capture are output, never URL/query/raw path. Prefer supplying `host` plus a query-free `path` when needed; `path` must start with `/` and must not include `?` or `#`. DNS query names can be mapped to `host`. Optional `timestamp` must be ISO-8601 with timezone; event ID, source ID and environment are optional. Missing destination is counted and skipped; IP-only destinations are counted and skipped unless explicitly listed as an approved/known host. Bare `host` values that are IP literals are not resolved or attributed to providers; wildcard IP patterns are invalid.
3. Proxy data: export normalized destination hostname or TLS SNI when no HTTP host is visible; record that choice in your mapping documentation. SNI is a TLS handshake signal, not proof of the HTTP Host/header or an application request. Proxies with decrypted/authorized HTTP visibility may provide host; model is only reliable if separately observed in approved gateway metadata or explicitly verified path extraction.
4. DNS data: export queried name as `host`. DNS proves a lookup, not a connection, endpoint call, model use, or prompt. DNS answers/response codes are not used, and a model field in DNS input is deliberately ignored. DNS-only detections are lower-confidence; validate with a proxy/gateway before escalation.
5. Gateway data: export a sanitized model ID explicitly observed in gateway metadata (for example, a model field in a trusted structured request record). Do not export bodies, headers, tokens or prompts. Do not infer the model from `/v1/chat/completions`, `/v1/messages`, SNI, DNS, or an arbitrary URL. Where models are not visible, the summary reports `llm_events_without_model`.
6. Run your policy against sanitized input:

   ```bash
   python3 shadow_detector.py --config config/my-policy.json --input /secure/export/proxy.jsonl --input /secure/export/gateway.jsonl --output findings.json
   ```

   `/secure/export/...` is an illustrative placeholder: substitute authorized sanitized exports at your own paths; the example is not runnable without those files. Review a few records with an owner before enabling routine processing. Record the integration mode (manual, scheduled offline job or SIEM export); no integrations or credentials are bundled.

## 6. Interpret, triage and roll out

1. Output JSON: `schema_version`, organization/environment, `review_policy`, `summary`, and `findings`. Each finding includes rule, severity, title, reason, recommendation and only selected event metadata (`event_id`, `timestamp`, `source`, `source_id`, `environment`, `host`, `provider`, `model`). Explicit exceptions add `allowlist_id` only in suppressed output.
2. `UNAPPROVED_ENDPOINT` (high): known LLM host but not in approved endpoints. `UNKNOWN_EXTERNAL_ENDPOINT` (medium): opt-in broad rule for an unlisted external host; not LLM proof. `DENIED_MODEL` (high): explicitly denied globally/per provider. `UNAPPROVED_MODEL` (medium): an observed model is unapproved for the endpoint or the endpoint itself is unapproved. An event can produce an endpoint and a model finding; totals count findings, not unique hosts/users. `approved_model_events` counts events matching an explicit model allowlist, not merely permitted by `allow_unlisted_models`.
3. Prioritize high-severity findings, verify asset ownership and the policy, and corroborate DNS with proxy/gateway data. Gateway model evidence and policy references matter; do not request raw prompts. Record evidence in an approved system and follow your documented SLA/escalation. Approved traffic and missing-model counts are context, not success metrics.
4. Roll out in stages: (a) run fixtures and unit tests; (b) shadow-mode on sanitized historical exports; (c) tune exact host lists and aliases with owners; (d) route output to a restricted location and review daily; (e) only after agreement, have a separate existing control enforce policy. This detector never blocks traffic. Keep exception expiry short and audit suppressed output periodically.
5. For repeat runs, preserve a timestamped sanitized output and policy version in a controlled location. The tool does not deduplicate repeated telemetry or correlate DNS and proxy events into sessions; repeated records may create multiple findings. Output is deterministic for identical input, policy and `--as-of`.

## 7. Troubleshoot and limitations

| Symptom | Action |
| --- | --- |
| Exit `2` / `invalid JSON` | Check each nonempty line is a complete JSON object, not a JSON array or pretty-printed multi-line object. Error includes input path/line and record index, not the raw line. |
| `source` error | Map the telemetry source field, add source to each line, or pass `--source` when the field is absent. Only `proxy`, `dns`, and `gateway` are supported. |
| No findings on a known service | Check exact host spelling, wildcard scope, and whether it is approved. `*.example.com` matches subdomains, not the apex. Known hosts are examples, not an exhaustive catalog. |
| Unknown endpoint not flagged | Default is conservative for unknown external hosts. Add a verified LLM host to `known_llm_endpoints` or use opt-in `flag_unknown_external_hosts` on a pre-filtered feed. |
| Model never appears | DNS and ordinary TLS SNI cannot reveal it. Export explicit gateway model metadata or a verified approved-provider path mapping. An OpenAI generic `/v1/chat/completions` or Anthropic `/v1/messages` path has no model ID. |
| Approved Azure traffic flagged | Verify resource hostname and deployment alias mapping; deployment names are not guaranteed to identify a model. A global model deny still wins. |
| Allowlist not suppressing | Check exact expiry (UTC), source, environment, host pattern, rule ID and optional canonical model. Use `--as-of` for reproducible samples and `--include-suppressed` for audit. |
| Generic AWS or internal host false positive | Do not add broad `*.amazonaws.com`; use exact Bedrock endpoints. Internal domains are excluded from unknown-host heuristics unless explicitly known, but explicit model evidence can still be flagged on an unapproved host. |
| IP-only or missing host | IP-only events are skipped unless explicitly listed; host attribution is not inferred from IP, and DNS resolution is never attempted. Missing destination is counted and skipped. |
| CSV appears altered in a spreadsheet | Leading formula characters are escaped in CSV for safety; JSON preserves the sanitized input field. Use a restricted destination and avoid opening untrusted CSVs in a privileged environment. |

This detector only sees telemetry supplied to it. It cannot discover encrypted traffic without DNS/SNI/endpoint visibility, identify model use from DNS or SNI alone, enumerate all vendors, detect direct/indirect prompt attacks, inspect prompt content, or prevent network activity. It cannot infer HTTP Host from SNI alone; a wildcard or shared CDN can misattribute destinations. IP-only feeds, unobserved egress, custom domains, changed provider hosts, allowlisted traffic, and model alias drift can cause gaps. Known vendor hosts are illustrative; update from approved, locally maintained intelligence and validate before production. The detector reads JSONL line-by-line but retains findings in memory; shard large feeds if needed. No real metrics are claimed.

For a public introduction, see [LINKEDIN.md](LINKEDIN.md).
