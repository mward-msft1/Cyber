# ARTEX AI Defense

A Python 3.10+ standard-library, offline defensive example for identifying suspicious behavior, proposing and manually approving **dry-run** containment, and hardening exposed systems. ARTEX (AI autonomous penetration testing system) is an agentic offensive framework abused by threat actors, **not** a generic AI model or a single vendor model. It automates familiar reconnaissance, credential, and web-exploitation behaviors. This project does not implement an attack, scanner, exploit, or malicious ARTEX emulation. It never makes external network requests or performs live actions.

Primary source: [Microsoft Threat Intelligence, “What defenders need to know about ARTEX, the agentic AI framework threat actors abuse” (November 25, 2026)](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/). The descriptions below paraphrase that report; no source code or large verbatim text is included. All fixture data is nonexecutable and synthetic; no live customer data is bundled or required.

## 1. Decide scope and prerequisites

1. Use Python 3.10 or newer; check `python3 --version`. On Windows use `py -3` if `python3` is unavailable. No `pip install`, API key, cloud account, or virtual environment is required.
2. Run from `artex-ai-defense/`; all commands below assume that working directory. The optional repository tooling convention is Node.js `26.15.1` (see [.nvmrc](.nvmrc)); `nvm use` and `node --version` are optional and irrelevant to Python execution.
3. Select security, application, network, identity and incident-response owners. This is a triage/planning aid, not a complete detection product, production certification, attribution engine or guarantee of prevention. A single IOC does not prove ARTEX: default indicators can change, and behaviors overlap other offensive and legitimate tools.
4. Use [CUSTOMER-INPUTS.md](CUSTOMER-INPUTS.md) for explicit placeholders. Start with synthetic inputs; real data requires authorization, minimization, access control and a local export process.

## 2. Run the offline fixtures

```bash
python3 defense.py detect --as-of 2026-11-25T12:00:00Z --input fixtures/safe.jsonl
python3 defense.py detect --as-of 2026-11-25T12:00:00Z --input fixtures/weak.jsonl
python3 defense.py detect --as-of 2026-11-25T12:00:00Z --input fixtures/suspicious.jsonl
python3 defense.py detect --as-of 2026-11-25T12:00:00Z --input fixtures/allowlist.jsonl
python3 defense.py --help
python3 -m unittest discover -s tests -v
```

| Fixture | Expected result | Exit |
| --- | --- | ---: |
| [safe.jsonl](fixtures/safe.jsonl) | 9 benign events, no findings | 0 |
| [weak.jsonl](fixtures/weak.jsonl) | 2 `observe` findings, confidence 8 each, no actions; default agents alone are not proof | 0 |
| [suspicious.jsonl](fixtures/suspicious.jsonl) | 20 synthetic events, 1 `containment_review` group, confidence 100 and 10 distinct signals | 1 |
| [allowlist.jsonl](fixtures/allowlist.jsonl) | 8 approved scanner web events suppressed; the same source on another asset is `observe`, and endpoint shell evidence remains `review` | 1 |

Exit `0` means no `review` or `containment_review` findings (including empty input); exit `1` means at least one such finding; exit `2` means invalid input/policy/usage or I/O failure. Errors go to stderr without a report on stdout. For pipelines capture the process status before piping. `--input` may be repeated; `--input -` reads stdin once, for example `cat fixtures/safe.jsonl | python3 defense.py detect --input -`. Use `--output findings.local.json` to write JSON instead of stdout; input and policy cannot be overwritten. `.gitignore` excludes local policy/telemetry/report names ending in `.local.*`.

## 3. Configure policy and sanitized input

1. Copy [policy.example.json](policy.example.json) to `policy.local.json` and pass `--config policy.local.json`. Edit organization, environment, owner, thresholds, weights and scanner allowlist; the example is not authorization. Policy and event IDs are synthetic by default. Do not commit local policy with private identifiers.
2. Provide UTF-8 JSONL, one object per line; empty lines are ignored. Each event needs `source`, `kind`, `timestamp` (ISO-8601 with timezone), `event_id` (globally unique), and at least one of `campaign`, `asset`, `actor`, `source_ref`. Fields not listed below are rejected, including raw headers, requests, command lines, bodies, tokens and credentials. Inputs are limited to 1 MiB per file/stdin stream; duplicate JSON object keys and duplicate event IDs fail explicitly.
3. Grouping uses the first present key in this order: `campaign`, `asset`, `actor`, `source_ref`. For cross-domain correlation, supply the same explicit `campaign` to all related events, or consistently use the same `asset` across feeds. Do not mix campaign and asset-only records expecting automatic join: this example does not perform graph resolution. Keep a stable pseudonymous `source_ref` on WAF records; WAF bursts are counted per source, not across distinct clients on a shared asset. WAF `source_ref` must be present for a burst; absent source still allows weak-indicator observation. Do not assume `source_ref` identifies an individual; it can be a trusted client identifier.
4. For WAF `web/request`, use `method`, sanitized query-free `path`, optional `variant` (a category like `syntax-a`, never a payload), `status` and `user_agent`. `method` is normalized to uppercase. WAF paths must start with `/`; paths must not contain `?`, `#`, `\` or `%`; do not include raw query strings or encoded payloads. Distinct `(method, path, variant)` shapes and event volume within the window are used, not WAF rule names or raw attack strings.
5. For `endpoint`, use `kind`: `process` (`parent`, `process`), `file_change` (`path`, `location=web` or a web path), `file_read` (`path`, optional `sensitive` boolean), or `outbound` (`destination`, `expected=false`). Export normalized filenames/paths and destination labels, not command lines or destination secrets. Endpoint paths may use `/` or a sanitized Windows drive such as `C:/...`; convert backslashes to forward slashes. The web-server/shell, script-extension, sensitive file and outbound checks are explicit heuristics, not exhaustive OS coverage.
6. For `identity`, use `sign_in_failure` (optional `outcome=failure`), `credential_addition` (optional `credential_type`), or `privilege_change` (`privileged=true` for privileged changes). Sign-in failures are counted within the window; a single failure is not an alert. For `cloud`, use `control_plane`, `secret_access`, or `permission_mapping` (`operation`, optional `sensitive=true`). `control_plane` and `secret_access` always signal; `permission_mapping` only signals when explicitly `sensitive=true`.
7. Example event: `{"source":"endpoint","kind":"process","timestamp":"2026-11-25T10:00:25Z","event_id":"example-1","asset":"demo-web","parent":"php-fpm","process":"sh"}`. Keep private field values out of publicly shared output; it is a sanitized event export, not a guarantee that submitted fields are safe.

## 4. Interpret explainable signals and confidence

1. The detector evaluates rolling windows up to `window_seconds` (default 300), inclusive of both endpoints. The highest-scoring window per group is emitted (ties favor more signals, then more events, then the earliest window). Evidence includes normalized event fields and event IDs; rules list IDs and fixed explanations. The output is deterministic for identical input, policy and `--as-of`, irrespective of input order. It does not maintain a historical state or join separate runs.
2. Default WAF burst: at least 8 requests and 4 distinct shapes from the same source within the window; score 45. `artex-enrich/*` and `norma/*` are weak indicators (score 8, never a standalone alert); do not use literal agent matching as a block rule. A web-server process spawning a shell scores 45; new/modified web scripts 25; sensitive credential/key reads 30; unexpected outbound 35; 5 identity failures 25; credential addition 35; privileged change 45; cloud control-plane/secret access or sensitive mapping 25. Weights are additive, capped at 100, and configurable. A score is not a probability, severity, or proof of attribution.
3. Status is `observe` below 40, `review` from 40, and `containment_review` from 70. Weak agents alone are `observe` with no action proposals. `review` may propose actions, but they cannot be approved through the CLI until containment threshold is reached; escalate manually under your incident process if warranted. The example reports a single best window; it does not claim to catch every stage or repeated attempts across separate windows.
4. False-positive controls: approved scanner entries require explicit `approved=true`, exact `source_ref`, optional exact asset list (empty means all assets), expiry later than both the event timestamp and `--as-of` (UTC, current time by default), and a ticket/reason. They suppress **web events only**, not endpoint, identity or cloud evidence. An expired/unapproved/wrong-asset scanner is not suppressed. Review scanner scope and expiry with the owner; keep a change ticket, test benign traffic, and do not blanket-allow an asset or user agent. Monitoring and deployment tools can legitimately spawn shells or modify web files.
5. The output includes a `suppressed` list of event IDs and allowlist IDs. Preserve event evidence separately under incident controls; do not paste secrets or private hostnames into public reports. Consider telemetry gaps, timezone errors, noise, changed defaults, other frameworks, authorized testing and legitimate automation before escalation.

## 5. Propose and manually approve containment safely

```bash
python3 defense.py plan --as-of 2026-11-25T12:00:00Z --input fixtures/suspicious.jsonl
python3 defense.py plan --as-of 2026-11-25T12:00:00Z --input fixtures/suspicious.jsonl --group asset:demo-web --approve isolate_asset --approve restrict_egress --ticket INC-DEMO-123 --approver demo-analyst
```

1. The plan reports proposed action IDs, descriptions, `mode=dry-run`, `requires_manual_approval=true`, and `approved=false` by default. `--dry-run` is accepted explicitly but is always enforced. Evidence preservation is a proposal, not an executable action; it is not eligible for CLI approval.
2. CLI approval is a manual record only: it requires an exact group, one or more repeatable `--approve` action IDs, incident `--ticket`, and named `--approver`. It rejects missing/unknown actions, duplicate actions, wrong groups, and groups below the containment threshold. It does not authenticate the approver or replace a real change/incident system; independently verify authorization and ticket in your environment.
3. Eligible proposals are `review_waf`, `restrict_egress`, `isolate_asset`, `disable_identity` and `review_cloud`, only when their corresponding signals are present. They are not executed, and there is **no live, execute, cloud, destructive or network mode**. `--execute` and `--live` are rejected. Have authorized EDR, WAF, network, identity and cloud operators perform actions separately only after impact review and evidence preservation.
4. Incident command decides order and scope. Preserve WAF, EDR process trees, identity/cloud audit logs and relevant artifacts with timestamps, hashes and chain of custody; avoid deleting files or rotating credentials before preserving evidence unless containment urgency is explicitly approved. Investigate potentially affected accounts, sessions, assets and secret stores; confirm business impact before isolation, disabling identities or egress changes. Reassess subsequent telemetry for renewed attempts and new paths after containment. Record decisions and rollback/restore paths.

## 6. Apply protection and hardening

| Area | Concrete checklist |
| --- | --- |
| Internet exposure | Inventory owned internet-facing hosts/APIs; remove unused exposure; patch and remediate known vulnerabilities; prioritize exposed paths to sensitive data or privileged identities. |
| WAF and rate limiting | Tune WAF in detection mode with owner-approved benign traffic and scanners; then switch to prevention, enable rate limits and bot protections; enforce API authentication, object-level authorization and limits. Retest after tuning and monitor false positives. |
| Endpoint and egress | Run EDR on exposed servers (including Linux), maintain blocking/tamper protection and web-shell controls where supported; restrict outbound destinations from web servers to approved dependencies; alert on unexpected egress. |
| Identity | Require phishing-resistant MFA for administrators and expand to users; disable legacy authentication; use risk policies, smart lockout and password protections; restrict service-principal sign-ins and monitor credential addition/privileged role changes. |
| Secrets and least privilege | Keep secrets out of code; use managed identities where possible; rotate/invalidate exposed secrets; scope service-principal and managed-identity RBAC to minimum operations and resources; control app registration/consent and use time-bound privileged access. |
| Cloud and lateral movement | Protect Key Vault and storage, restrict public access, disable unnecessary basic/local auth, use cloud workload protections, rotate reusable local/service credentials, and limit management ports and lateral paths. |
| Automatic disruption and incident response | Evaluate and enable Microsoft Defender XDR automatic attack disruption when authorized, with asset scope, exclusions and operational impact reviewed; enable automated investigation/response where appropriate. Establish owners, incident escalation, evidence custody, containment, recovery and post-incident verification. |

For Microsoft-specific implementation links, see the primary report’s [mitigation and protection guidance](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/#mitigation-and-protection-guidance). The detector does not configure these controls.

## 7. Validate and roll out

1. Run `python3 -m unittest discover -s tests -v` and `python3 -m py_compile defense.py tests/test_defense.py`. The repository also runs all project tests from its [root README](../README.md).
2. Run `python3 defense.py detect --input fixtures/safe.jsonl --input fixtures/weak.jsonl` to see separate groups and weak evidence; repeat with the allowlist fixture to check scope.
3. Validate sanitized historical exports with owners in shadow mode; tune thresholds and explicit scanner allowlists; verify event IDs, clocks, grouping and field coverage. Do not treat silence as safety: missing feeds, encrypted traffic, changed indicators, novel behavior and shared assets can cause gaps.
4. This offline tool does not discover assets, inspect payloads, perform prevention, resolve identities across feeds, guarantee coverage, provide persistent state, certify production readiness, or make attribution decisions. It retains event data in memory for each run and is limited to one best window per group; use separate reviewed systems for scale, historical state and live response.
5. For public sharing, use [LINKEDIN.md](LINKEDIN.md), replace placeholders and remove private data. Do not claim measured coverage, guaranteed protection, or that a single IOC proves ARTEX.
