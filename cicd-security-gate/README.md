# CI/CD Security Gate

An offline, defensive Python 3.10+ scanner for pull-request changes to agent tool schemas and scopes. It catches common over-permission and unsafe input patterns before a manifest reaches your default branch. It does not run tools, fetch remote schemas, call LLMs, or require packages or secrets.

## 1. Decide what to protect

1. Start with one repository and identify agent/tool manifests in JSON or YAML. If a manifest has an arbitrary filename, it must contain a recognizable top-level key (`agents`, `agent`, `tools`, `functions`, `allowed_tools`, `agent_tools`, `scope`, `scopes`, `permissions`, `allowed_scopes`, `required_scopes`, or `agent_scopes`).
2. Inventory each tool name, scope, and URL host that is actually approved. The sample policy is illustrative, not an organizational approval. The `api.example.com` hostname is a demonstration value.
3. Decide whether findings should initially warn or block. The shipped threshold is `high`; medium findings remain visible. For rollout, optionally set `fail_on` to `none` temporarily, then move to `high` (or `medium` for stricter teams).
4. Read [CUSTOMER-INPUTS.md](CUSTOMER-INPUTS.md) before copying this into a production repository. The project is intended as a public template; see [LINKEDIN.md](LINKEDIN.md) for sharing copy.

## 2. Install locally

1. Use Python 3.10 or newer and Git if you want PR-base diff mode. No dependency installation is required.
2. Copy this entire `cicd-security-gate/` folder into your repository. Keep `gate.py` and `policy.json` together; the CLI defaults to the policy next to the script.
3. From your repository root, run `python3 --version` and `python3 cicd-security-gate/gate.py --help`. On Windows, use `py -3` instead of `python3`.
4. Keep `policy.json` in version control and require security/owner review for changes. The workflow below reads the trusted base-branch copy, not a PR-controlled copy.
5. Node.js 26.15.1 (LTS) is the standard for tooling and CI; it is optional for running these Python examples and tests. If you use nvm, run `nvm use` in this folder, then `node --version` to verify `v26.15.1`. No npm installation is needed.

## 3. Run the local demo

From this project's parent repository root:

```bash
python3 cicd-security-gate/gate.py --repo cicd-security-gate examples/safe-agent.json examples/safe-agent.yaml
python3 cicd-security-gate/gate.py --repo cicd-security-gate examples/unsafe-agent.json examples/unsafe-agent.yaml
python3 cicd-security-gate/gate.py --repo cicd-security-gate --format json examples/unsafe-agent.json
python3 -m unittest discover -s cicd-security-gate/tests -v
```

The safe examples exit `0`; the unsafe examples exit `1` and show high-severity shell, wildcard, permission and/or URL findings. The bundled expired exception emits a warning even on safe scans; it is deliberately expired and never suppresses findings. Remove it when you configure your own policy. The examples are not production policy.

## 4. Customize policy and manifests

1. Edit `policy.json`. `version` must be `1`. Use exact, case-sensitive tool/scope names from your manifests. Patterns in permission and parameter lists are case-insensitive `fnmatch` globs; `*` by itself in `dangerous_permissions` matches only the literal `*`, not all values. Use `**` if you intentionally want every permission to match.
2. Set `approved_tools`: explicit tool names. Names in agent `tools` lists and named tool definitions are checked. Unknown tools produce `TOOL_NOT_APPROVED`. There is no implicit approval through nesting or description text.
3. Set `approved_scopes`: explicit scopes. `scopes` / `permissions` lists and permission maps are checked. Wildcards `*`, `?` and bracket syntax in a scope are always flagged; grant explicit names instead. A scope can be an arbitrary organization-specific name, e.g. `repo:read`. Mapping values are normalized as `key:value`, including nested maps or lists; a boolean `true` is represented as `key`, and `false`/`null` entries are ignored. You can explicitly approve `contents:read`, not `contents:write`.
4. Set `dangerous_permissions`: permission patterns that deserve review even when listed as approved. The default includes `admin`, `shell`, `execute`, `delete:*`, `secrets:*`, and `write:*`. Set `sensitive_tool_patterns` for names/actions, e.g. `delete*`, `admin*`, `*secret*`. These are heuristic names, not proof of an action's behavior.
5. Set `shell_parameter_patterns` and `network_parameter_patterns` to parameter names that must not accept unrestricted data. Defaults include `command`, `cmd`, `shell`, `script`, `argv`, `url`, `uri`, `endpoint`, and `callback_url`. Property names are normalized from hyphens to underscores; matching is case-insensitive.
6. Set `approved_url_hosts` to lowercase hostnames only (no scheme, port, credentials, path or wildcard). URL literals must use HTTPS, an exact host, and no credentials or nonstandard port (443 is accepted). URL property schemas may use an enum/const of approved HTTPS URLs or an anchored, Python-compatible regex with `type: string`. Example: `^https://api\\.example\\.com/` in JSON (escaped dot and a slash after the host); this prevents `api.example.com.evil`. The scanner recognizes the literal approved host and a slash or an explicit slash/end boundary immediately after it; a top-level regex alternative (`|`) is rejected, since it could allow another host. `format: uri` alone is insufficient.
7. Shell/command property schemas may use a `const` or nonempty `enum` of fixed values without shell interpolation or common shell/command launchers. Arbitrary strings and interpolated shell syntax are flagged. A tool with a top-level executable `command`, `shell`, `cmd`, `script`, `exec` or `execute` field is flagged; prefer a named, narrowly implemented tool. Fixed values are not a semantic guarantee: still inspect commands and run-time execution.
8. Tool schemas are read from `inputSchema`, `input_schema`, `parameters` or `schema`, including standalone named tool objects. Prefer explicit `type: object`, `properties`, `required`, and `additionalProperties: false`. Nested objects, array `items`, `oneOf`/`anyOf`/`allOf`, and local `#/...` references are traversed. The scanner follows local references in the same manifest (including escaped JSON Pointer segments and array indices) and flags missing, cyclic or external references; it never fetches them. Boolean `false` schemas are closed; `true`/empty schemas are flagged. The scanner does not perform complete JSON Schema validation.
9. Configure `severity` overrides and `fail_on`. Allowed severities: `info`, `low`, `medium`, `high`, `critical`; `fail_on` also accepts `none`. Only unsuppressed findings at or above the threshold fail. The CLI override `--fail-on` is useful for local triage; the workflow does not pass it.
10. For a false positive or temporary exception, add an entry with `id`, `rule`, `path`, `owner`, `expires` (`YYYY-MM-DD`, inclusive UTC), and `reason`. Optional `target` matches the exact dotted target shown in output, or a glob such as `agents.*.tools.*`. `path` is a case-sensitive repository-relative glob; `*` can match `/`. Exceptions match all targets in that path if `target` is omitted. Keep paths and targets narrow. Entries must have unique IDs and a real owner; expired entries are ignored with a warning and never fail by themselves. A matching active entry suppresses only that one rule and remains visible in output.

### Rules and default severities

| Rule | Default | Meaning |
| --- | --- | --- |
| `SCOPE_WILDCARD` | high | Scope contains wildcard syntax |
| `SCOPE_NOT_APPROVED` | medium | Scope is absent from the allowlist or malformed |
| `DANGEROUS_PERMISSION` | high | Scope/permission matches a dangerous pattern |
| `TOOL_WILDCARD` | high | Agent tool list contains wildcard syntax |
| `TOOL_NOT_APPROVED` | medium | Unknown tool name or invalid declaration |
| `SENSITIVE_TOOL` | high | Tool name or action matches a sensitive pattern |
| `SCHEMA_MISSING` | medium | Named tool has no inspectable schema |
| `SCHEMA_UNCONSTRAINED` | medium | Open/empty schema, object, or nested item |
| `SHELL_INPUT` | high | Unrestricted shell/command input or raw command |
| `NETWORK_INPUT` | high | Unapproved URL input/endpoint or opaque remote tool |
| `SCHEMA_REFERENCE_UNRESOLVED` | medium | External, missing or cyclic reference |

## 5. Scan local files or PR changes

1. `python3 cicd-security-gate/gate.py --repo . path/to/agent.json path/to/tools/` scans explicit files/directories. Paths are relative to `--repo`; absolute paths inside it are also accepted. With no paths and no base it scans `--repo` recursively.
2. `python3 cicd-security-gate/gate.py --repo . --pr-base origin/main` scans added/copied/modified/renamed/type-changed paths from `origin/main...HEAD` (merge-base to current `HEAD`). Deleted files are excluded. It scans the current working-tree contents for those paths, not a committed snapshot. Ensure the local base exists; fetch it first if needed. `--pr-base` can be combined with explicit paths to union the selections.
3. Use `--format text` (default), `--format json` (machine-readable), or `--format github` (workflow commands/annotations). GitHub annotations point to line 1; findings also identify dotted field targets and suppressed exceptions are emitted as notices. JSON contains `version`, `failed`, `fail_on`, `scanned`, `skipped`, `findings`, `suppressed` and `warnings`; scan errors have `version` and `error`.
4. Exit codes: `0` = no findings at/above threshold (including empty scan); `1` = unsuppressed findings at/above threshold; `2` = operational/configuration/parse error. Missing explicit paths, invalid policy, known manifest parse errors, and Git failures return `2`. No `--fail-on` value suppresses exit `2`.
5. Candidate files are `.json`, `.yaml`, `.yml`. Filename hints include `agent`, `tool`, `function`, `mcp`, and `manifest` separated by `.`, `_`, `-` or `/`; these are case-insensitive. Generic files are scanned if their top-level structure has a recognized key. Files with unknown structure are skipped; generic files with unsupported/invalid syntax are skipped with a warning unless an explicit file or recognizable manifest keys are present. Explicitly targeting the file makes invalid syntax an error. Hidden paths and `__pycache__` are skipped in directory recursion; symlinks are never followed (explicit symlinks are warned). Files larger than 2 MB and nesting deeper than 60 levels are limited; known manifest files over the size limit fail, and excessive schema depth is a finding.
6. The supported YAML subset includes nested mappings, sequences (including indentless sequences), quoted strings, comments, basic scalars, and one-line flow lists/maps. It does not support anchors, aliases, tags, custom directives, block scalars, or multiple documents. Use quoted strings for descriptions and avoid YAML-only features; convert unsupported formats to JSON or provide a JSON export. Invalid known manifests fail closed.

## 6. Install in a customer GitHub repository

1. Merge/copy the gate folder and a reviewed `policy.json` to your default branch first. The example workflow reads scanner and policy from that base; it cannot bootstrap itself from an unmerged feature branch. Afterward, copy [the example workflow](.github/workflows/security-gate.yml) to `.github/workflows/security-gate.yml` in that repository.
2. The workflow triggers `pull_request`, grants only `contents: read`, and does not use `pull_request_target`, secrets, write tokens, `pull_request_review`, `issues: write`, or external services. It checks out the base copy to `trusted` and the PR head to `candidate`; it runs only the trusted scanner and policy. It verifies the exact event head SHA and fetches the base from the local trusted checkout. It never runs PR code or installs dependencies.
3. The checkout action is pinned to `actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1` (v7.0.1, action runtime Node.js 24). Immediately after the trusted checkout, `actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce` (v7.2.0, action runtime Node.js 24) reads `trusted/cicd-security-gate/.nvmrc`; the workflow prints `node --version` and asserts exact version `26.15.1` before the Python scan. The action runtime is distinct from the explicitly installed tooling/CI Node.js version. The `ubuntu-latest` hosted runner supports these actions and supplies Python 3; if your organization requires an explicit Python version, use an approved setup action or pin a runner image. No npm packages are installed. The setup action reads only trusted base configuration, not PR-controlled files.
4. Enable required status checks on the default branch and require the `gate` job. Restrict edits to `.github/workflows/` and `cicd-security-gate/policy.json` with CODEOWNERS/review requirements or repository rulesets; a PR can otherwise edit its own workflow definition, and a required check name alone is not a guarantee. GitHub organization/repository policy may require approval before workflows from first-time fork contributors execute. The template has no privileged fork execution and does not bypass that approval.
5. Open a test PR adding only a safe manifest, then another with an unsafe manifest. Confirm `gate` reports the expected result, and test the threshold/exception behavior in a temporary branch. Do not grant write permissions to “fix” a fork PR failure; read-only access and a trusted base checkout are intentional.
6. Optionally add an artifact upload using your own approved workflow policy if you need durable JSON; the template emits annotations without artifacts or secrets. Do not upload sensitive manifest content to public logs without review.

## 7. Triage findings

1. Read the `rule`, `path`, `target` and message. For `TOOL_NOT_APPROVED`/`SCOPE_NOT_APPROVED`, confirm whether the team really needs access. Prefer narrowing access; then update policy deliberately if approved.
2. For `SHELL_INPUT` or `NETWORK_INPUT`, prefer a named operation with a fixed allowlist, or a typed property constrained to approved HTTPS hosts. Do not suppress merely because an input description says it is safe.
3. For open schemas, add explicit `additionalProperties: false` and nested types. For opaque tools, provide an input schema or a reviewed exception while a wrapper is added.
4. For false positives, prefer adjusting a narrow parameter or sensitive pattern to fit your naming convention. If a temporary exception is necessary, use the exact rule/path/target, owner, expiry and reason; do not use broad globs. Re-run after expiry to verify it no longer suppresses.
5. JSON output is stable in structure and sorted by path/target/rule; `scanned` and `skipped` identify which files were inspected. A clean exit with no scanned manifests means nothing was checked; confirm explicit paths when expected manifests are missing.

## 8. Roll out and maintain

1. Run in warning-only mode (`fail_on: none`) for one review cycle; baseline existing manifests and agree on the true allowlist. Then use `high`, followed by `medium` if appropriate.
2. Review policy changes and exceptions in PRs. Review expired exceptions, ownership and defaults quarterly or at a cadence approved by your security team.
3. Run unit tests after scanner changes. Treat parse errors, missing Git refs and unknown formats as operational errors, not automatic passes. Track manifest paths or use explicit inputs if your repository names formats ambiguously.
4. Limitations: this is static manifest inspection, not a sandbox, prompt injection detector, endpoint scanner, dependency scanner, authorization engine, runtime monitor, or complete JSON Schema validator. It cannot infer permissions from arbitrary Python/JS code, MCP implementations, opaque remote tool behavior, dynamic manifests, generated tools, transitive permissions, or tool execution semantics. It does not scan deleted files or follow symlinks. Local YAML parsing is intentionally conservative. Pair it with code review, least-privilege runtime controls and separate runtime security controls.

## 9. Troubleshoot

| Symptom | Action |
| --- | --- |
| `0` but manifest not in `scanned` | Check file extension and recognized names/keys; pass the explicit path; inspect `skipped`. |
| `2` with invalid YAML | Check indentation (spaces only), anchors/tags/multidocument/block scalars; use JSON or the supported subset. |
| `2` with Git ref error | Fetch the base (`git fetch origin main`), pass the correct ref/SHA, and ensure a merge base exists. |
| Known tool unexpectedly flagged | Check exact case and spelling in `approved_tools`; check separate sensitive patterns and `action`. |
| URL flagged despite `format: uri` | Add an approved host and a restrictive anchored pattern or literal enum/const; escape dots in regex. |
| Exception ignored | Check expiry in UTC, owner, exact rule, path relative to `--repo`, and optional target glob. Expired exceptions only warn. |
| High finding does not fail | Check `fail_on` and `severity` overrides; explicit `--fail-on` overrides policy for that CLI invocation only. |
| CI passes unexpectedly | Verify `gate` is required and workflow/policy edits are protected; inspect the scanned path list and ensure the base contains the policy/scanner. |

## 10. Share and adapt

Use [LINKEDIN.md](LINKEDIN.md) as a starting point; replace placeholder organization details and link to a repository you own. Do not publish private manifests, real credentials, exception owners' personal details, or internal policy without approval.
