# Customer inputs: CI/CD Security Gate

This is a template, not a claim that the bundled defaults approve your organization's tools. Complete the following before production rollout. Bracketed placeholders are intentionally visible.

| Where | Customer input | Example / action |
| --- | --- | --- |
| `policy.json` → `approved_tools` | `[APPROVED TOOL NAMES]` | Replace `search_issues`, `read_file`, `lookup_ticket` with exact names from your runtime. |
| `policy.json` → `approved_scopes` | `[APPROVED SCOPES]` | Replace `repo:read`, `issues:read`, `tickets:read` with explicit scopes. |
| `policy.json` → `approved_url_hosts` | `[APPROVED HTTPS HOSTS]` | Replace `api.example.com`; never use wildcard hosts. |
| `policy.json` → permission/tool patterns | `[DANGEROUS PERMISSIONS / TOOL ACTIONS]` | Review default sensitive names and patterns, including organization-specific aliases. |
| `policy.json` → parameter patterns | `[SHELL / URL PARAMETER ALIASES]` | Add naming conventions such as `command_line` or `server_url` if not already covered. |
| `policy.json` → `severity`, `fail_on` | `[FAIL THRESHOLD]` | Start `high`; consider `medium` after rollout. `none` is report-only. |
| `policy.json` → `exceptions` | `[SECURITY OWNER / EXPIRY / REASON]` | Remove the expired example or replace it with a real owner, `YYYY-MM-DD`, and a narrowly scoped path/target. |
| Customer repository | `[MANIFEST LOCATIONS]` | List folders, filenames or format exports that must be scanned. Pass them explicitly if generic. |
| Customer GitHub repository | `[DEFAULT BRANCH / REQUIRED CHECK]` | The example uses the PR's base SHA; require job `gate` and protect workflow/policy edits. |
| Customer workflow | `[APPROVED ACTION SHA / RUNNER]` | Review the pinned checkout v7.0.1/setup-node v7.2.0 SHAs and Node.js 26.15.1 standard; choose an approved Python 3.10+ runner. |
| Customer security process | `[OWNERS / REVIEW CADENCE]` | Assign a security owner and policy/exception review cadence. |
| Public sharing | `[YOUR REPOSITORY URL / LICENSE / ORGANIZATION]` | Link to your public copy and provide an appropriate license/attribution before publishing. |

## Policy contract

- `version`: integer `1`.
- `approved_tools`, `approved_scopes`: arrays of nonempty strings; names/scopes are exact and case-sensitive.
- `approved_url_hosts`: array of lowercase hostname strings; no scheme, port, paths, credentials or wildcards.
- `dangerous_permissions`, `sensitive_tool_patterns`, `shell_parameter_patterns`, `network_parameter_patterns`: arrays of case-insensitive glob strings. `*` as a whole pattern for permissions matches only literal `*`; use `**` to match all values. These are heuristics, not semantic enforcement.
- `severity`: object whose keys must be known rules and values must be `info`, `low`, `medium`, `high`, or `critical`.
- `fail_on`: one of `none`, `info`, `low`, `medium`, `high`, `critical`.
- `exceptions`: array of entries with `id`, `rule`, `path`, `owner`, `expires`, `reason`; optional `target`. IDs must be unique; rule must be known. Expiry is inclusive UTC; expired entries are ignored with a warning. An exception suppresses only that rule/path/optional target. It does not approve a tool or scope in policy.
- Invalid policy (including malformed expiry or missing owner) exits `2`. Expired exceptions are not errors but can uncover a failing finding immediately.

## Acceptance checklist

1. Confirm that a safe manifest exits `0` and an unsafe manifest exits `1` locally.
2. Confirm an exception suppresses only its matching finding and expires as expected.
3. Confirm changed-files mode scans expected paths and does not silently skip them.
4. Confirm GitHub checks run for fork PRs without secrets or write permissions.
5. Confirm required check and workflow/policy protections are configured in GitHub.
6. Confirm no internal URLs, manifests, names or owners are disclosed before public sharing.
