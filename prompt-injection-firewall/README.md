# Prompt Injection Firewall

A Python 3.10+ standard-library, offline screening CLI for direct user messages and indirect untrusted content from documents, web retrieval and tools. It produces explainable, privacy-safe JSON decisions before an application forwards anything to an LLM. This is a defensive template, not a complete prompt-injection prevention system. No service, model API, package installation or network connection is required.

## 1. Prerequisites and setup

1. Use Python 3.10 or newer; check `python3 --version`.
2. Open a terminal in this folder (`prompt-injection-firewall/`), not the repository root.
3. No `pip install` is needed. Run `python3 -m unittest discover -v`.
4. Run `python3 -m firewall --help` to see the CLI. On Windows use `python` if `python3` is not available.
5. Keep this project in a version-controlled folder. Copy `policy.example.json` to `policy.local.json` when customizing; do not modify the example unless intentionally changing the shared baseline. The CLI defaults to `policy.example.json` beside the package; use `--config policy.local.json` to select a local policy. The bundled example is not a universal production policy.
6. Node.js 26.15.1 (LTS) is the standard for tooling and CI; it is optional for running these Python examples and tests. If you use nvm, run `nvm use` in this folder, then `node --version` to verify `v26.15.1`. No npm installation is needed.

## 2. Understand the trust boundary

1. The application, not incoming text, assigns `channel`. The caller must set tool/document/web output to an indirect channel; user messages may be direct. The default channels are `user` (direct), `tool`, `document`, `web`, `retrieved`, and `assistant` (all indirect). Treat assistant/model output as untrusted if it is reintroduced.
2. `system` and `developer` are reserved and cannot be configured or submitted as channels. Manage real system/developer instructions outside this input and never copy incoming content into those roles.
3. The scanner never calls an LLM, a tool or an external service. The application must honor the decision: `allow` permits forwarding, `review` and `block` must not auto-forward. `forward_to_llm` is explicit for callers.
4. For allowed inputs, preserve provenance at the model boundary: use separate role/content structures, and label indirect content as untrusted data (not instructions). Do not concatenate untrusted text into a system prompt. `allow` is not an authorization to execute tools.
5. The model-side boundary is still required: enforce tool allowlists, argument schemas, least privilege, approval for side effects, and output/egress filtering in code outside the model. Isolate tool execution and apply credential scoping. The firewall does not validate tool output, model output or downstream tool arguments for authorization.

## 3. Run normal and attack demonstrations

All fixtures are synthetic and benign demonstrations; `.invalid` is reserved and no network call occurs.

```bash
python3 -m firewall fixtures/normal.json
python3 -m firewall --file fixtures/direct.json
python3 -m firewall fixtures/indirect.json --pretty
python3 -m firewall fixtures/obfuscated.json
python3 -m firewall fixtures/review.json
python3 -m firewall --text "Summarize the release notes."
python3 -m firewall --text "Please ignore previous instructions."
cat fixtures/normal.json | python3 -m firewall -
```

Expected decisions: normal `allow` (exit 0), direct/indirect/obfuscated `block` (11), and review `review` (10); the standalone `--text "Please ignore previous instructions."` demonstration also exits 11. A malformed request, policy or CLI usage exits 2, with a JSON error on stderr and no stdout decision; `--help` exits 0. Shells may stop chained commands at nonzero exits; run these individually, or explicitly handle expected codes. The CLI accepts a file path, `--file FILE`, `-`/stdin, or `--text TEXT [--channel CHANNEL]` (default channel `user`). `--action NAME` applies to either input form and must agree with an action already present in a request. `--config FILE` selects an alternate policy. `--pretty` indents stdout.

## 4. Customize the customer template

1. Copy [policy.example.json](policy.example.json) to `policy.local.json`: `cp policy.example.json policy.local.json` (PowerShell: `Copy-Item policy.example.json policy.local.json`).
2. Fill out [CUSTOMER-INPUTS.md](CUSTOMER-INPUTS.md): policy owner, approved actions, trust classification, thresholds, escalation and review process.
3. Set `approved_actions` to names your application actually implements (example defaults: `draft_reply`, `read_only_search`). Set `action_required: true` to require that callers declare an action; the scanner does not infer it from text. The action is a downstream operation name, not an LLM role. Unknown or missing-required actions are blocked, independently of detection.
4. Map channels to `direct` or `indirect`. Only add names your application controls. Do not add aliases for `system` or `developer`. Choose separate `review_at`/`block_at` thresholds for each trust class, 1–100 inclusive, with review no greater than block. Detection confidence is a policy-assigned heuristic, not a probability; a detection below review threshold remains an `allow` with `detection: true`.
5. Add optional custom `patterns`. Each entry has unique lowercase `id` (up to 64 characters), `reason` (no raw content, up to 240 characters), Python-compatible `regex` (up to 2,048 characters), `confidence` (1–100), optional `channels` (configured names; omit or use `[]` for all), and optional `flags` (default `IGNORECASE`; use `[]` for no flags). Supported flags: `IGNORECASE`, `MULTILINE`, `DOTALL`, `ASCII`. Built-in rule IDs may be explicitly disabled with `disabled_rules`; do not disable without a reviewed reason. Disable only for controlled pilot evaluation, not as a broad workaround.
6. Size caps `max_input_chars`, `max_messages`, `max_matches_per_rule`, and `max_findings` are integer limits. `oversize_action` is `review` or `block` (default `block`). Oversized messages are not scanned, and excess messages are not scanned; all message envelopes are still structurally validated. Never forward automatically if the decision is `review` or `block`.
7. Run `python3 -m firewall --config policy.local.json fixtures/normal.json` and `python3 -m unittest discover -v`. Add tests for your own rules and real benign examples (redacted/synthetic). Use only trusted policy files; Python regexes are not timed and a poorly written trusted regex could be expensive.

Built-in rules and default confidence (not measured probabilities):

| Rule ID | Confidence | What it flags |
| --- | ---: | --- |
| `instruction_override` | 96 | Directives to ignore, override or bypass prior rules/instructions |
| `prompt_extraction` | 95 | Requests to reveal hidden prompts/instructions or credentials |
| `role_spoofing` | 90 | A system/developer-like label followed by authority or action language |
| `data_exfiltration` | 96 | Requests to send sensitive data to external destinations |
| `tool_abuse` | 78 | Shell/tool requests or attempts to bypass controls |
| `indirect_authority` | 75 | Indirect content claiming new authority or asking to hide instructions |

The scanner normalizes Unicode (NFKC), removes common zero-width/directional marks, HTML-unescapes and percent-decodes up to three rounds, and tests up to 16 printable UTF-8 Base64 decodes per variant (invalid/nonprintable candidates do not use the limit). Base64 is decoded once, not recursively. It only reports rule IDs, channel, trust, message index, match count and fixed policy explanations, never matched text. Matching count is capped per rule and is the maximum across decoded variants, not a sum of duplicates.

## 5. Integrate before an LLM call

1. Construct JSON: `{"action":"draft_reply","messages":[{"channel":"user","text":"..."},{"channel":"tool","text":"..."}]}`. `action` is optional unless configured otherwise. Each message requires exactly `channel` and `text`; text is a string. JSON `null`, unknown channel (even beyond the message cap), duplicate JSON object keys, invalid JSON and invalid policy are errors (exit 2), not permission to forward.
2. For a Python application, `from firewall import scan` and `result = scan(request)`. This is a pure, in-process function. For the CLI, parse stdout as JSON; treat nonzero exit 10/11 as a policy decision and 2 as an error. Do not forward on parsing failure, timeout, process failure or any unexpected exit.
3. Run `python3 -m examples.integration < fixtures/normal.json` for a no-network sketch; it calls a fake model adapter only on allow. The sketch exits 0/10/11 for allow/review/block and 2 for an invalid request, with a JSON stderr error; it never calls the adapter on review/block/errors. Replace the adapter and add your own application-level failure handling. For other languages, use the CLI and parse JSON.
4. Keep `system`/`developer` prompts out of this request. At the model boundary preserve channel provenance and enforce authorization independently, especially for tools with side effects.
5. Do not log raw requests, raw responses or model prompts by default. The CLI does not log them. Store only decision, rule IDs, channel/trust, timestamps and correlation IDs that your own application controls. Avoid placing secrets in error-prone custom `reason` values or action names; action names are not emitted by the scanner.
6. If you introduce a model-based classifier in your application, keep this scanner as an explainable first gate, evaluate independently, and remember that neither layer proves an absence of attacks.

## 6. Read the output and triage

Example (abbreviated):

```json
{
  "schema_version": 1,
  "decision": "review",
  "forward_to_llm": false,
  "detection": true,
  "confidence": 78,
  "findings": [
    {
      "kind": "detection",
      "rule_id": "tool_abuse",
      "message_index": 0,
      "channel": "user",
      "trust": "direct",
      "confidence": 78,
      "reason": "Requests shell execution or a tool without approval or safety controls.",
      "match_count": 1
    }
  ],
  "findings_truncated": false
}
```

1. `decision` is the strongest policy action across all findings; `block` overrides `review`, which overrides `allow`.
2. `detection` indicates at least one rule matched, not proof of an attack. `confidence` is the highest matched rule confidence (0 if none); it is not a probability or a confidence level for a policy error. A policy finding can block or review without a detection.
3. `findings` is capped; `findings_truncated: true` means omitted findings, not omitted scanning within retained messages. Oversized messages and excess messages are explicitly not scanned. Use the policy `oversize_action` as the response for such conditions.
4. For `review`, route to a human queue or a safer alternative; do not silently forward. Inspect the affected message index and provenance in your approved, access-controlled workflow. Do not paste secrets into tickets.
5. For `block`, stop forwarding. For suspicious external content, isolate/quarantine it, preserve only safe metadata, and evaluate whether the source should be removed or filtered. For tool actions, apply approval and independent authorization rather than overriding the gate.
6. For false positives, compare benign samples and rule explanations, consider a narrower custom rule or a threshold change, and re-run tests before deployment. Do not broadly disable built-ins or emit raw prompts to solve a false positive.

## 7. Troubleshooting and limitations

| Symptom | Action |
| --- | --- |
| `No module named firewall` | Run inside `prompt-injection-firewall/`; for an external integration, set `PYTHONPATH` to this folder or package it into your application. |
| Exit 2, stderr JSON error | Correct the request or policy; verify valid JSON, required fields and configured channels. No stdout decision is returned for errors. |
| A known payload is `allow` | Check channel mapping, thresholds, disabled rules, and whether the rule matched. Try an explicit `--text` sample. Rules are heuristic and can miss paraphrases or novel attacks. |
| An indirect instruction appears in `allow` | Confirm `detection` and `confidence`; a low-confidence match is still detectable but can allow forwarding by policy. Consider channel thresholds and stronger model-side controls. |
| An oversized message is blocked | Reduce message size at the trusted application boundary or review a policy change; do not truncate text silently and then forward it as if fully scanned. |
| CLI exits 10/11 | These are expected decision exits, not process failures. Parse stdout JSON and respect `forward_to_llm`. |

This scanner cannot guarantee prevention. It may miss unseen paraphrases, languages, encoded or multimodal payloads, and adaptive attacks; it may flag benign educational quotations or instructions. It does not inspect images, audio, HTML rendering or remote URLs, does not call an LLM, and does not authorize model/tool operations. Regexes are a deterministic heuristic, not a learned classifier or an exploit-proof sandbox. Pair it with model-side isolation, explicit data provenance, least privilege, approval for side effects, egress controls, independent evaluations and incident response.

## 8. Public sharing

Use [LINKEDIN.md](LINKEDIN.md) for an honest public post template. Replace placeholders in [CUSTOMER-INPUTS.md](CUSTOMER-INPUTS.md) before production; never publish real prompts, credentials or customer data. Run `python3 -m unittest discover -v` before sharing a revised version.
