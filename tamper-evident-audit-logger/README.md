# Tamper-Evident Audit Logger

An offline Python 3.10+ standard-library audit logger for agent tool calls. It writes append-only JSONL records with a SHA-256 hash chain, optional HMAC-SHA256 signing, and independently verifiable checkpoints. It records decisions, attempts and outcomes, including denied/reviewed calls and failures. It is not tamper-proof: an attacker who controls the log, checkpoint and signing key can rewrite history.

## 1. Decide what to audit

1. Use Python 3.10 or newer and run commands from `tamper-evident-audit-logger/`. No package installation, service, API key or network is required for the demo.
2. Choose an owner, retention policy and a restricted output directory. The logger is defensive infrastructure, not an authorization engine; your application must independently decide whether to allow a tool.
3. Read [CUSTOMER-INPUTS.md](CUSTOMER-INPUTS.md) before production. The bundled [policy.example.json](policy.example.json) contains placeholders for organization/environment/owner and is not production approval.
4. Node.js 26.15.1 (LTS) is the standard for tooling and CI; it is optional for running these Python examples and tests. If you use nvm, run `nvm use` here, then `node --version` to verify `v26.15.1`. No npm installation is needed.

## 2. Set up and run the local demo

1. Create a restricted output directory and run the synthetic demo:

   ```bash
   mkdir -p audit-output
   chmod 700 audit-output
   python3 -m audit_logger demo --log audit-output/demo.jsonl
   python3 -m audit_logger checkpoint --log audit-output/demo.jsonl --output audit-output/checkpoint.json
   python3 -m audit_logger verify --log audit-output/demo.jsonl --checkpoint audit-output/checkpoint.json
   python3 -m unittest discover -s tests -v
   ```

   The demo emits nine records: allow, deny and a simulated failure, each with decision/attempt/outcome. It exits `0` because the expected tool failure is caught by the demo. The real API re-raises tool failures after auditing them. The directory is ignored by this project's `.gitignore`.
2. Inspect the log and checkpoint without publishing them:

   ```bash
   cat audit-output/demo.jsonl
   cat audit-output/checkpoint.json
   python3 -m audit_logger --help
   ```

3. For a standalone copy, keep `audit_logger/`, `policy.example.json` and `.nvmrc` together. The default policy is loaded from beside the package; use `--policy path/to/policy.json` before or after the subcommand to select another file.
4. The logger does not create parent directories; create them first with restricted permissions. New logs use `0600` by default (or stricter under your umask); existing broader permissions fail closed. `0640` is optional only for a controlled group.

## 3. Configure policy and privacy

1. Copy `policy.example.json` to a private `policy.local.json`. Replace `[ORGANIZATION]`, `[ENVIRONMENT]` and `[SECURITY-OWNER]`; these are operator planning metadata, not automatically embedded in each record.
2. `schema_version` must be integer `1`. `file_mode` is `0600` or `0640`; `capture_results` is boolean and defaults to `true`. The logger never captures raw exception messages, even when result capture is enabled.
3. `redact_fields` is an array of case-insensitive field-name globs; hyphens/spaces normalize to underscores. Defaults include email, phone, SSN, address, credit card, names, IP address, user ID, prompt and request/response bodies. Add your organization-specific fields. Credential patterns (`*password*`, `*passwd*`, `*secret*`, `*token*`, `*api_key*`, `*apikey*`, `*authorization*`, `*cookie*`, `*credential*`, `*private_key*`, `*access_key*`, `*signing_key*`, `*encryption_key*`, `auth`, `bearer`) are mandatory and cannot be disabled. Values become `"[REDACTED]"`, recursively, including lists and nested objects.
4. `scrub_pii_patterns` defaults to `true`: common email and phone formats in strings are scrubbed. Common credential text (Bearer/Basic credentials, assignments such as `password=...`, known token prefixes and PEM private keys) is always scrubbed. This is defense in depth, not a guarantee for arbitrary secrets in free text: never place credentials in unrestricted fields, decisions, identifiers or reasons. Do not log raw prompts, tokens or customer data merely because a field exists.
5. `max_string_length` (default `4096`), `max_items` (`100`) and `max_depth` (`20`) explicitly mark oversized values as `"[TRUNCATED]"` or `__truncated__`/`[TRUNCATED]:N`; no silent truncation. Smaller limits can protect privacy but reduce forensic detail. The event itself is capped at 2 MB; larger serialized records fail before writing.
6. `signing.enabled` defaults to `false`; `signing.key_env` defaults to `AUDIT_LOG_HMAC_KEY`, `signing.key_file` can instead name a private file, and `signing.key_id` identifies the key (default `default`; replace for production). Environment and file are mutually exclusive. Key material must be at least 16 bytes; use a high-entropy secret manager or local protected file, never commit it. File keys may end in one newline, which is removed; environment values are used as-is.

## 4. Integrate before tool execution

1. Use the importable API and a trusted application-side decision:

   ```python
   from audit_logger import AuditLogger

   logger = AuditLogger("audit-output/agent.jsonl")
   result = logger.run_tool(
       "lookup_ticket", lambda args: {"ticket": args["ticket"]},
       agent="support-agent", session_id="session-42",
       correlation_id="request-42", decision="allow",
       reason="approved read-only tool",
       arguments={"ticket": "TKT-42", "nested": {"api_key": "synthetic-key"}},
   )
   ```

2. `run_tool(tool, call, *, agent, session_id, decision, reason, arguments=None, executed_arguments=None, correlation_id=None, metadata=None)` emits three records with unique event IDs and one shared correlation ID: `decision`, `attempt`, `outcome`. Arguments must be JSON-compatible. `call` receives `executed_arguments` (defaults to `arguments`) as one positional object; adapt the callable in your application. `allow` invokes the tool; `deny` and `review` never invoke it and emit `outcome: not_executed`.
3. The attempt is durably written before invocation. It has `executed: false` and `execution_authorized: true` for allowed calls; successful/failed outcomes set `executed: true`. This avoids falsely claiming execution if the process dies between attempt and call. The outcome records `success`, `failure` or `not_executed`; failures preserve exception type and optional simple `code` (integer or up to 64 letters/digits/`_.:-`), never raw exception messages. The original exception is re-raised after a successful outcome write.
4. If a decision/attempt write or fsync fails, do not call the tool; `AuditIOError` is raised. If outcome logging fails after invocation, `AuditIOError` is raised and the tool may already have run: reconcile by correlation ID before retrying, and make tools idempotent. If a result is not JSON-compatible, a failure outcome is written without the result and the validation error is raised. `KeyboardInterrupt`/`SystemExit` are audited as failures and re-raised.
5. For manually recorded events, `logger.record(agent=..., session_id=..., tool=..., phase="event", event_id=..., correlation_id=..., requested_arguments=..., executed_arguments=..., decision={"status":"allow","reason":"..."}, outcome="success", result=..., metadata=...)` is available. `event_id` is generated when omitted; caller-provided IDs must be unique. `correlation_id` defaults to the event ID for standalone records. Session and agent identifiers should be pseudonymous.
6. For CLI integration, use:

   ```bash
   python3 -m audit_logger record --log audit-output/agent.jsonl --agent support-agent --session-id session-42 --tool lookup_ticket --decision allow --reason "approved read-only tool" --arguments '{"ticket":"TKT-42","nested":{"token":"synthetic-token"}}'
   python3 -m examples.integration --log audit-output/example.jsonl
   ```

   `--input` accepts a JSON object, `@file`, or `-` for stdin. For result/argument options, `@file` and `-` are also supported; do not use stdin more than once per command. The CLI emits sanitized JSON; never pipe real secrets through command history or process listings.

## 5. Verify hashes, checkpoints and signatures

1. Every line is an object containing `schema_version: 1`, contiguous `sequence`, unique `event_id`, UTC `timestamp`, agent/session/tool, phase, `previous_hash`, and SHA-256 `hash`. Optional `signature` and `key_id` identify HMAC signing. The genesis previous hash is 64 zeroes. Canonical JSON sorts object keys recursively, uses compact separators and UTF-8; the hash excludes only `hash` and `signature`. HMAC is SHA-256 over the lowercase hash text, not raw JSON.
2. Export a trusted checkpoint after a known-good snapshot:

   ```bash
   python3 -m audit_logger checkpoint --log audit-output/demo.jsonl --output audit-output/checkpoint.json
   python3 -m audit_logger verify --log audit-output/demo.jsonl --checkpoint audit-output/checkpoint.json
   ```

   The checkpoint records `sequence`, `event_id`, `hash` and optional `key_id`. Preserve it separately in a restricted location outside the log writer's control; a checkpoint beside a writable log is convenient for demos but is not an independent trust anchor. The command refuses overwrite unless `--force` is explicit. Exact head verification is the default: extra appended records also fail. Use `--allow-growth` only when you intentionally trust the checkpoint as a prior prefix and need to verify later growth; it cannot prove an unsigned suffix was not replaced after that prefix.
3. Without a checkpoint, verification detects edited/reordered/duplicated/inserted/deleted middle records when their chain is broken. It cannot detect deletion of an entire valid suffix, replacement by an older valid prefix, or a complete rewrite by an attacker who can recompute hashes. A trusted head/checkpoint is required to detect those cases. For unattended checks, use `--require-checkpoint` with `--checkpoint`.
4. Optional signing:

   ```bash
   export AUDIT_LOG_HMAC_KEY='replace-with-a-long-random-secret'
   python3 -m audit_logger --policy policy.local.json --key-env AUDIT_LOG_HMAC_KEY demo --log audit-output/signed.jsonl
   python3 -m audit_logger --key-env AUDIT_LOG_HMAC_KEY checkpoint --log audit-output/signed.jsonl --output audit-output/signed-checkpoint.json
   python3 -m audit_logger --key-env AUDIT_LOG_HMAC_KEY verify --log audit-output/signed.jsonl --checkpoint audit-output/signed-checkpoint.json
   ```

   For Python, pass `key_env="AUDIT_LOG_HMAC_KEY"` or `key_file="/secure/path/key"` explicitly, or enable signing in policy. Never put a secret in a command argument, source file or Git. The example export is illustrative; use your secret manager/secure shell environment. If signing is enabled in policy, absent keys fail closed. A supplied key requires signatures on every record; unsigned logs and stripped signatures fail. Keep old keys/IDs available for old logs; rotate by starting a new log and retaining an anchored checkpoint for the old one.
5. Independent verifier recipe: parse JSONL, validate schema/sequence/unique IDs, recompute SHA-256 as `hashlib.sha256(json.dumps({k:v for k,v in record.items() if k not in {"hash","signature"}}, sort_keys=True, separators=(",",":"), ensure_ascii=False).encode("utf-8")).hexdigest()`, compare `previous_hash`, and compare the last sequence/event ID/hash to an externally trusted checkpoint. If signed, recompute `hmac.new(key, record["hash"].encode("ascii"), hashlib.sha256).hexdigest()` and compare in constant time. The included offline CLI does this; no external service is needed.

## 6. Operate, rotate and retain

1. Logs are opened append-only with `O_APPEND` semantics and an exclusive process lock; verification takes a shared lock on POSIX and an exclusive lock on Windows. All writes are fsynced; a new file's parent directory is fsynced on POSIX. The logger reads/validates the existing chain under lock before appending, so writes are O(n); rotate large logs and archive separately.
2. Do not edit, truncate, or copy over an active file. Stop writers, close the file, export and verify a checkpoint, then rotate the file and begin a new log. Checkpoints are per-log and restart at sequence 1; preserve the old log, checkpoint and key ID together. For cross-file continuity, record the previous checkpoint hash in your external retention manifest.
3. Keep log and checkpoint permissions restricted. `0600` is the default; `0640` is optional only for an approved group. On Windows, POSIX mode bits are not enforced; apply and verify restrictive NTFS ACLs for the writer, approved readers and separate checkpoint custodian. Store trusted checkpoints separately with restricted write access, preferably outside the audit writer's account. Do not place signing keys in the log directory or repository.
4. `--force` replaces a checkpoint only when explicitly requested; avoid it for routine operations. Back up verified logs and checkpoints to an approved immutable or access-controlled destination; this project does not provide remote storage or an external anchor.
5. Exit codes: `0` success; `1` integrity verification failure (hash/sequence/duplicate/tampering/checkpoint mismatch); `2` invalid configuration, usage, missing key, missing unanchored log, I/O or fsync failure. The CLI emits JSON errors to stderr. `run_tool` re-raises the original tool exception after a successful failure audit; write failures raise `AuditIOError`.

## 7. Troubleshoot and limitations

| Symptom | Action |
| --- | --- |
| `2`: log permissions broader than policy | Restrict existing file permissions (`chmod 600` or approved `640`); never widen permissions silently. |
| `2`: signing key missing | Set the configured environment variable or provide a protected key file; never pass key bytes in CLI arguments. |
| `1`: truncated line / sequence / hash mismatch | Stop writers; preserve the log; compare to a trusted checkpoint. Do not silently repair or delete evidence. |
| `1`: checkpoint head differs | The log grew or lost records. Use exact snapshot verification, or explicitly `--allow-growth` only if a trusted prior prefix is intended. |
| `2`: signed log missing key | Supply the original key for that log; if no key exists, do not treat it as verified. |
| Missing tool outcome | Check `attempt` and correlation ID; if process died between attempt and invocation, reconcile before retrying. |
| Result absent | `capture_results` may be disabled, result may be `null`, or result was not JSON-compatible. Inspect the failure outcome. |
| Raw credentials absent | This is intentional: field-name redaction and common text scrubbing are enabled; never put secrets in unrestricted metadata. |

The logger cannot prevent an operator with filesystem access from deleting the log and checkpoint together, an attacker with the HMAC key from rewriting history, or a compromised application from omitting calls. It cannot prove a tool was invoked if a process dies between the durable attempt and invocation. Pair it with least privilege, independent checkpoint custody, key rotation, retention controls and application-level authorization.

For public sharing, see [LINKEDIN.md](LINKEDIN.md).
