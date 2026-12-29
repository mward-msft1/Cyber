# Customer inputs: Tamper-Evident Audit Logger

Complete these placeholders before production. Do not commit keys, real telemetry, customer data or checkpoint contents from a private environment.

| Where | Customer input | Example / action |
| --- | --- | --- |
| `policy.example.json` | `[ORGANIZATION]` | Replace organization planning label. |
| `policy.example.json` | `[ENVIRONMENT]` | Replace environment planning label. |
| `policy.example.json` | `[SECURITY-OWNER]` | Assign a real operational/security owner. |
| `policy.example.json` → `file_mode` | `[APPROVED FILE PERMISSIONS]` | Default `0600`; use `0640` only for an approved controlled group. |
| `policy.example.json` → `redact_fields` | `[SENSITIVE FIELD NAMES / GLOBS]` | Add organization-specific PII/credential field names; mandatory credential patterns cannot be disabled. |
| `policy.example.json` → `capture_results` | `[RESULT RETENTION POLICY]` | Keep `true` only when results are safe/necessary; raw exception messages are never captured. |
| `policy.example.json` → limits | `[SIZE / DEPTH / ITEM LIMITS]` | Tune explicit truncation markers to privacy and evidence needs. |
| `policy.example.json` → `signing` | `[KEY ID / ENV / FILE]` | Enable signing when approved; replace `default` key ID and configure protected key source. |
| Application | `[AGENT / SESSION / TOOL IDs]` | Use stable, pseudonymous IDs and an application-controlled correlation ID. |
| Operations | `[LOG / CHECKPOINT / RETENTION LOCATION]` | Keep checkpoint custody separate from the writer; define rotation, backup and retention. |
| Public sharing | `[YOUR PUBLIC REPOSITORY URL / LICENSE]` | Replace public link placeholder and supply an appropriate license. |

## Acceptance checklist

1. Verify allowed, denied/reviewed and failed tool calls produce separate decision/attempt/outcome records.
2. Verify nested sensitive fields and common credential/PII text are redacted; never paste actual secrets into tests.
3. Verify changed, reordered, duplicate, inserted and deleted/truncated records fail with a trusted checkpoint.
4. Verify missing HMAC key and stripped signatures fail; protect key and checkpoint independently.
5. Verify write/fsync failure prevents execution before attempt and surfaces failure after outcome.
6. Verify restricted directory/file modes and a rotation/retention process; run tests with Python 3.10+.
