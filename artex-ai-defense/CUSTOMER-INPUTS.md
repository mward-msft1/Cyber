# Customer inputs: ARTEX AI Defense

Complete these explicit placeholders before using real telemetry or approving operational changes. The bundled fixtures are nonexecutable, synthetic examples. Do not commit live telemetry, credentials, customer data or private identifiers.

| Where | Customer input | Example / action |
| --- | --- | --- |
| `policy.example.json` | `[ORGANIZATION]` | Replace with a planning label, not a public customer identifier. |
| `policy.example.json` | `[ENVIRONMENT]` | Choose a controlled environment such as a lab or approved pilot. |
| `policy.example.json` | `[SECURITY-OWNER]` | Assign the named operational owner and escalation contact in private configuration. |
| `approved_scanners` | `[APPROVED-SCANNER-TICKET]` | Replace with a real approval ticket; record owner, source, exact assets, start/expiry and review process. |
| Telemetry | `[WAF / ENDPOINT / IDENTITY / CLOUD EXPORTS]` | Identify approved exporters, collection coverage, clocks, retention and access controls; export only sanitized fields. |
| Telemetry | `[CAMPAIGN / ASSET / ACTOR / SOURCE IDS]` | Define stable pseudonymous correlation IDs and feed ownership; do not include personal identifiers, IPs or secrets without an approved need. |
| Thresholds | `[WINDOW / VOLUME / VARIATION / FAILURE THRESHOLDS]` | Baseline legitimate traffic, tune conservative thresholds and record policy changes; keep weak agents below review. |
| Response | `[INCIDENT COMMAND / EDR / WAF / NETWORK / IDENTITY / CLOUD OPERATORS]` | Assign manual containment approvers and owners; verify ticket, impact review and rollback outside this tool. |
| Response | `[EVIDENCE LOCATION / CUSTODY / RETENTION]` | Define protected log/artifact storage, hashes, clock synchronization, access and retention; preserve evidence before destructive actions. |
| Protection | `[EXPOSED ASSETS / PATCH SLA / WAF RULES / EGRESS ALLOWLIST]` | Inventory internet-facing services, tune WAF/rate limits and restrict unexpected outbound traffic. |
| Identity/cloud | `[MFA / SERVICE PRINCIPAL / RBAC / SECRET ROTATION OWNERS]` | Verify phishing-resistant MFA, service-principal controls, least privilege, managed identities and credential rotation. |
| Disruption | `[DEFENDER XDR AUTHORIZATION / EXCLUSIONS / IMPACT REVIEW]` | Decide whether automatic attack disruption is authorized; document asset scope, exclusions and recovery. |
| Public sharing | `[YOUR PUBLIC REPOSITORY URL]` | Replace in the LinkedIn draft, confirm suitable license and remove all private data. |

## Acceptance checklist

1. Run the four fixtures and tests; confirm weak agents alone do not alert and approved scanner web traffic is suppressed only in scope.
2. Verify that the same explicit campaign or asset ID joins web, endpoint, identity and cloud evidence; do not assume inferred joins.
3. Validate confidence reasons, event IDs, thresholds, scanner expiry, policy errors and missing telemetry with security and application owners.
4. Verify that CLI approval requires group, action, ticket and approver; no live/destructive/cloud/network action is implemented.
5. Assign evidence custody, incident owners and independent authorization for actions; confirm WAF, EDR, identity, secrets and egress protection.
