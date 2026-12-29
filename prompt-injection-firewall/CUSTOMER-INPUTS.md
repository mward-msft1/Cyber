# Customer input template

Complete this before production. `REPLACE_ME` marks a decision the project owner must make; bracketed examples are suggestions, not defaults for your organization.

| Area | Customer input / decision |
| --- | --- |
| Owner | `REPLACE_ME` (team and escalation contact) |
| Application | `REPLACE_ME` (LLM workflow and data classifications) |
| Environments | `REPLACE_ME` (pilot vs. production and rollout date) |
| Approved actions | `REPLACE_ME` (replace `draft_reply`, `read_only_search` with real operation names) |
| Require explicit action | `REPLACE_ME` (default `false`; set `true` where side effects or authorization matter) |
| Direct channels | `REPLACE_ME` (default `user`; who controls channel assignment?) |
| Indirect channels | `REPLACE_ME` (default `tool`, `document`, `web`, `retrieved`, `assistant`) |
| Thresholds | `REPLACE_ME` (default direct review 60/block 90; indirect review 60/block 85) |
| Custom patterns | `REPLACE_ME` (rule IDs, reason, regex, confidence, channels and flags) |
| Disabled built-ins | `REPLACE_ME` (default none; record a reason and owner for any exception) |
| Size limits | `REPLACE_ME` (default 50,000 characters/message, 100 messages, 10 matches/rule, 100 findings) |
| Oversized input decision | `REPLACE_ME` (default `block`; `review` is available but must not auto-forward) |
| Human review queue | `REPLACE_ME` (owner, SLA, authorized reviewers and approved redaction process) |
| Escalation | `REPLACE_ME` (how detections, blocks and false positives reach security/incident response) |
| Model-side controls | `REPLACE_ME` (tool allowlists, schemas, least privilege, human approvals, egress controls) |
| Privacy and retention | `REPLACE_ME` (metadata only; approved retention and access controls; no raw prompts by default) |
| Validation and signoff | `REPLACE_ME` (approved benign/attack samples, false-positive target and rollout owner) |

## Production checklist

1. Copy `policy.example.json` to `policy.local.json`; edit only the copy for local settings.
2. Review policy values with the application owner and security owner; document exceptions.
3. Confirm that incoming text cannot choose its trust channel or claim a reserved `system`/`developer` role.
4. Use explicit action names and independent model/tool authorization. The firewall does not execute actions.
5. Add redacted/synthetic examples to your own test suite and run `python3 -m unittest discover -v`.
6. Route `review` and `block` to a controlled process; never silently forward on those decisions or errors.
7. Confirm that raw prompt logging is disabled and that your application emits only approved metadata.
8. Validate the policy against realistic benign data and document known limitations before rollout.
