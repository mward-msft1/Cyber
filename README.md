# Cyber

Five standalone, defensive AI-security projects for teams that want to evaluate and adapt practical templates. Each project has its own numbered setup guide, editable customer inputs, runnable examples, and LinkedIn-ready copy. They use Python 3.10+ and the standard library only; no cloud account, API key, or package installation is required.

| Project | What it helps with | Start here |
| --- | --- | --- |
| Shadow AI Detector | Flags unapproved LLM endpoints and observed model usage from sanitized proxy, DNS, and gateway telemetry. It reports; it does not block traffic. | [Guide](shadow-ai-detector/README.md) · [Customer inputs](shadow-ai-detector/CUSTOMER-INPUTS.md) · [LinkedIn copy](shadow-ai-detector/LINKEDIN.md) |
| Prompt Injection Firewall | Screens direct messages and indirect tool/document/web content before an application forwards it to an LLM. The application must honor `review` and `block`. | [Guide](prompt-injection-firewall/README.md) · [Customer inputs](prompt-injection-firewall/CUSTOMER-INPUTS.md) · [LinkedIn copy](prompt-injection-firewall/LINKEDIN.md) |
| CI/CD Security Gate | Scans PR changes to agent/tool manifests for unsafe schemas, permissions, and broad scopes; includes a read-only GitHub Actions example. | [Guide](cicd-security-gate/README.md) · [Customer inputs](cicd-security-gate/CUSTOMER-INPUTS.md) · [LinkedIn copy](cicd-security-gate/LINKEDIN.md) |
| Tamper-Evident Audit Logger | Records tool decisions, attempts and outcomes with recursive redaction, a hash chain, optional HMAC and trusted checkpoints. | [Guide](tamper-evident-audit-logger/README.md) · [Customer inputs](tamper-evident-audit-logger/CUSTOMER-INPUTS.md) · [LinkedIn copy](tamper-evident-audit-logger/LINKEDIN.md) |
| ARTEX AI Defense | Correlates sanitized web, endpoint, identity and cloud signals; proposes dry-run containment and provides hardening guidance. | [Guide](artex-ai-defense/README.md) · [Customer inputs](artex-ai-defense/CUSTOMER-INPUTS.md) · [LinkedIn copy](artex-ai-defense/LINKEDIN.md) |

## Common prerequisites

- Python 3.10 or newer; use `python3` below, or `py -3` on Windows. Git is needed only for CI/CD PR-base comparisons and repository integration.
- Node.js 26.15.1 (LTS) is the standard for tooling and CI; it is optional for running the Python examples and tests. If you use nvm, run `nvm use` in the repository root or any project folder, then `node --version` to verify `v26.15.1`. No npm installation is needed.
- No `pip install` is needed. Run commands in the project folder indicated below; each project can also be copied into a separate repository.
- Review local policy and authorization before using real telemetry, model inputs or manifests. The bundled policies and fixtures are examples, not production approvals.

Run all project tests from the repository root:

```bash
(cd shadow-ai-detector && python3 -m unittest discover -s tests -v)
(cd prompt-injection-firewall && python3 -m unittest discover -v)
(cd cicd-security-gate && python3 -m unittest discover -s tests -v)
(cd tamper-evident-audit-logger && python3 -m unittest discover -s tests -v)
(cd artex-ai-defense && python3 -m unittest discover -s tests -v)
```

## Public-sharing / LinkedIn checklist

1. Use the project-specific LinkedIn templates and replace `[YOUR PUBLIC REPOSITORY URL]` or other bracketed placeholders with your own public link.
2. Remove secrets, API keys, raw prompts, real telemetry, customer data, internal hostnames, personal identifiers, and private exception-owner details before publishing.
3. Confirm that any example data is synthetic or approved for public use; link to an appropriate public repository and license.
4. Run the tests, verify the examples, and state limitations: none of these tools is a complete prevention or authorization system.
5. Ask readers what they would adapt for their own environment, rather than claiming measured coverage or guaranteed protection.
