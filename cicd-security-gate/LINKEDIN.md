# LinkedIn-ready: CI/CD Security Gate

Suggested title: **A small CI gate for safer agent tool manifests**

Post copy (edit bracketed fields before publishing):

> AI agents often get powerful tools and broad scopes through a few lines of configuration. I built a small, offline CI/CD Security Gate to flag risky changes before they land.
>
> It checks JSON/YAML agent manifests for wildcard tools and scopes, sensitive actions, unconstrained schemas, unrestricted shell inputs, and URL parameters outside approved HTTPS hosts. It runs on Python 3.10+ with no external dependencies. The template includes an editable policy, safe/unsafe examples, tests, and a read-only GitHub Actions workflow that uses trusted base-branch scanner/policy code for fork PRs.
>
> It is static inspection, not a sandbox or a complete authorization system. It cannot infer behavior from opaque tools or arbitrary code. Pair it with least privilege and runtime controls.
>
> Repository: [YOUR PUBLIC REPOSITORY URL]
>
> What risky tool or scope would you want flagged in your own CI?
>
> #AIsecurity #DevSecOps #GitHubActions #SecureByDesign #LLMSecurity

Suggested sharing checklist: link to your public copy, provide an appropriate license, remove private hostnames and owner details, and do not claim certification or comprehensive protection.
