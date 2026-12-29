# LinkedIn sharing template

**Suggested title:** A small, offline prompt-injection firewall for LLM applications

**Post draft (replace bracketed placeholders):**

I built a Python 3.10+ standard-library template that screens direct user messages and indirect tool/web/document output before an application forwards them to an LLM.

It provides explainable rule IDs, separate detection and confidence fields, configurable review/block thresholds, an approved-action allowlist, and JSON/exit-code output. It includes synthetic attack demonstrations, benign examples and a no-network integration sketch. It does not log raw prompts by default.

What it does not do: guarantee prevention, call a model, or authorize tools. Rules can miss novel attacks and flag benign content. You still need model-side isolation, tool least privilege, approvals and egress controls.

I’m sharing it as a starting point for teams to adapt and test, not as a production security guarantee. [REPLACE_ME: add a public repository link and your own validation results if available.]

What false positives or indirect-input patterns would you add to an evaluation set? [REPLACE_ME: optional hashtags or a short personal note.]

**Before posting:** link only public material; remove organization-specific data and secrets; describe any local evaluation honestly; do not claim tested prevention rates, perfect coverage, or independent certification.
