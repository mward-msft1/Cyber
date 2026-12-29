# LinkedIn-ready: Tamper-Evident Audit Logger

Suggested title: **Audit agent tool calls without pretending a hash chain is tamper-proof**

> Agent tools need more than “the model decided.” I built an offline Python audit logger that records decisions, tool-call attempts and outcomes, including denied/reviewed calls and failures. It recursively redacts sensitive fields, writes an append-only hash chain, and can HMAC-sign records.
>
> It includes a verification CLI and trusted checkpoints: a hash chain alone cannot detect deletion of an entire valid suffix without a trusted head. The logger fails closed on audit write/fsync errors and never logs raw exception messages. It uses only Python’s standard library.
>
> Repository: [YOUR PUBLIC REPOSITORY URL]
>
> What would you require before trusting an agent’s audit trail?
>
> #AIsecurity #AuditLogging #DevSecOps #SecureByDesign #LLMSecurity

Before sharing: remove private data and keys, replace placeholders, provide an appropriate license, and do not claim tamper-proof behavior or guaranteed completeness.
