# LinkedIn share draft

Shadow AI is hard to govern if you cannot see which endpoints and models are actually in use.

I’m sharing a small, offline Python project that flags unapproved LLM endpoints and observed model usage from sanitized proxy, DNS, and gateway telemetry. It includes editable policy templates, synthetic baseline/alert scenarios, scoped expiring exceptions, and step-by-step setup instructions.

It uses only Python’s standard library, makes no outbound calls, and never needs an API key. It is designed to avoid collecting prompts or responses. DNS and TLS SNI cannot tell you which model was used; that requires trusted gateway metadata or a verified model path.

This is a starting point for a security review, not a guarantee of complete visibility or a replacement for enforcement. If useful, adapt the templates to your own environment and share what you learned.

#CyberSecurity #AIGovernance #ShadowAI #Python #SecurityEngineering

Suggested link: replace this line with your published repository/folder URL before posting. No performance metrics, customer outcomes or adoption claims are implied.
