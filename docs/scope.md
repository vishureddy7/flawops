# Scope and safety

- Scan only isolated, owned or explicitly authorized environments.
- Deliberately vulnerable lab must not share platform database, credentials or
  a host Docker socket; no public deployment. Use synthetic data only.
- Do not publish real secrets or raw scanner evidence. Treat tool output as
  untrusted input. Redact before logs, persistence or AI submission.
- Scanner execution must be allowlisted, resource limited and isolated.
- No automatic AI-driven finding suppression, code changes or deployment approval.
- Phase 1 uses synthetic metadata only; active scans and external providers are absent.
