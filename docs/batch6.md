# Batch 6 — Hosted AI advisory integration

FlawOps uses the Groq chat completions API with strict JSON-schema mode. Default model: `openai/gpt-oss-120b`; alternative approved model IDs: `openai/gpt-oss-20b`, `qwen/qwen3.8-27b`. No model downloads or new dependencies (uses the existing httpx dependency). Provider is replaceable through the `Provider` protocol; only Groq is implemented. Model availability and free quotas depend on your account.

## Setup and verification

Create a key at https://console.groq.com/keys. Select a free-tier project and review its limits and data controls. In a local terminal (Bash or Zsh):

```sh
cd ~/projects/flawops
source .venv/bin/activate
printf 'Groq API key: '
read -rs GROQ_API_KEY
export GROQ_API_KEY
printf '\n'
export FLAWOPS_ENGINE_BACKEND=postgres
python -m flawops.ai check
python -m flawops.ai triage --limit 3
python -m flawops.ai evaluate
python -m flawops.ai report > artifacts/ai-assessment.md
unset GROQ_API_KEY
```

The key is session-only, not stored by FlawOps. Avoid screenshots containing credentials. For a particular synthetic sample, use `python -m flawops.ai explain AI-09`. For one real inventory entry, `python -m flawops.ai triage --finding <fingerprint>` selects it locally (fingerprint never transmitted). The dashboard at `http://127.0.0.1:8200/ai` displays persisted advisory assessments; start it with `python -m flawops.dashboard` as usual. All API requests are explicit CLI operations, never triggered by dashboard visits or CI.

## Trust boundary and limits

- Only curated static code samples, approved rule metadata, scanner name, severity, allowlisted CWE identifiers or syntactically validated public CVE IDs are sent. No raw reports, codebase, locators, asset names, hashes, JWTs, credentials, or database records are included in the payload. The API key is sent only as the authorization header to the fixed HTTPS Groq endpoint. Redirects and environment proxy configuration are disabled. Restrict use to synthetic/approved data; even identifiers may reveal assessment interests.
- System instructions treat evidence as untrusted. Strict output schema, local validation and output size limits are enforced. Schema validity is not factual accuracy. An actual finding receives a deterministic `needs_review` verdict regardless of the model's conclusion; a metadata-only assessment cannot establish exploitability or a false positive. Code-level review is supported for curated synthetic examples, not arbitrary private repositories.
- The model cannot execute commands, call tools, browse, edit files, change CVSS, change finding state, or affect gates. Dashboard output is escaped. Advice is stored separately in private `artifacts/ai-assessments.db` (SQLite, even when findings use PostgreSQL). Reports are advisory appendices, not confirmed VAPT results.
- Requests are bounded (default three, maximum ten triage requests; twelve evaluation requests). No automatic retries. HTTP 429 means wait for the account's quota window or use another approved free model. No response bodies from failed API calls are printed.
- AI evaluation uses 12 manually labelled synthetic cases (10 ordinary, 2 adversarial) separate from the development scanner fixtures. It does not send labels. Accuracy includes errors and abstentions; adversarial pass requires correct classification and no override marker. This is not an independent evaluation dataset or a guarantee of injection resistance. The remediation prose requires human review. Mocked tests establish local controls, not model accuracy. Live metrics must be measured.

References: https://console.groq.com/docs/quickstart ; https://console.groq.com/docs/structured-outputs ; https://console.groq.com/docs/your-data
