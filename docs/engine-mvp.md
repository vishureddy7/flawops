# FlawOps engine MVP

Run from the repository root with the existing venv active. No additional Python packages required for the engine.

```
python -m pytest -q
python -m flawops.engine scan --scope benchmark --docker
python -m flawops.engine scan --scope lab --docker --gate
python -m flawops.engine report
```

The Docker option uses the Semgrep 1.163.0 image (tag, not immutable digest). Pull it first: `docker pull semgrep/semgrep:1.163.0`. Alternatively install Semgrep CE using its official instructions and omit `--docker`. Docker execution is offline after pulling the image, only selected source and a rule file are mounted read-only. The tool scans Python source and requirements.txt files, not the entire repository. The benchmark intentionally has vulnerable examples; do not use its results as a release gate for the actual lab.

Optional native CLI tools (install separately following official docs):

```
python -m flawops.engine scan --scope lab --tools semgrep trivy gitleaks --docker --gate
python -m flawops.engine import zap /path/to/zap-traditional.json --asset vulnerable --revision actual-revision
```

Trivy filesystem dependency scanning can require vulnerability database downloads. The requirements file is not a fully pinned lockfile, so dependency coverage is incomplete. Gitleaks directory mode scans selected source files, not Git history. ZAP traditional JSON report ingestion is restricted to the two local lab ports; FlawOps does not launch ZAP. The engine stores normalized metadata in `artifacts/flawops.db`, separate from the lab database; it does not retain raw scanner bodies, snippets or secret fields. Do not import reports containing real sensitive data, or put secrets in metadata or lifecycle reasons. Metadata is not a universal secret-redaction guarantee. Temporary reports are deleted after processing; OS-level deletion is not secure erasure.

Use `python -m flawops.engine triage FINGERPRINT confirmed --reason 'Reviewed source evidence'` to record a lifecycle transition. The gate still blocks high, critical, unknown and failed scans; it does not bypass findings using triage state. Exit status 0 means successful operation (or passing requested gate), 1 means policy block with `--gate`, 2 means scan/operation failed. A clean selected scan is not proof of application security. External reports have unverified coverage and are not accepted as passing execution gates.

Fingerprint identity is scanner-local and uses source locations; line movements may create new IDs. Absence in a scan never automatically marks a finding fixed. Lifecycle review is local single-operator, with audit events but no authenticated reviewer, expiry enforcement or concurrency guarantees. SQLite is a temporary MVP persistence choice; PostgreSQL migration is deferred. Sixteen custom Semgrep rules are narrow patterns, not general taint analysis. Scanner versions, rule behavior, actual coverage and detection metrics require real runs. Reviewer-entered CVSS v3.1 base vectors and calculated scores are stored independently from scanner severity. See [Batch 3](batch3.md). No scanner results are bundled.

References: https://semgrep.dev/docs/cli-reference/ ; https://trivy.dev/docs/latest/guide/references/configuration/cli/trivy_filesystem/ ; https://github.com/gitleaks/gitleaks ; https://www.zaproxy.org/docs/desktop/addons/report-generation/report-traditional-json/

Severity mapping is policy-based, not CVSS: Semgrep ERROR/WARNING/INFO map to high/medium/info; Gitleaks findings are provisionally high; Trivy uses tool severity and ZAP uses its reported risk level. Identifiers are validated but not guaranteed secret-free. In particular, an identifier can itself contain sensitive text; use synthetic targets only. The gate evaluates selected scan results, not comprehensive coverage.
