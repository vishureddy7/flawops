# Batch 4 — Dashboard and scanner integrations

## Local dashboard

From the repository root, activate the existing virtual environment and run:

```bash
python -m flawops.dashboard
```

Open http://127.0.0.1:8200/. It reads `artifacts/flawops.db` in read-only mode and presents severity distribution, scan history, finding states, reviewed CVSS scores and audit events. The CLI remains the only interface for mutations. All rendered data is escaped; no external scripts or styles are loaded. Bind only to loopback, do not expose or reverse proxy this unauthenticated dashboard, and do not share private assessment metadata. Active metrics exclude false-positive, risk-accepted and verified-fixed findings, but this does not affect the CI gate. Scan failure is not evidence of safety.

## Docker scanners

```bash
python -m flawops.docker_scans prepare
python -m flawops.engine scan --scope lab --tools semgrep gitleaks trivy --docker
python -m flawops.docker_scans zap --variant patched
python -m flawops.docker_scans image
python -m flawops.engine report
```

The preparation step pulls Gitleaks and Trivy using release digests published in their official GitHub packages, and ZAP using its stable tag. The Trivy vulnerability database updater receives network access and a dedicated Docker cache volume, not project files or the Docker socket. Repeat preparation to refresh the vulnerability database. Source scans mount only a disposable selected-source copy, read-only, with network disabled. No Git history is scanned by the Gitleaks directory scan; it is not a replacement for checking repository history before publishing. Reports may contain sensitive data in temporary storage, and only selected normalized metadata is persisted. No raw report should be committed.

The lab requirements contain ranges rather than a fully pinned environment. Trivy's source manifest scan therefore does not establish which transitive versions are installed. The separate image scan builds a synthetic patched lab image, inspects its exact image ID, saves it as a temporary archive, scans that archive and deletes the temporary image. No Docker socket is passed to scanners. The image includes the lab dependencies installed at build time; the base image is not yet pinned to a digest and dependency resolution can vary. These builds use network access for dependency installation, without copying `.env` or Git history. The image scan and source scan findings are separate assets, not cross-scanner deduplicated.

The ZAP runner builds a fresh synthetic lab container with `--network none` and no published ports. ZAP joins only its network namespace; both services communicate over that container's loopback. Only the fixed 8101/8102 targets are possible. It uses the unauthenticated **passive** baseline spider starting at `/docs`, not an authenticated API or active vulnerability scan. Do not count absence of alerts as authorization verification. The runner copies its report from the stopped container and removes both containers and the synthetic image on completion or failure. For additional coverage use the existing paired authorization checks. The ZAP stable tag is mutable; an exact image digest must be recorded for final reproducibility. Initial live execution on Kali is required for all new Docker paths.

A scan command may report findings, and genuine findings must be reviewed rather than suppressed. A failed scan returns nonzero. To enforce the high/critical gate for the three source scanners, append `--gate`; unknown severity also blocks. Without `--gate`, successfully completed scans can return zero even if their findings would block the gate.

## Additional report adapters

Existing import command now supports CodeQL SARIF 2.1.0 and Checkov JSON, alongside Semgrep, Trivy, Gitleaks and ZAP. Imports are not gate-eligible because coverage is unverified. These adapters do not install or execute CodeQL or Checkov. SARIF paths must be repository-relative, not arbitrary URLs or absolute local paths. Checkov's missing severity is preserved as unknown.

```bash
python -m flawops.engine import codeql /path/to/codeql.sarif --asset lab --revision "$(git rev-parse HEAD)"
python -m flawops.engine import checkov /path/to/checkov.json --asset iac --revision "$(git rev-parse HEAD)"
```

These examples require real reports. CodeQL execution/workflow, Terraform fixtures, Checkov execution, PostgreSQL engine migration, AI integration, deployment enforcement, independent holdout benchmarking and final documentation remain planned. No test results for these external scanners are claimed until live execution.

## References

- https://github.com/aquasecurity/trivy/pkgs/container/trivy/1384780141?tag=0.76.0
- https://github.com/gitleaks/gitleaks/pkgs/container/gitleaks/
- https://trivy.dev/docs/latest/configuration/cache/
- https://www.zaproxy.org/docs/docker/baseline-scan/
- https://docs.github.com/en/code-security/reference/code-scanning/sarif-files/sarif-support
- https://github.com/bridgecrewio/checkov/blob/main/docs/2.Basics/Reviewing%20Scan%20Results.md
