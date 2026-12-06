# Release candidate checklist and demo

Run from the repository root with the virtual environment activated. Do not publish until the secret check has been reviewed. Preserve the existing Git history.

## Final checks

```bash
python -m pytest -q
python -m lab_pair.verify
export FLAWOPS_ENGINE_BACKEND=postgres
FLAWOPS_TEST_ENGINE_POSTGRES=1 python -m pytest -q tests/test_batch5.py
python -m flawops.engine scan --scope lab --tools semgrep gitleaks trivy --docker
python -m flawops.cloud_scans scan --variant vulnerable
python -m flawops.cloud_scans scan --variant patched
```

Use the Batch 5 setup if the engine database or Checkov image is unavailable. Review all returned statuses, not just finding counts. If the AI evaluation has not run, configure the session-only key as in Batch 6 and run `python -m flawops.ai evaluate`. Do not put secrets in the repository. Record actual outputs and limitations in release-evidence.md rather than claiming success for unrun tools.

## Publication

Review the MIT license and intended publication rights. Commit the release documentation, then run `python scripts/prepublish.py`. A nonzero result blocks publication; review privately, rotate any exposed secret and remediate history before pushing. The history scan is not a proof that every secret is absent. Review tracked files and private evidence manually. The script does not push or change files in the repository.

If the repository has no existing remote, install GitHub CLI, authenticate and create an empty public repository under your account:

```bash
gh auth login
gh auth status
git remote -v
gh repo create flawops --public --source=. --remote=origin --push
```

If a remote already exists, verify ownership and destination; do not overwrite it automatically. GitHub Actions should run the security and CodeQL workflows. Check the actual run logs and downloadable SARIF. Use advanced CodeQL setup (the supplied workflow), not duplicate default setup. Import the SARIF following Batch 5 documentation. Under Settings > Rules > Rulesets, require pull requests and the observed security check for main; verify enforcement using a controlled failing pull request. Optionally require CodeQL results separately. No real deployment is configured. Publish a release tag only after reviewing test status and known limitations.

## Demo (approximately 3 minutes, record locally)

1. Show the README architecture and explain the trust boundaries.
2. Run `python -m lab_pair.verify`; show the three authorization regressions plus legitimate-access controls.
3. Show the development and challenge benchmark results, including six misses.
4. Show the lab gate passing and explain why the intentionally vulnerable benchmark blocks.
5. Open the dashboard and filter the discussion by asset: benchmark, image, lab and cloud; show actual scan history and failed scans. Explain that scanner alerts are not confirmed findings.
6. Open `/ai`; explain metadata-only input, human review and why AI cannot affect the gate. Show measured evaluation results only if available.
7. Show the actual GitHub Actions status and discuss limitations. Never record API keys, passwords, tokens, terminal history or private evidence.

## References

- https://docs.github.com/en/migrations/importing-source-code/using-the-command-line-to-import-source-code/adding-locally-hosted-code-to-github
- https://docs.github.com/en/code-security/how-tos/find-and-fix-code-vulnerabilities/configure-code-scanning/configuring-advanced-setup-for-code-scanning
- https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/creating-rulesets-for-a-repository
- https://github.com/gitleaks/gitleaks
