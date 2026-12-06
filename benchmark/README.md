# FlawOps static benchmark — development corpus v1

Sixteen manually labelled pairs (32 Python fixtures), each targeting one CWE under the assumptions in `manifest.json`. These are not routes, not imported by the lab and not executed by the validator. Never deploy the vulnerable examples. Use only synthetic/owned environments. The patched label means the intended weakness is addressed in context, not that the file is universally secure.

From the repository root:

```sh
python -m benchmark.validate
python -m pytest -q tests/test_benchmark.py
```

The manifest maps case IDs and CWEs to paths, expected labels, source line anchors and SHA-256 digests. The validator checks metadata, completeness, source integrity and syntax. It does not prove exploitability or scanner accuracy. The `lab_pair` runtime checks are separate. The evaluator runs Semgrep separately.

Scoring: `python -m benchmark.evaluate --docker` scans only `benchmark/fixtures`, matches rule ID and labelled source line within the result range, counts each fixture once per intended weakness, and reports unmatched alerts separately. Unmatched alerts are not included in the per-rule confusion matrix. `--require-perfect` fails on any FN, FP or unmatched alert. The evaluator refuses incomplete scanner coverage. Record scanner version, configuration and corpus revision. Development examples are not held-out cases; add a separate unseen corpus before claiming generalization. Do not treat scan failures or unsupported categories as clean results. Exclude deliberately vulnerable fixtures from deployment gates while running a dedicated benchmark job against them.

Path traversal assumes a trusted document directory without concurrent attacker-controlled changes; the cookie example assumes HTTPS; the token fixture evaluates randomness only, not token lifecycle. No secrets or real data are included.
