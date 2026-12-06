"""Evaluate a separately authored challenge corpus without changing the rule pack."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import tempfile
import time
import subprocess
from benchmark.validate import validate
from benchmark.evaluate import evaluate
from flawops.engine import run_tool


def run(root, docker):
    source = root / 'benchmark/challenge'
    validate(source)
    manifest_bytes = (source / 'manifest.json').read_bytes()
    manifest = json.loads(manifest_bytes)
    rules = (root / 'rules/flawops-mvp.yml').read_bytes()
    with tempfile.TemporaryDirectory(prefix='flawops-challenge-') as tmp:
        tmp = Path(tmp)
        target = tmp / 'source'
        shutil.copytree(source / 'fixtures', target)
        expected = {v['path'].removeprefix('fixtures/'): v['sha256'] for c in manifest['cases'] for v in c['variants'].values()}
        actual = {p.relative_to(target).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for p in target.rglob('*') if p.is_file()}
        if actual != expected:
            raise ValueError('Snapshot differs from manifest')
        (tmp / 'rules').mkdir()
        (tmp / 'rules/flawops-mvp.yml').write_bytes(rules)
        start = time.monotonic()
        report = run_tool('semgrep', tmp, target, docker)
        seconds = round(time.monotonic() - start, 3)
        result = evaluate(manifest, report)
    return {**result, 'status':'completed', 'duration_seconds':seconds, 'scanner_version':report.get('version'), 'manifest_sha256':hashlib.sha256(manifest_bytes).hexdigest(), 'rules_sha256':hashlib.sha256(rules).hexdigest(), 'dataset':'separately authored challenge fixtures; not independently sourced or blind'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--docker', action='store_true')
    args = parser.parse_args()
    try:
        print(json.dumps(run(Path.cwd().resolve(), args.docker), indent=2))
        return 0
    except (OSError, ValueError, TypeError, KeyError, RuntimeError, AttributeError, SyntaxError, subprocess.SubprocessError) as exc:
        print(json.dumps({'status':'failed', 'failure_type':type(exc).__name__}))
        return 2

if __name__ == '__main__':
    raise SystemExit(main())
