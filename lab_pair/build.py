"""Materialize two source trees without copying credentials or changing the baseline."""
import argparse
import hashlib
import json
import shutil
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FILES = ('__init__.py', 'main.py', 'models.py', 'auth.py', 'db.py', 'seed.py', 'configure_auth.py', 'requirements.txt')
# Each change targets a single, deliberately selected source fragment.
CHANGES = {
    'LAB-001': (
        '        ProjectRow.id == project_id,\n        ProjectRow.tenant_id == user.tenant_id,\n    )\n    project = db.scalar(statement)',
        '        ProjectRow.id == project_id,\n        # LAB-001: intentionally missing tenant check in training copy.\n    )\n    project = db.scalar(statement)',
    ),
    'LAB-002': (
        'def list_users(user: Admin, db: DB) -> list[User]:',
        'def list_users(user: Annotated[User, Depends(current_user)], db: DB) -> list[User]:',
    ),
    'LAB-003': (
        '        DocumentRow.id == document_id, document_scope(project_id, user)\n    ))',
        '        DocumentRow.id == document_id  # LAB-003: intentionally missing parent scope.\n    ))',
    ),
}


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def build(output: Path) -> None:
    output = output.absolute()
    if output.exists() or output.is_symlink():
        raise FileExistsError(f'{output} already exists; choose a new output directory')
    sources = {name: (ROOT / 'lab' / name).read_bytes() for name in FILES}
    changed = sources['main.py'].decode()
    for case, (old, new) in CHANGES.items():
        if changed.count(old) != 1:
            raise RuntimeError(f'{case}: expected exactly one source match; no output built')
        changed = changed.replace(old, new, 1)
    compile(changed, 'lab/main.py', 'exec')
    output.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix='.pair-', dir=output.parent))
    try:
        manifest = {'baseline_files': {name: sha(data) for name, data in sources.items()}, 'variants': {}, 'cases': list(CHANGES)}
        for variant in ('patched', 'vulnerable'):
            target = staging / variant
            (target / 'lab').mkdir(parents=True)
            for name, data in sources.items():
                if name == 'main.py' and variant == 'vulnerable':
                    data = changed.encode()
                (target / 'lab' / name).write_bytes(data)
            shutil.copyfile(ROOT / 'lab_pair' / 'runner.py', target / 'run.py')
            (target / 'variant.txt').write_text(variant + '\n')
            manifest['variants'][variant] = sha((target / 'lab/main.py').read_bytes())
        (staging / 'manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
        staging.rename(output)
    finally:
        if staging.exists():
            shutil.rmtree(staging)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, default=ROOT / 'artifacts' / 'paired')
    args = parser.parse_args()
    try:
        build(args.output)
    except (OSError, RuntimeError) as exc:
        parser.exit(1, f'Build failed: {exc}\n')
    print(f'Built two synthetic lab source trees at {args.output.absolute()}')
