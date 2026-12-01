"""Validate the static corpus without importing or executing any fixture."""
import argparse
import hashlib
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def validate(root: Path = ROOT) -> dict:
    root = root.resolve()
    manifest = json.loads((root / 'manifest.json').read_text(encoding='utf-8'))
    if manifest.get('schema_version') != 1 or not isinstance(manifest.get('cases'), list) or not manifest['cases']:
        raise ValueError('Unsupported or empty manifest')
    ids, paths = set(), set()
    counts = {'vulnerable': 0, 'patched': 0}
    for case in manifest['cases']:
        case_id = case['id']
        if not re.fullmatch(r'BENCH-\d{3}', case_id) or case_id in ids:
            raise ValueError(f'Invalid or duplicate case ID: {case_id}')
        ids.add(case_id)
        if not re.fullmatch(r'CWE-[1-9]\d*', case['cwe']):
            raise ValueError(f'Invalid CWE: {case_id}')
        if not case['category'].strip() or not case['assumptions'].strip():
            raise ValueError(f'Missing description: {case_id}')
        variants = case['variants']
        if set(variants) != {'vulnerable', 'patched'}:
            raise ValueError(f'Incomplete pair: {case_id}')
        digests = set()
        for name, variant in variants.items():
            rel = Path(variant['path'])
            if (len(rel.parts) != 3 or rel.parts[:2] != ('fixtures', name)
                    or rel.suffix != '.py' or rel in paths or rel.is_absolute()):
                raise ValueError(f'Invalid or duplicate path: {rel}')
            path = root / rel
            if path.resolve() != path or not path.is_file():
                raise ValueError(f'Missing or symlinked fixture: {rel}')
            if variant['expected_vulnerable'] is not (name == 'vulnerable'):
                raise ValueError(f'Invalid expected label: {rel}')
            data = path.read_bytes()
            digest = hashlib.sha256(data).hexdigest()
            if digest != variant['sha256']:
                raise ValueError(f'Hash mismatch: {rel}')
            compile(data, str(rel), 'exec')  # syntax only, no execution
            lines = data.decode('utf-8').splitlines()
            line = variant['line']
            if type(line) is not int or not 1 <= line <= len(lines) or not lines[line - 1].strip():
                raise ValueError(f'Invalid line anchor: {rel}')
            paths.add(rel)
            digests.add(digest)
            counts[name] += 1
        if len(digests) != 2:
            raise ValueError(f'Identical pair: {case_id}')
    actual = {p.relative_to(root) for p in (root / 'fixtures').rglob('*.py')}
    if actual != paths:
        raise ValueError('Unregistered fixture files')
    return {'schema_version': 1, 'pairs': len(ids), 'fixtures': len(paths), **counts,
            'status': 'validated', 'scanner_executed': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args()
    try:
        print(json.dumps(validate(), indent=2))
    except (OSError, ValueError, KeyError, TypeError, AttributeError, SyntaxError) as exc:
        parser.exit(1, f'Validation failed: {exc}\n')


if __name__ == '__main__':
    main()
