import hashlib
import json
import shutil

import pytest

from benchmark.validate import ROOT, validate


@pytest.fixture
def corpus(tmp_path):
    target = tmp_path / 'benchmark'
    shutil.copytree(ROOT, target, ignore=shutil.ignore_patterns('__pycache__'))
    return target


def change(root, edit):
    path = root / 'manifest.json'
    data = json.loads(path.read_text())
    edit(data)
    path.write_text(json.dumps(data))


def test_valid_corpus():
    result = validate()
    assert result == {'schema_version': 1, 'pairs': 16, 'fixtures': 32,
                      'vulnerable': 16, 'patched': 16, 'status': 'validated',
                      'scanner_executed': False}


@pytest.mark.parametrize('edit', [
    lambda d: d.update(schema_version=2),
    lambda d: d['cases'].append(d['cases'][0]),
    lambda d: d['cases'][0].update(cwe='invalid'),
    lambda d: d['cases'][0]['variants'].pop('patched'),
    lambda d: d['cases'][0]['variants']['vulnerable'].update(expected_vulnerable=False),
    lambda d: d['cases'][0]['variants']['patched'].update(path='../outside.py'),
    lambda d: d['cases'][0]['variants']['patched'].update(line=9999),
])
def test_invalid_manifest(corpus, edit):
    change(corpus, edit)
    with pytest.raises(ValueError):
        validate(corpus)


def test_modified_source(corpus):
    (corpus / 'fixtures/patched/sql_query.py').write_text('# changed\n')
    with pytest.raises(ValueError, match='Hash mismatch'):
        validate(corpus)


def test_unregistered_source(corpus):
    (corpus / 'fixtures/patched/extra.py').write_text('pass\n')
    with pytest.raises(ValueError, match='Unregistered'):
        validate(corpus)


def test_syntax_checked_without_running(corpus):
    path = corpus / 'fixtures/patched/sql_query.py'
    source = b'def broken(\n'
    path.write_bytes(source)
    change(corpus, lambda d: d['cases'][0]['variants']['patched'].update(
        sha256=hashlib.sha256(source).hexdigest()))
    with pytest.raises(SyntaxError):
        validate(corpus)


def test_no_fixture_execution(corpus):
    path = corpus / 'fixtures/patched/sql_query.py'
    source = b"raise RuntimeError('must not execute')\n"
    path.write_bytes(source)
    change(corpus, lambda d: d['cases'][0]['variants']['patched'].update(
        sha256=hashlib.sha256(source).hexdigest(), line=1))
    assert validate(corpus)['status'] == 'validated'
