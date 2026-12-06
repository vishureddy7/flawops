import json
from pathlib import Path
import pytest
from fastapi.testclient import TestClient
from benchmark.validate import validate
from benchmark import challenge_eval
from lab.main import app

ROOT = Path(__file__).resolve().parents[1]


def test_challenge_integrity():
    result = validate(ROOT/'benchmark/challenge')
    assert result['pairs'] == 10 and result['fixtures'] == 20
    dev = json.loads((ROOT/'benchmark/manifest.json').read_text())
    challenge = json.loads((ROOT/'benchmark/challenge/manifest.json').read_text())
    digests = lambda m: {v['sha256'] for c in m['cases'] for v in c['variants'].values()}
    assert not digests(dev) & digests(challenge)


def test_challenge_no_hits_are_misses(monkeypatch):
    def fake(tool, root, target, docker):
        paths = [p.relative_to(target).as_posix() for p in target.rglob('*.py')]
        return {'results':[], 'errors':[], 'paths':{'scanned':paths}}
    monkeypatch.setattr(challenge_eval, 'run_tool', fake)
    result = challenge_eval.run(ROOT, False)
    assert (result['tp'],result['fp'],result['tn'],result['fn']) == (0,0,10,10)
    assert result['status'] == 'completed' and result['recall'] == 0


def test_challenge_missing_coverage(monkeypatch):
    monkeypatch.setattr(challenge_eval, 'run_tool', lambda *a: {'results':[], 'errors':[], 'paths':{'scanned':[]}})
    with pytest.raises(ValueError): challenge_eval.run(ROOT, False)


@pytest.mark.parametrize('path,status',[('/health',200),('/missing',404),('/docs',200),('/openapi.json',200)])
def test_response_headers(path,status):
    with TestClient(app) as client:
        r=client.get(path)
        assert r.status_code == status
        assert r.headers['x-frame-options']=='DENY'
        assert r.headers['x-content-type-options']=='nosniff'
        assert r.headers['cache-control']=='no-store'
        assert r.headers['referrer-policy']=='no-referrer'
        if path != '/docs': assert "frame-ancestors 'none'" in r.headers['content-security-policy']
        else: assert 'SwaggerUIBundle' in r.text
