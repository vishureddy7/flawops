import json
from pathlib import Path
import pytest
from benchmark.evaluate import evaluate
from flawops.cvss import base_score
from flawops.engine import Store, normalize
from lab_pair.verify import verify

ROOT=Path(__file__).resolve().parents[1]
V='CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'

@pytest.mark.parametrize('vector,score,sev',[
    (V,9.8,'critical'),
    (V.replace('S:U','S:C'),10.0,'critical'),
    (V.replace('C:H/I:H/A:H','C:N/I:N/A:N'),0.0,'none'),
    ('CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N',6.5,'medium'),
    ('CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N',6.1,'medium'),
    ('CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N',1.8,'low'),
])
def test_cvss(vector,score,sev):
    result=base_score(vector)
    assert result['score']==score and result['severity']==sev

@pytest.mark.parametrize('vector',[V.replace('3.1','4.0'),V+'/E:H',V.replace('A:H','C:H'),V.replace('S:U','S:X'),V.replace('PR:N','PR:X'),V.rsplit('/',1)[0]])
def test_invalid_cvss(vector):
    with pytest.raises(ValueError): base_score(vector)


def report_for(manifest, hits):
    paths=[v['path'].removeprefix('fixtures/') for c in manifest['cases'] for v in c['variants'].values()]
    results=[]
    for case in manifest['cases']:
        for variant in case['variants'].values():
            path=variant['path'].removeprefix('fixtures/')
            if path in hits:
                results.append({'check_id':case['rule_id'],'path':path,'start':{'line':variant['line'],'col':1},'end':{'line':variant['line'],'col':10},'extra':{'severity':'ERROR','metadata':{'cwe':case['cwe']}}})
    return {'results':results,'paths':{'scanned':paths},'errors':[]}

@pytest.fixture
def corpus():
    return json.loads((ROOT/'benchmark/manifest.json').read_text())


def test_perfect_synthetic(corpus):
    hits={c['variants']['vulnerable']['path'].removeprefix('fixtures/') for c in corpus['cases']}
    result=evaluate(corpus,report_for(corpus,hits))
    assert (result['tp'],result['fp'],result['tn'],result['fn'])==(16,0,16,0)
    assert result['precision']==result['recall']==result['f1']==1


def test_errors_and_false_positives(corpus):
    case=corpus['cases'][0]; hits={case['variants'][k]['path'].removeprefix('fixtures/') for k in ('vulnerable','patched')}
    report=report_for(corpus,hits); report['results'].append(report['results'][0].copy())
    result=evaluate(corpus,report)
    assert (result['tp'],result['fp'],result['tn'],result['fn'])==(1,1,15,15)
    assert result['recall']==result['false_positive_rate']==.0625


def test_wrong_rule_not_true_positive(corpus):
    path=corpus['cases'][0]['variants']['vulnerable']['path'].removeprefix('fixtures/')
    report=report_for(corpus,{path}); report['results'][0]['check_id']='unrelated.rule'
    result=evaluate(corpus,report)
    assert result['tp']==0 and len(result['unexpected_alerts'])==1
    assert result['precision'] is None


def test_wrong_line_not_true_positive(corpus):
    path=corpus['cases'][0]['variants']['vulnerable']['path'].removeprefix('fixtures/')
    report=report_for(corpus,{path}); report['results'][0]['start']['line']=999; report['results'][0]['end']['line']=999
    assert evaluate(corpus,report)['tp']==0

@pytest.mark.parametrize('edit',[lambda r:r['paths']['scanned'].pop(),lambda r:r.update(errors=[{}]),lambda r:r.pop('paths')])
def test_incomplete_scan(corpus,edit):
    report=report_for(corpus,set()); edit(report)
    with pytest.raises(ValueError): evaluate(corpus,report)


def test_cvss_persistence(tmp_path,corpus):
    path=corpus['cases'][0]['variants']['vulnerable']['path'].removeprefix('fixtures/')
    finding,=normalize('semgrep',report_for(corpus,{path}),'benchmark','rev')
    store=Store(tmp_path/'db')
    try:
        store.record('semgrep','benchmark','rev','completed',[finding],1,'synthetic test')
        store.score(finding.fingerprint,V,'Reviewed test vector')
        report=store.report()
        assert report['findings'][0]['severity']=='high'
        assert report['cvss_assessments'][0]['score']==9.8
        with pytest.raises(ValueError): store.score('missing',V,'test')
    finally: store.close()


def test_paired_authorization():
    result=verify()
    assert result['checks']==14
