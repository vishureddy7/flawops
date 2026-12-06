import json
from pathlib import Path
import subprocess
import sys

import pytest
from flawops.engine import Store, gate, normalize, snapshot
from flawops.models import Severity


def semgrep(sev='ERROR'):
    return {'errors': [], 'results': [{'check_id':'flawops.test','path':'main.py','start':{'line':2,'col':1},'extra':{'severity':sev,'metadata':{'cwe':['CWE-89: SQL injection']},'lines':'DO_NOT_STORE_SECRET'}}]}


def test_semgrep():
    f, = normalize('semgrep',semgrep(),'lab','rev')
    assert f.severity == Severity.HIGH and f.cwe=='CWE-89'
    assert f.locator=='main.py:2:1'


def test_duplicate():
    report=semgrep(); report['results']*=2
    assert len(normalize('semgrep',report,'lab','rev'))==1


@pytest.mark.parametrize('report',[{}, {'results':[]}, {'errors':[{}],'results':[]}, {'errors':[],'results':{}}, {'errors':[],'results':[None]}])
def test_invalid_semgrep(report):
    with pytest.raises((ValueError, KeyError)):
        normalize('semgrep',report,'lab','rev')


@pytest.mark.parametrize('path',['../secret.py','/etc/passwd','main.py\n'])
def test_path_rejected(path):
    data=semgrep(); data['results'][0]['path']=path
    with pytest.raises(ValueError): normalize('semgrep',data,'lab','rev')


def test_trivy():
    data={'SchemaVersion':2,'Results':[{'Target':'requirements.txt','Vulnerabilities':[{'VulnerabilityID':'CVE-2020-1234','PkgName':'demo','InstalledVersion':'1.0','Severity':'CRITICAL','CweIDs':['CWE-79']}]}]}
    f,=normalize('trivy',data,'lab','rev')
    assert f.severity==Severity.CRITICAL and f.cwe=='CWE-79'


def test_trivy_missing_results():
    with pytest.raises(ValueError): normalize('trivy',{'SchemaVersion':2},'lab','rev')


def test_gitleaks():
    f,=normalize('gitleaks',[{'RuleID':'test-rule','File':'a.py','StartLine':1,'StartColumn':2,'Secret':'DO_NOT_STORE_SECRET'}],'lab','rev')
    assert f.severity==Severity.HIGH and f.locator=='a.py:1:2'


def zap(uri='http://127.0.0.1:8101/projects?token=SECRET'):
    return {'site':[{'alerts':[{'pluginid':'10001','riskcode':'2','cweid':'79','instances':[{'uri':uri,'method':'GET','param':'name','evidence':'SECRET'}]}]}]}


def test_zap():
    f,=normalize('zap',zap(),'vulnerable','rev')
    assert f.locator=='GET:projects:name' and f.severity==Severity.MEDIUM


@pytest.mark.parametrize('url',['https://example.org/x','http://127.0.0.1:8000/x','http://user:pass@127.0.0.1:8101/x'])
def test_zap_scope(url):
    with pytest.raises(ValueError): normalize('zap',zap(url),'lab','rev')


@pytest.mark.parametrize('status,sev,expected',[('completed','ERROR',False),('completed','WARNING',True),('failed','WARNING',False),('imported','INFO',False),('completed','weird',False)])
def test_gate(status,sev,expected):
    assert gate([(status,normalize('semgrep',semgrep(sev),'lab','rev'))])==expected


def test_gate_empty():
    assert not gate([])
    assert gate([('completed',[])])
    assert not gate([('failed',[])])


def test_history_and_lifecycle(tmp_path):
    store=Store(tmp_path/'db.sqlite')
    try:
        f,=normalize('semgrep',semgrep(),'lab','r1')
        store.record('semgrep','lab','r1','completed',[f],1,'test')
        for state in ('confirmed','fix_pending','verified_fixed'):
            store.transition(f.fingerprint,state,'test reason')
        store.record('semgrep','lab','r2','completed',[],1,'test')
        assert store.report()['findings'][0]['state']=='verified_fixed'
        f2,=normalize('semgrep',semgrep(),'lab','r3')
        store.record('semgrep','lab','r3','completed',[f2],1,'test')
        result=store.report()
        assert len(result['findings'])==1 and len(result['runs'])==3
        assert result['findings'][0]['state']=='confirmed'
        assert len(result['events'])==4
        assert 'DO_NOT_STORE_SECRET' not in json.dumps(result)
    finally: store.close()


def test_invalid_transition(tmp_path):
    store=Store(tmp_path/'db.sqlite')
    try:
        f,=normalize('semgrep',semgrep(),'lab','r1')
        store.record('semgrep','lab','r1','completed',[f],1,'test')
        with pytest.raises(ValueError): store.transition(f.fingerprint,'verified_fixed','skip')
        with pytest.raises(ValueError): store.transition(f.fingerprint,'confirmed',' ')
    finally: store.close()


def test_snapshot(tmp_path):
    lab=tmp_path/'lab'; lab.mkdir(); dest=tmp_path/'out'; dest.mkdir()
    (lab/'main.py').write_text('print(1)'); (lab/'.env').write_text('secret'); (lab/'private.txt').write_text('secret')
    snapshot(tmp_path,'lab',dest)
    assert sorted(x.name for x in dest.iterdir())==['main.py']


def test_snapshot_rejects_link(tmp_path):
    lab=tmp_path/'lab'; lab.mkdir(); (lab/'link.py').symlink_to('/etc/passwd')
    with pytest.raises(ValueError): snapshot(tmp_path,'lab',tmp_path/'out')


def test_cli_import(tmp_path):
    p=tmp_path/'report.json'; p.write_text(json.dumps(semgrep()))
    from flawops import engine
    import os
    env=os.environ.copy(); env['PYTHONPATH']=str(Path(engine.__file__).parents[1])
    cmd=[sys.executable,'-m','flawops.engine','--db',str(tmp_path/'db.sqlite')]
    result=subprocess.run(cmd+['import','semgrep',str(p),'--asset','lab','--revision','r1'],env=env,capture_output=True,text=True)
    assert result.returncode==0, result.stderr
    result=subprocess.run(cmd+['report'],env=env,capture_output=True,text=True)
    assert result.returncode==0 and len(json.loads(result.stdout)['findings'])==1
