import json
from pathlib import Path
import sqlite3
import subprocess

from fastapi.testclient import TestClient
import pytest
from flawops.dashboard import create_app, read_state, render, summary
from flawops.engine import Store, normalize, run_tool
from flawops import docker_scans as ds


def test_dashboard_empty_no_database_created(tmp_path):
    path=tmp_path/'missing.db'
    state=read_state(path)
    assert not path.exists() and summary(state)['findings']==0
    assert 'No records yet.' in render(state)


def test_dashboard_real_state(tmp_path):
    path=tmp_path/'db'
    store=Store(path)
    try:
        data={'errors':[],'results':[{'check_id':'flawops.example','path':'main.py','start':{'line':1,'col':1},'extra':{'severity':'ERROR'}}]}
        f,=normalize('semgrep',data,'lab','rev')
        store.record('semgrep','lab','rev','completed',[f],1,'test')
        store.record('trivy','lab','rev','failed',[],2,'test')
        store.transition(f.fingerprint,'confirmed','<script>alert(1)</script>')
        store.score(f.fingerprint,'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H','reviewed')
    finally: store.close()
    state=read_state(path); result=summary(state)
    assert result['high_critical']==1 and result['failed_runs']==1
    assert result['lifecycle']=={'confirmed':1}
    html=render(state)
    assert 'flawops.example' in html and '9.8' in html and '&lt;script&gt;' in html and '<script>' not in html


def test_dashboard_local_only(tmp_path):
    app=create_app(tmp_path/'db')
    # Use a real loopback client address, supported by Starlette TestClient.
    with TestClient(app,base_url='http://127.0.0.1',client=('127.0.0.1',12345)) as c:
        r=c.get('/'); assert r.status_code==200
        assert r.headers['cache-control']=='no-store' and 'frame-ancestors' in r.headers['content-security-policy']
        assert c.get('/api/summary').json()['active']==0
        assert c.post('/api/summary').status_code==405
        assert c.get('/',headers={'host':'evil.example'}).status_code==400
    with TestClient(app,base_url='http://127.0.0.1',client=('192.0.2.1',12345)) as c:
        assert c.get('/').status_code==403


def test_dashboard_invalid_db(tmp_path):
    path=tmp_path/'bad.db'; path.write_text('not sqlite')
    with TestClient(create_app(path),base_url='http://127.0.0.1',client=('127.0.0.1',12345)) as c:
        assert c.get('/').status_code==503
        assert c.get('/api/summary').status_code==503


@pytest.mark.parametrize('tool', ['trivy','gitleaks'])
def test_docker_source_runner(tmp_path,monkeypatch,tool):
    source=tmp_path/'input'; source.mkdir(mode=0o700); (source/'main.py').write_text('print(1)')
    def fake_call(cmd,**kwargs):
        assert cmd[cmd.index('--network')+1]=='none' and 'no-new-privileges' in cmd
        assert '/var/run/docker.sock' not in ' '.join(cmd)
        mount=cmd[cmd.index('-v')+1]; assert mount.endswith(':/src:ro')
        staged=Path(mount.removesuffix(':/src:ro'))
        assert staged.stat().st_mode & 0o005 == 0o005
        if tool=='trivy':
            assert ds.TRIVY in cmd and '--skip-db-update' in cmd
            report={'SchemaVersion':2,'Results':[{'Target':'requirements.txt','Vulnerabilities':[]}]}
        else:
            assert ds.GITLEAKS in cmd and '--redact=100' in cmd
            report=[]
        kwargs['stdout'].write(json.dumps(report).encode()); return 0
    monkeypatch.setattr(ds,'call',fake_call)
    data=run_tool(tool,tmp_path,source,True)
    assert normalize(tool,data,'lab','rev')==[]
    assert source.stat().st_mode & 0o777 == 0o700


def test_docker_secret_exit_mismatch(tmp_path,monkeypatch):
    source=tmp_path/'input'; source.mkdir()
    def fake_call(cmd,**kw):
        kw['stdout'].write(b'[]'); return 23
    monkeypatch.setattr(ds,'call',fake_call)
    with pytest.raises(ValueError): ds.source_scan('gitleaks',source)


def test_prepare_no_repo_mount(tmp_path,monkeypatch):
    calls=[]
    monkeypatch.setattr(ds,'call',lambda cmd,**kw: calls.append(cmd))
    ds.prepare()
    assert len(calls)==4 and calls[-1][calls[-1].index('-v')+1]==ds.CACHE+':/cache'
    assert '--download-db-only' in calls[-1]


def test_zap_isolated_and_cleaned(tmp_path,monkeypatch):
    calls=[]
    monkeypatch.setattr(ds,'make_lab_image',lambda *a: ('flawops-local-lab:test','rev'))
    def fake_call(cmd,**kw):
        calls.append(cmd)
        if cmd[:2]==['docker','inspect']: kw['stdout'].write(b'2')
        if cmd[:2]==['docker','create']:
            work=Path(cmd[cmd.index('-v')+1].removesuffix(':/zap/wrk:rw'))
            assert work.stat().st_mode & 0o777 == 0o777
            (work/'flawops.json').write_text(json.dumps({'site':[{'@name':'http://127.0.0.1:8102','alerts':[]}]}))
        return 0
    monkeypatch.setattr(ds,'call',fake_call)
    store=Store(tmp_path/'db')
    try:
        result=ds.zap_scan(tmp_path,'patched',store)
        assert result['status']=='completed' and result['findings']==0
        assert store.report()['runs'][0]['source']=='isolated unauthenticated passive baseline'
    finally: store.close()
    lab=next(c for c in calls if c[:2]==['docker','run'])
    zap=next(c for c in calls if c[:2]==['docker','create'])
    assert lab[lab.index('--network')+1]=='none'
    assert zap[zap.index('--network')+1]=='container:'+lab[lab.index('--name')+1]
    assert '-p' not in lab and '-v' not in lab and '-p' not in zap
    assert zap.count('-v')==1 and zap[zap.index('-v')+1].endswith(':/zap/wrk:rw')
    assert '-silent' in zap and '/var/run/docker.sock' not in ' '.join(zap)
    assert len([c for c in calls if c[:3]==['docker','rm','-f']])==2


def test_zap_failed_scan_record(tmp_path,monkeypatch):
    def failed(*a): raise RuntimeError('build failed')
    monkeypatch.setattr(ds,'make_lab_image',failed)
    monkeypatch.setattr(ds,'cleanup',lambda *a:None)
    store=Store(tmp_path/'db')
    try:
        result=ds.zap_scan(tmp_path,'vulnerable',store)
        assert result['status']=='failed' and result['failure_stage']=='build'
        assert store.report()['runs'][0]['status']=='failed'
    finally: store.close()


def test_codeql_normalization():
    sarif={'version':'2.1.0','runs':[{'tool':{'driver':{'name':'CodeQL','rules':[{'id':'py/sql-injection','properties':{'security-severity':'8.8','tags':['external/cwe/cwe-089']}}]}},'results':[{'ruleId':'py/sql-injection','locations':[{'physicalLocation':{'artifactLocation':{'uri':'lab/main.py'},'region':{'startLine':8}}}],'message':{'text':'PRIVATE_EVIDENCE'}}]}]}
    f,=normalize('codeql',sarif,'lab','rev')
    assert f.cwe=='CWE-89' and f.severity.value=='high' and f.locator=='lab/main.py:8:1'
    sarif['runs'][0]['results'][0]['locations'][0]['physicalLocation']['artifactLocation']['uri']='%2e%2e/private.py'
    with pytest.raises(ValueError): normalize('codeql',sarif,'lab','rev')


def test_checkov_normalization():
    report={'summary':{'failed':1},'results':{'failed_checks':[{'check_id':'CKV_AWS_1','file_path':'/main.tf','file_line_range':[1,8],'resource':'aws_s3_bucket.synthetic','severity':None,'code_block':'PRIVATE_EVIDENCE'}]}}
    f,=normalize('checkov',report,'iac','rev')
    assert f.severity.value=='unknown' and f.locator.startswith('main.tf:1:')
    assert 'PRIVATE_EVIDENCE' not in f.locator
    report['summary']['failed']=0
    with pytest.raises(ValueError): normalize('checkov',report,'iac','rev')


def test_image_scan_without_socket(tmp_path,monkeypatch):
    calls=[]
    monkeypatch.setattr(ds,'make_lab_image',lambda *a:('flawops-local-lab:test','unused'))
    def fake_call(cmd,**kw):
        calls.append(cmd)
        if cmd[:3]==['docker','image','inspect']: kw['stdout'].write(('sha256:'+'a'*64).encode())
        if cmd[:2]==['docker','save']: Path(cmd[cmd.index('-o')+1]).write_bytes(b'test image')
        if cmd[:2]==['docker','run']:
            assert '/var/run/docker.sock' not in ' '.join(cmd)
            assert cmd[cmd.index('--network')+1]=='none' and '--input' in cmd
            kw['stdout'].write(json.dumps({'SchemaVersion':2,'ArtifactType':'container_image','Results':[{'Class':'os-pkgs','Type':'debian','Target':'test:tag (debian 12)','Vulnerabilities':[{'VulnerabilityID':'CVE-2025-12345','PkgName':'test','InstalledVersion':'1.2~deb12','Severity':'HIGH'}]}]}).encode())
        return 0
    monkeypatch.setattr(ds,'call',fake_call)
    store=Store(tmp_path/'db')
    try:
        result=ds.image_scan(tmp_path,store)
        assert result['status']=='completed' and result['findings']==1
        assert store.report()['findings'][0]['locator']=='os/debian:test:1.2~deb12'
    finally: store.close()

@pytest.mark.parametrize('kind', ['missing', 'symlink'])
def test_zap_untrusted_report_rejected(tmp_path,monkeypatch,kind):
    monkeypatch.setattr(ds,'make_lab_image',lambda *a: ('flawops-local-lab:test','rev'))
    external=tmp_path/'external.json'
    external.write_text(json.dumps({'site':[{'@name':'http://127.0.0.1:8102','alerts':[]}]}))
    def fake_call(cmd,**kw):
        if cmd[:2]==['docker','inspect']: kw['stdout'].write(b'0')
        if cmd[:2]==['docker','create'] and kind=='symlink':
            work=Path(cmd[cmd.index('-v')+1].removesuffix(':/zap/wrk:rw'))
            (work/'flawops.json').symlink_to(external)
        return 0
    monkeypatch.setattr(ds,'call',fake_call)
    store=Store(tmp_path/'db')
    try:
        result=ds.zap_scan(tmp_path,'patched',store)
        assert result['status']=='failed' and result['failure_stage']=='report-read'
        assert store.report()['runs'][0]['status']=='failed'
    finally: store.close()
