from importlib import metadata
import json
from types import SimpleNamespace

import pytest
from flawops import docker_scans, engine
from flawops.dependencies import installed_requirements, verify_package_coverage


def fake_dist(version, requires=(), direct=None):
    return SimpleNamespace(version=version, requires=requires, read_text=lambda _: direct)


def test_dependency_closure_extras_and_cycles():
    dists={'app':fake_dist('2.1', ['dep>=1', 'extra-dep; extra == "binary"', 'skip; extra == "other"']),
           'dep':fake_dist('1.2', ['app>=2']), 'extra-dep':fake_dist('3.0')}
    assert installed_requirements('app[binary]>=2,<3\n', dists.__getitem__) == 'app==2.1\ndep==1.2\nextra-dep==3.0\n'


@pytest.mark.parametrize('text,dist', [('app>=3',fake_dist('2.1')), ('app @ https://example.invalid/a',fake_dist('2.1')), ('app',fake_dist('2.1',direct='{}')), ('# nothing',fake_dist('2.1'))])
def test_invalid_dependency_inputs(text,dist):
    with pytest.raises(ValueError): installed_requirements(text,lambda _:dist)


def test_missing_dependency():
    def missing(_): raise metadata.PackageNotFoundError('example')
    with pytest.raises(ValueError): installed_requirements('app',missing)


def inventory():
    return {'SchemaVersion':2,'Results':[{'Target':'requirements.txt','Packages':[{'Name':'App','Version':'2.1'},{'Name':'Dep','Version':'1.2'}], 'Vulnerabilities':[]}]}


def test_coverage_checks_resolved_versions():
    assert verify_package_coverage(inventory(),'app==2.1\ndep==1.2\n')==2
    assert engine.normalize('trivy',inventory(),'lab','rev')==[]


@pytest.mark.parametrize('report',[{}, {'SchemaVersion':2,'Results':[]}, {'SchemaVersion':2,'Results':[{'Target':'requirements.txt','Packages':[{'Name':'app','Version':'2.0'}]}]}])
def test_coverage_rejects_missing_packages(report):
    with pytest.raises(ValueError): verify_package_coverage(report,'app==2.1\n')


def test_gitleaks_uses_supported_stdout_flag(tmp_path,monkeypatch):
    source=tmp_path/'input'; source.mkdir(); (source/'main.py').write_text('print(1)')
    def fake_call(cmd,**kwargs):
        assert cmd[cmd.index('--report-path')+1]=='-'
        assert '--redact=100' in cmd and cmd[cmd.index('--network')+1]=='none'
        kwargs['stdout'].write(b'[]'); return 0
    monkeypatch.setattr(docker_scans,'call',fake_call)
    assert docker_scans.source_scan('gitleaks',source)==[]


def test_trivy_cli_pins_inventory_and_tracks_revision(tmp_path,monkeypatch,capsys):
    from flawops import dependencies
    import sys
    (tmp_path/'lab').mkdir(); (tmp_path/'lab'/'requirements.txt').write_text('app>=2')
    (tmp_path/'rules').mkdir(); (tmp_path/'rules'/'flawops-mvp.yml').write_text('rules: []')
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(dependencies,'installed_requirements',lambda _: 'app==2.1\ndep==1.2\n')
    def runner(tool,root,target,docker):
        assert tool=='trivy' and (target/'requirements.txt').read_text()=='app==2.1\ndep==1.2\n'
        return inventory()
    monkeypatch.setattr(engine,'run_tool',runner)
    monkeypatch.setattr(sys,'argv',['engine','--db',str(tmp_path/'db'),'scan','--scope','lab','--tools','trivy','--docker','--gate'])
    assert engine.main()==0
    output=json.loads(capsys.readouterr().out)
    assert output['scans'][0]['packages_assessed']==2
    assert output['scans'][0]['revision']!=output['revision']
    assert output['high_severity_gate']=='pass'
    assert (tmp_path/'lab'/'requirements.txt').read_text()=='app>=2'
