import json
import os
from pathlib import Path
import sqlite3
import pytest
from flawops import postgres, cloud_scans
from flawops.engine import Store, normalize, open_store
from flawops.dashboard import selected_state


def populated(path):
    s=Store(path)
    f,=normalize('semgrep',{'errors':[],'results':[{'check_id':'flawops.example','path':'main.py','start':{'line':1,'col':1},'extra':{'severity':'ERROR'}}]},'lab','rev')
    s.record('semgrep','lab','rev','completed',[f],1,'test')
    s.transition(f.fingerprint,'confirmed','reviewed')
    s.score(f.fingerprint,'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H','reviewed')
    s.close()
    return f


def test_configure(tmp_path):
    p=tmp_path/'.env.engine'
    assert postgres.configure(p)
    before=p.read_bytes(); assert len(before.split(b'=')[1].strip())==64
    assert p.stat().st_mode & 0o777==0o600
    assert not postgres.configure(p) and p.read_bytes()==before


def test_snapshot(tmp_path):
    p=tmp_path/'db'; populated(p)
    data=postgres.sqlite_snapshot(p)
    assert set(data)==set(postgres.TABLES)
    assert all(len(x)==1 for x in data.values())
    assert data['findings'][0][-1]=='confirmed'
    assert data['cvss_assessments'][0][3]==9.8


def test_snapshot_missing(tmp_path):
    with pytest.raises(ValueError): postgres.sqlite_snapshot(tmp_path/'missing')
    assert not (tmp_path/'missing').exists()


def test_snapshot_corrupt_fk(tmp_path):
    p=tmp_path/'db'; populated(p)
    with sqlite3.connect(p) as db: db.execute('DELETE FROM findings')
    with pytest.raises(ValueError): postgres.sqlite_snapshot(p)


def test_explicit_sqlite_override(tmp_path,monkeypatch):
    monkeypatch.setenv('FLAWOPS_ENGINE_BACKEND','postgres')
    store=open_store(tmp_path/'db')
    try: assert isinstance(store,Store) and selected_state(tmp_path/'db')['runs']==[]
    finally: store.close()


def test_backend_switch(monkeypatch):
    monkeypatch.setenv('FLAWOPS_ENGINE_BACKEND','postgres')
    monkeypatch.setattr(postgres,'PostgresStore',lambda:'pg')
    assert open_store()=='pg'


def test_unknown_backend(monkeypatch):
    monkeypatch.setenv('FLAWOPS_ENGINE_BACKEND','bad')
    with pytest.raises(ValueError): open_store()


def test_cloud_scan(tmp_path,monkeypatch):
    source=tmp_path/'cloud'/'vulnerable'; source.mkdir(parents=True); (source/'main.tf').write_text('# synthetic')
    def fake_call(cmd,**kw):
        assert cmd[cmd.index('--network')+1]=='none' and '--skip-download' in cmd
        assert '/var/run/docker.sock' not in ' '.join(cmd)
        assert cmd[cmd.index('-v')+1].endswith(':/src:ro')
        kw['stdout'].write(json.dumps({'summary':{'passed':1,'failed':1,'parsing_errors':0},'results':{'failed_checks':[{'check_id':'CKV_AWS_1','file_path':'/src/main.tf','file_line_range':[1,1],'resource':'example'}]}}).encode()); return 1
    monkeypatch.setattr(cloud_scans,'call',fake_call)
    s=Store(tmp_path/'db')
    try:
        assert cloud_scans.scan(tmp_path,'vulnerable',s)['findings']==1
        f=s.report()['findings'][0]; assert f['locator'].startswith('main.tf:1:') and f['severity']=='unknown'
    finally: s.close()


def test_cloud_failed_empty_coverage(tmp_path,monkeypatch):
    source=tmp_path/'cloud'/'patched'; source.mkdir(parents=True); (source/'main.tf').write_text('# synthetic')
    def fake_call(cmd,**kw):
        kw['stdout'].write(b'{"summary":{"passed":0,"failed":0},"results":{"failed_checks":[]}}'); return 0
    monkeypatch.setattr(cloud_scans,'call',fake_call)
    s=Store(tmp_path/'db')
    try: assert cloud_scans.scan(tmp_path,'patched',s)['status']=='failed'
    finally: s.close()


def test_cloud_rejects_symlink(tmp_path,monkeypatch):
    source=tmp_path/'cloud'/'patched'; source.mkdir(parents=True); (source/'main.tf').symlink_to('/etc/passwd')
    monkeypatch.setattr(cloud_scans,'call',lambda *a,**kw:pytest.fail('Docker must not execute'))
    s=Store(tmp_path/'db')
    try: assert cloud_scans.scan(tmp_path,'patched',s)['status']=='failed'
    finally: s.close()


@pytest.mark.skipif(os.getenv('FLAWOPS_TEST_ENGINE_POSTGRES')!='1',reason='Requires local engine PostgreSQL')
def test_live_postgres_round_trip(tmp_path):
    # Separate random schema; never drop or alter the real finding tables.
    from uuid import uuid4
    from psycopg import sql
    path=tmp_path/'db'; f=populated(path); data=postgres.sqlite_snapshot(path)
    conn=postgres.connect(); schema='test_'+uuid4().hex
    conn.execute(sql.SQL('CREATE SCHEMA {}').format(sql.Identifier(schema)))
    try:
        conn.execute(sql.SQL('SET search_path TO {}').format(sql.Identifier(schema)))
        store=postgres.PostgresStore(conn)
        assert postgres.migrate(store,data)=='migrated'
        assert postgres.migrate(store,data)=='already_migrated'
        assert store.report()['findings'][0]['state']=='confirmed'
        store.transition(f.fingerprint,'fix_pending','fixed')
        store.transition(f.fingerprint,'verified_fixed','retested')
        store.record('semgrep','lab','rev','completed',[f],2,'test')
        assert store.report()['findings'][0]['state']=='confirmed'
        assert len(store.report()['events'])==4
        store.score(f.fingerprint,'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H','again')
        assert len(store.report()['cvss_assessments'])==2
        with pytest.raises(ValueError): postgres.migrate(store,data)
    finally:
        conn.execute('SET search_path TO public')
        conn.execute(sql.SQL('DROP SCHEMA {} CASCADE').format(sql.Identifier(schema)))
        conn.close()
