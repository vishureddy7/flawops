"""Local scanner orchestration, normalized findings, lifecycle and gates.

Reports are untrusted. Only selected metadata is persisted, never raw reports.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path, PurePosixPath
import re
import sqlite3
import subprocess
import tempfile
import time
from urllib.parse import urlsplit
from uuid import uuid4

from flawops.models import Finding, Severity

TOOLS = ('semgrep', 'trivy', 'gitleaks', 'zap', 'codeql', 'checkov')
RANK = {s: i for i, s in enumerate(Severity)}
MAX_REPORT = 32 * 1024 * 1024
STATES = ('discovered', 'confirmed', 'false_positive', 'fix_pending', 'verified_fixed', 'risk_accepted')
TRANSITIONS = {
    'discovered': {'confirmed', 'false_positive', 'risk_accepted'},
    'confirmed': {'fix_pending', 'false_positive', 'risk_accepted'},
    'fix_pending': {'confirmed', 'verified_fixed'},
    'verified_fixed': {'confirmed'}, 'false_positive': {'confirmed'}, 'risk_accepted': {'confirmed'},
}


def records(value):
    if not isinstance(value, list) or not all(isinstance(x, dict) for x in value):
        raise ValueError('Invalid report collection')
    return value


def identifier(value):
    if not isinstance(value, str) or not re.fullmatch(r'[A-Za-z0-9_./:@+~\-]{1,350}', value):
        raise ValueError('Invalid identifier')
    return value


def path_id(value):
    if not isinstance(value, str):
        raise ValueError('Invalid path')
    # Native runner uses relative paths; container reports can include /src/.
    if value.startswith('/src/'):
        value = value[5:]
    p = PurePosixPath(value)
    if p.is_absolute() or '..' in p.parts or not p.parts:
        raise ValueError('Expected asset-relative path')
    return identifier(str(p))


def line_id(value):
    if type(value) is not int or value < 1:
        raise ValueError('Invalid line number')
    return str(value)


def severity(value):
    aliases = {'ERROR': 'high', 'WARNING': 'medium', 'INFORMATIONAL': 'info'}
    v = str(value).upper()
    try:
        return Severity(aliases.get(v, v.lower()))
    except ValueError:
        return Severity.UNKNOWN


def cwe(value):
    if isinstance(value, list):
        value = next(iter(value), None)
    if value is None:
        return None
    match = re.match(r'^(?:CWE-)?([1-9][0-9]*)(?=[: ]|$)', str(value))
    return 'CWE-' + match[1] if match else None


def normalize(tool, data, asset, revision):
    """Strict required collections: malformed reports cannot silently become clean."""
    out = []
    def add(rule, locator, sev, weakness=None):
        out.append(Finding(asset, tool, identifier(rule), locator, revision, sev, cwe(weakness)))
    if tool == 'semgrep':
        if not isinstance(data, dict) or data.get('errors') != []:
            raise ValueError('Semgrep reported errors or omitted error list')
        for r in records(data['results']):
            extra = r['extra']
            add(r['check_id'], path_id(r['path']) + ':' + line_id(r['start']['line']) + ':' + line_id(r['start']['col']),
                severity(extra['severity']), extra.get('metadata', {}).get('cwe'))
    elif tool == 'trivy':
        if not isinstance(data, dict) or data.get('SchemaVersion') != 2 or not isinstance(data.get('Results'), list) or not data['Results']:
            raise ValueError('Invalid Trivy report or missing results (coverage unknown)')
        for r in records(data['Results']):
            for v in records(r.get('Vulnerabilities') or []):
                target = r['Target']
                if data.get('ArtifactType') == 'container_image':
                    # OS target includes an image tag and display text; use stable OS identity.
                    if r.get('Class') == 'os-pkgs':
                        target = 'os/' + identifier(r['Type'])
                    else:
                        target = target.lstrip('/')
                add(v['VulnerabilityID'], path_id(target) + ':' + identifier(v['PkgName']) + ':' + identifier(v['InstalledVersion']), severity(v['Severity']), v.get('CweIDs'))
    elif tool == 'gitleaks':
        for r in records(data):
            add(r['RuleID'], path_id(r['File']) + ':' + line_id(r['StartLine']) + ':' + line_id(r['StartColumn']), Severity.HIGH)
    elif tool == 'zap':
        for site in records(data['site']):
            for r in records(site['alerts']):
                for instance in records(r['instances']):
                    url = urlsplit(instance['uri'])
                    if url.scheme != 'http' or url.hostname != '127.0.0.1' or url.port not in (8101, 8102) or url.username or url.password:
                        raise ValueError('ZAP import is limited to the two synthetic labs')
                    # Do not persist query strings, request/response, attack or evidence.
                    loc = identifier(instance['method']) + ':' + path_id(url.path.lstrip('/') or 'root')
                    if instance.get('param'):
                        loc += ':' + identifier(instance['param'])
                    sev = {'0': Severity.INFO, '1': Severity.LOW, '2': Severity.MEDIUM, '3': Severity.HIGH}.get(str(r['riskcode']), Severity.UNKNOWN)
                    add(str(r['pluginid']), loc, sev, r.get('cweid'))
    elif tool in ('codeql', 'checkov'):
        from flawops.external_reports import observations
        for rule, locator, sev, weakness in observations(tool, data):
            add(rule, locator, sev, weakness)
    else:
        raise ValueError('Unsupported scanner')
    # Preserve highest reported severity for exact duplicates.
    unique = {}
    for f in out:
        prior = unique.get(f.fingerprint)
        if prior is None or RANK[f.severity] > RANK[prior.severity]:
            unique[f.fingerprint] = f
    return list(unique.values())


def read_report(path):
    with Path(path).open('rb') as fh:
        data = fh.read(MAX_REPORT + 1)
    if len(data) > MAX_REPORT:
        raise ValueError('Report exceeds size limit')
    return json.loads(data)


class Store:
    def __init__(self, path):
        p = Path(path)
        p.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        p.touch(mode=0o600, exist_ok=True)
        self.db = sqlite3.connect(p)
        self.db.execute('PRAGMA foreign_keys=ON')
        self.db.executescript('''
          CREATE TABLE IF NOT EXISTS runs(id TEXT PRIMARY KEY, tool TEXT, asset TEXT, revision TEXT, status TEXT, duration REAL, source TEXT, created TEXT DEFAULT CURRENT_TIMESTAMP);
          CREATE TABLE IF NOT EXISTS findings(id TEXT PRIMARY KEY, asset TEXT, tool TEXT, rule TEXT, locator TEXT, severity TEXT, cwe TEXT, state TEXT);
          CREATE TABLE IF NOT EXISTS observations(run_id TEXT REFERENCES runs(id), finding_id TEXT REFERENCES findings(id), severity TEXT, PRIMARY KEY(run_id,finding_id));
          CREATE TABLE IF NOT EXISTS cvss_assessments(id INTEGER PRIMARY KEY, finding_id TEXT REFERENCES findings(id), vector TEXT NOT NULL, score REAL NOT NULL, severity TEXT NOT NULL, reason TEXT NOT NULL, created TEXT DEFAULT CURRENT_TIMESTAMP);
          CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, finding_id TEXT REFERENCES findings(id), old_state TEXT, new_state TEXT, reason TEXT, created TEXT DEFAULT CURRENT_TIMESTAMP);
        ''')
    def close(self):
        self.db.close()
    def record(self, tool, asset, revision, status, findings, duration, source):
        run = uuid4().hex
        with self.db:
            self.db.execute('INSERT INTO runs(id,tool,asset,revision,status,duration,source) VALUES(?,?,?,?,?,?,?)', (run,tool,asset,revision,status,duration,source))
            for f in findings:
                self.db.execute('''INSERT INTO findings VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET severity=excluded.severity,cwe=excluded.cwe''', (f.fingerprint,f.asset_id,f.scanner,f.rule_id,f.locator,f.severity.value,f.cwe,'discovered'))
                self.db.execute('INSERT INTO observations VALUES(?,?,?)', (run,f.fingerprint,f.severity.value))
                # A new observation after verified remediation warrants reopening.
                self.db.execute('''INSERT INTO events(finding_id,old_state,new_state,reason) SELECT id,state,'confirmed','Observed again; review required' FROM findings WHERE id=? AND state='verified_fixed' ''', (f.fingerprint,))
                self.db.execute("UPDATE findings SET state='confirmed' WHERE id=? AND state='verified_fixed'", (f.fingerprint,))
        return run
    def transition(self, finding, state, reason):
        if state not in STATES or not reason.strip() or len(reason)>500:
            raise ValueError('A valid state and reason (1–500 chars) are required')
        with self.db:
            old = self.db.execute('SELECT state FROM findings WHERE id=?', (finding,)).fetchone()
            if not old or state not in TRANSITIONS[old[0]]:
                raise ValueError('Invalid lifecycle transition')
            self.db.execute('UPDATE findings SET state=? WHERE id=?', (state,finding))
            self.db.execute('INSERT INTO events(finding_id,old_state,new_state,reason) VALUES(?,?,?,?)', (finding,old[0],state,reason))
    def score(self, finding, vector, reason):
        from flawops.cvss import base_score
        if not reason.strip() or len(reason)>500:
            raise ValueError('Assessment reason required (1–500 chars)')
        assessment = base_score(vector)
        with self.db:
            if not self.db.execute('SELECT 1 FROM findings WHERE id=?', (finding,)).fetchone():
                raise ValueError('Unknown finding')
            self.db.execute('INSERT INTO cvss_assessments(finding_id,vector,score,severity,reason) VALUES(?,?,?,?,?)', (finding,assessment['vector'],assessment['score'],assessment['severity'],reason))
        return assessment
    def report(self):
        self.db.row_factory = sqlite3.Row
        return {name: [dict(r) for r in self.db.execute('SELECT * FROM '+name)] for name in ('runs','findings','events','cvss_assessments')}


def open_store(path=None):
    import os
    if path is not None:
        return Store(path)
    backend=os.getenv('FLAWOPS_ENGINE_BACKEND','sqlite')
    if backend=='postgres':
        from flawops.postgres import PostgresStore
        return PostgresStore()
    if backend!='sqlite': raise ValueError('Unsupported engine backend')
    return Store('artifacts/flawops.db')


def gate(results, threshold=Severity.HIGH):
    # Gate never trusts triage overrides or missing/failed scans.
    return bool(results) and all(status == 'completed' and not any(f.severity == Severity.UNKNOWN or RANK[f.severity] >= RANK[threshold] for f in findings) for status,findings in results)


def run_tool(tool, root, target, docker=False):
    """Only tracked lab/fixture copies, no arbitrary targets, no shell."""
    if docker and tool in ('trivy', 'gitleaks'):
        from flawops.docker_scans import source_scan
        return source_scan(tool, target)
    rulefile = root / 'rules' / 'flawops-mvp.yml'
    with tempfile.TemporaryDirectory(prefix='flawops-scan-') as temp:
        output = Path(temp) / 'report.json'
        if tool == 'semgrep':
            if docker:
                # The private temp parent remains 0700 on the host. The
                # bind-mounted copies must be readable by the container's UID
                # even with CAP_DAC_OVERRIDE dropped. Never chmod the repo.
                import shutil
                staged = Path(temp) / 'source'
                shutil.copytree(target, staged, copy_function=shutil.copyfile)
                staged.chmod(0o755)
                for path in staged.rglob('*'):
                    path.chmod(0o755 if path.is_dir() else 0o644)
                staged_rules = Path(temp) / 'rules.yml'
                shutil.copyfile(rulefile, staged_rules)
                staged_rules.chmod(0o644)
                cmd = ['docker','run','--rm','--network','none','--cap-drop','ALL','--security-opt','no-new-privileges','-v',f'{staged}:/src:ro','-v',f'{staged_rules}:/rules.yml:ro','-w','/src','semgrep/semgrep:1.163.0','semgrep','scan','--config','/rules.yml','--json','--metrics=off','--disable-version-check','--no-git-ignore','--disable-nosem','--no-rewrite-rule-ids','.']
                cwd = root
            else:
                cmd = ['semgrep','scan','--config',str(rulefile),'--json','--metrics=off','--disable-version-check','--no-git-ignore','--disable-nosem','--no-rewrite-rule-ids','.']
                cwd = target
        elif tool == 'trivy':
            cmd = ['trivy','fs','--scanners','vuln','--list-all-pkgs','--format','json','--exit-code','0','.']; cwd = target
        elif tool == 'gitleaks':
            cmd = ['gitleaks','dir','.','--redact=100','--report-format','json','--report-path',str(output),'--exit-code','23','--no-banner']; cwd = target
        else:
            raise ValueError('ZAP supports offline import only')
        # Keep raw report and scanner diagnostics out of persistent logs.
        with (Path(temp)/'stdout').open('wb') as stdout:
            p = subprocess.run(cmd,cwd=cwd,stdout=stdout,stderr=subprocess.DEVNULL,timeout=300,check=False)
        if p.returncode not in ({0,23} if tool=='gitleaks' else {0}):
            raise RuntimeError(f'{tool} exited {p.returncode}')
        data = read_report(output if tool=='gitleaks' else Path(temp)/'stdout')
        if tool=='gitleaks' and p.returncode==0 and data is None:
            data=[]  # Some versions serialize an empty finding slice as null.
        if tool=='gitleaks' and ((p.returncode==23) != bool(data)):
            raise ValueError('Gitleaks exit/report mismatch')
        return data


def snapshot(root, scope, target):
    """Copy selected source inputs, excluding secrets, symlinks and caches."""
    import shutil
    source = root / ('lab' if scope=='lab' else 'benchmark/fixtures')
    if not source.is_dir() or source.is_symlink():
        raise ValueError('Missing or unsafe scan source')
    count = 0
    for p in source.rglob('*'):
        rel = p.relative_to(source)
        if any(part.startswith('.') or part=='__pycache__' for part in rel.parts):
            continue
        if p.is_symlink():
            raise ValueError('Symlinks not allowed in scan input')
        if p.is_file() and (p.suffix=='.py' or p.name=='requirements.txt'):
            dest = target / rel
            dest.parent.mkdir(parents=True,exist_ok=True)
            shutil.copyfile(p,dest)
            count += 1
    if not count:
        raise ValueError('No scan inputs')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--db',help='Explicit SQLite database override')
    subs = parser.add_subparsers(dest='command',required=True)
    scan = subs.add_parser('scan'); scan.add_argument('--scope',choices=['lab','benchmark'],default='lab'); scan.add_argument('--tools',nargs='+',choices=TOOLS[:3],default=['semgrep']); scan.add_argument('--docker',action='store_true'); scan.add_argument('--gate',action='store_true')
    imp = subs.add_parser('import'); imp.add_argument('tool',choices=TOOLS); imp.add_argument('report',type=Path); imp.add_argument('--asset',required=True); imp.add_argument('--revision',required=True)
    subs.add_parser('report')
    triage = subs.add_parser('triage'); triage.add_argument('fingerprint'); triage.add_argument('state',choices=STATES); triage.add_argument('--reason',required=True)
    score = subs.add_parser('score'); score.add_argument('fingerprint'); score.add_argument('--vector',required=True); score.add_argument('--reason',required=True)
    args = parser.parse_args()
    root = Path.cwd().resolve()
    try:
        store = open_store(args.db)
    except Exception as exc:
        print("Engine database unavailable: " + type(exc).__name__)
        return 2
    try:
        if args.command=='report':
            print(json.dumps(store.report(),indent=2)); return 0
        if args.command=='score':
            print(json.dumps(store.score(args.fingerprint,args.vector,args.reason),indent=2)); return 0
        if args.command=='triage':
            store.transition(args.fingerprint,args.state,args.reason); print('Updated'); return 0
        if args.command=='import':
            asset,rev=identifier(args.asset),identifier(args.revision)
            findings=normalize(args.tool,read_report(args.report),asset,rev)
            run=store.record(args.tool,asset,rev,'imported',findings,None,'external report (coverage unverified)')
            print(json.dumps({'run':run,'findings':len(findings),'status':'imported'})); return 0
        # Hash the actual copied input bytes and rule file, including working-tree changes.
        from hashlib import sha256
        results=[]; summary=[]
        with tempfile.TemporaryDirectory(prefix='flawops-input-') as tmp:
            target=Path(tmp)
            snapshot(root,args.scope,target)
            digest=sha256()
            for p in sorted(target.rglob('*')):
                if p.is_file(): digest.update(json.dumps([p.relative_to(target).as_posix(),sha256(p.read_bytes()).hexdigest()]).encode())
            digest.update((root/'rules/flawops-mvp.yml').read_bytes())
            revision=digest.hexdigest()
            for tool in dict.fromkeys(args.tools):
                start=time.monotonic()
                tool_revision=revision; package_count=None
                try:
                    if tool=='trivy':
                        if args.scope!='lab': raise ValueError('No dependency manifest in benchmark')
                        from flawops.dependencies import installed_requirements, verify_package_coverage
                        pins=installed_requirements((target/'requirements.txt').read_text())
                        tool_revision=sha256((revision+'\n'+pins).encode()).hexdigest()
                        with tempfile.TemporaryDirectory(prefix='flawops-deps-') as dep_tmp:
                            dep_target=Path(dep_tmp)
                            (dep_target/'requirements.txt').write_text(pins)
                            data=run_tool(tool,root,dep_target,args.docker)
                        package_count=verify_package_coverage(data,pins)
                        findings=normalize(tool,data,args.scope,tool_revision)
                    else:
                        findings=normalize(tool,run_tool(tool,root,target,args.docker),args.scope,tool_revision)
                    status='completed'
                except (OSError,ValueError,TypeError,KeyError,AttributeError,RuntimeError,subprocess.SubprocessError) as exc:
                    findings=[]; status='failed'
                    failure=type(exc).__name__
                elapsed=round(time.monotonic()-start,3)
                run=store.record(tool,args.scope,tool_revision,status,findings,elapsed,'installed lab dependency closure' if tool=='trivy' else 'local scan')
                results.append((status,findings)); summary.append({'tool':tool,'status':status,'findings':len(findings),'seconds':elapsed,'run':run})
                if tool=='trivy':
                    summary[-1]['revision']=tool_revision
                    if package_count is not None: summary[-1]['packages_assessed']=package_count
                if status=='failed': summary[-1]['failure_type']=failure
        passed=gate(results)
        print(json.dumps({'scope':args.scope,'revision':revision,'scans':summary,'high_severity_gate': 'pass' if passed else 'block'},indent=2))
        if any(s!='completed' for s,_ in results): return 2
        return 1 if args.gate and not passed else 0
    except (OSError,ValueError,TypeError,KeyError,AttributeError,sqlite3.Error):
        print('FlawOps operation failed; check report schema, paths, or arguments.'); return 2
    finally:
        store.close()


if __name__=='__main__':
    raise SystemExit(main())
