"""Execute Semgrep on a validated snapshot and score labelled fixture occurrences."""
import argparse
import hashlib
import json
from pathlib import Path
import tempfile
import subprocess
import time

from benchmark.validate import validate
from flawops.engine import normalize, path_id, run_tool, snapshot


def ratio(a,b):
    return round(a/b, 6) if b else None


def evaluate(manifest, report):
    normalize('semgrep', report, 'benchmark', 'evaluation')  # fail closed on malformed data
    cases = {}
    for case in manifest['cases']:
        for variant in case['variants'].values():
            path = variant['path'].removeprefix('fixtures/')
            if path in cases: raise ValueError('Duplicate fixture')
            cases[path] = (case,variant)
    scanned = report.get('paths',{}).get('scanned')
    if not isinstance(scanned,list) or not set(cases).issubset({path_id(p) for p in scanned}):
        raise ValueError('Missing scanner coverage; cannot calculate metrics')
    detected = set()
    unexpected = set()
    for result in report['results']:
        path = path_id(result['path'])
        rule = result['check_id']
        start,end = result['start']['line'],result['end']['line']
        if type(end) is not int or end<start: raise ValueError('Invalid result range')
        if path in cases:
            case,variant = cases[path]
            if rule == case['rule_id'] and start <= variant['line'] <= end:
                detected.add(path); continue
        unexpected.add((path,rule,start,end))
    counts = dict(tp=0,fp=0,tn=0,fn=0)
    details=[]
    for path,(case,variant) in cases.items():
        positive = variant['expected_vulnerable']
        hit = path in detected
        outcome = ('tp' if hit else 'fn') if positive else ('fp' if hit else 'tn')
        counts[outcome]+=1
        details.append({'case':case['id'],'path':path,'rule':case['rule_id'],'outcome':outcome})
    tp,fp,tn,fn=(counts[k] for k in ('tp','fp','tn','fn'))
    return {**counts,'precision':ratio(tp,tp+fp),'recall':ratio(tp,tp+fn),'false_positive_rate':ratio(fp,fp+tn),'f1':ratio(2*tp,2*tp+fp+fn),'unexpected_alerts':[dict(path=p,rule=r,start=s,end=e) for p,r,s,e in sorted(unexpected)],'cases':details}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--docker',action='store_true')
    parser.add_argument('--require-perfect',action='store_true',help='Require all authored pairs correct and no unexpected alerts')
    args=parser.parse_args()
    root=Path.cwd().resolve()
    try:
        validate(root/'benchmark')
        manifest_bytes=(root/'benchmark/manifest.json').read_bytes()
        manifest=json.loads(manifest_bytes)
        with tempfile.TemporaryDirectory(prefix='flawops-bench-') as temp:
            target=Path(temp)/'inputs'; target.mkdir()
            snapshot(root,'benchmark',target)
            expected={v['path'].removeprefix('fixtures/'):v['sha256'] for c in manifest['cases'] for v in c['variants'].values()}
            actual={p.relative_to(target).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in target.rglob('*') if p.is_file()}
            if expected!=actual: raise ValueError('Snapshot differs from manifest')
            # Freeze the rules as well as the source for reproducibility.
            config_root=Path(temp)/'config'; (config_root/'rules').mkdir(parents=True)
            rules=(root/'rules/flawops-mvp.yml').read_bytes()
            (config_root/'rules/flawops-mvp.yml').write_bytes(rules)
            start=time.monotonic()
            report=run_tool('semgrep',config_root,target,args.docker)
            elapsed=round(time.monotonic()-start,3)
            result=evaluate(manifest,report)
        result.update(status='completed',duration_seconds=elapsed,scanner_version=report.get('version'),manifest_sha256=hashlib.sha256(manifest_bytes).hexdigest(),rules_sha256=hashlib.sha256(rules).hexdigest(),dataset='authored development fixtures; not independent holdout')
        print(json.dumps(result,indent=2))
        return int(args.require_perfect and bool(result['fp'] or result['fn'] or result['unexpected_alerts']))
    except (ValueError, OSError, KeyError, TypeError, AttributeError, RuntimeError, subprocess.SubprocessError) as exc:
        print(json.dumps({'status':'failed','failure_type':type(exc).__name__})); return 2

if __name__=='__main__':
    raise SystemExit(main())
