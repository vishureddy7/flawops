"""Checkov execution restricted to local static Terraform examples."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import tempfile
import time

from flawops.docker_scans import call, LIMITS, stage
from flawops.engine import normalize, open_store, read_report

# Published immutable image; deliberately fixed for reproducible comparisons.
CHECKOV='ghcr.io/bridgecrewio/checkov:3.2.175@sha256:b5f46305451edcf27c15b738e5b83aa402e56ffbc08b2059be3cf9af49b6415c'


def scan(root, variant, store):
    if variant not in ('vulnerable','patched'): raise ValueError('Invalid variant')
    start=time.monotonic(); asset='cloud-'+variant; revision='unknown'; status='failed'; findings=[]; failure=None
    try:
        source=root/'cloud'/variant
        # Never scan arbitrary paths or mount other repository contents.
        if source.is_symlink() or source.parent.is_symlink() or not source.is_dir(): raise ValueError('Unsafe cloud scope')
        files=sorted(source.iterdir())
        if not files or any(not p.is_file() or p.is_symlink() or p.suffix!='.tf' for p in files): raise ValueError('Expected static Terraform files only')
        with tempfile.TemporaryDirectory(prefix='flawops-cloud-') as temp:
            base=Path(temp); target=base/'source'; stage(source,target)
            revision=sha256(json.dumps([(p.name,sha256(p.read_bytes()).hexdigest()) for p in sorted(target.iterdir())]).encode()).hexdigest()
            cmd=['docker','run','--rm','--pull','never','--network','none',*LIMITS,'-v',f'{target}:/src:ro','-w','/src',CHECKOV,'--directory','/src','--framework','terraform','--skip-download','--download-external-modules','false','--output','json','--quiet','--compact']
            with (base/'report.json').open('wb') as output:
                code=call(cmd,allowed=(0,1),stdout=output,timeout=600)
            data=read_report(base/'report.json')
            reports=data if isinstance(data,list) else [data]
            if not reports or any(type(r.get('summary',{}).get('passed')) is not int or r['summary']['passed']<0 or r['summary'].get('parsing_errors',0)!=0 for r in reports): raise ValueError('Unknown scan coverage')
            total=sum(r['summary']['passed']+r['summary']['failed'] for r in reports)
            failed=sum(r['summary']['failed'] for r in reports)
            if total<=0 or (code==1)!=bool(failed): raise ValueError('Checkov exit/report mismatch or empty coverage')
            findings=normalize('checkov',data,asset,revision); status='completed'
    except (OSError,RuntimeError,ValueError,KeyError,TypeError,AttributeError,subprocess.SubprocessError) as exc:
        findings=[]; failure=type(exc).__name__
    elapsed=round(time.monotonic()-start,3)
    run=store.record('checkov',asset,revision,status,findings,elapsed,'local static Terraform fixture')
    return {'tool':'checkov','asset':asset,'status':status,'findings':len(findings),'seconds':elapsed,'run':run,'failure_type':failure}


def main():
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('--db'); sub=p.add_subparsers(dest='cmd',required=True)
    sub.add_parser('prepare'); s=sub.add_parser('scan'); s.add_argument('--variant',choices=['vulnerable','patched'],required=True)
    a=p.parse_args()
    if a.cmd=='prepare':
        try: call(['docker','pull',CHECKOV],timeout=1200,stdout=None,stderr=None); return 0
        except (OSError,RuntimeError,subprocess.SubprocessError): print('Checkov image preparation failed'); return 2
    try:
        store=open_store(a.db)
    except Exception as exc:
        print("Engine database unavailable: " + type(exc).__name__)
        return 2
    try:
        result=scan(Path.cwd(),a.variant,store); print(json.dumps(result,indent=2)); return 0 if result['status']=='completed' else 2
    finally: store.close()

if __name__=='__main__': raise SystemExit(main())
