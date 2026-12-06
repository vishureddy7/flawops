"""Restricted Docker runners for selected source snapshots and synthetic labs."""
import argparse
from hashlib import sha256
import json
import os
import stat
import sys
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
from uuid import uuid4

TRIVY = 'ghcr.io/aquasecurity/trivy:0.76.0@sha256:2416d1f74045b57274df1a340eee6b510cacd73c66a6ccb8da092b117eb7d222'
GITLEAKS = 'ghcr.io/gitleaks/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f'
ZAP = 'ghcr.io/zaproxy/zaproxy:stable'
CACHE = 'flawops-trivy-cache-v076'
LIMITS = ['--cap-drop','ALL','--security-opt','no-new-privileges','--pids-limit','512']


def call(cmd, *, allowed=(0,), timeout=600, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL):
    p = subprocess.run(cmd, stdout=stdout, stderr=stderr, timeout=timeout, check=False)
    if p.returncode not in allowed:
        raise RuntimeError(f'Docker operation exited {p.returncode}')
    return p.returncode


def prepare():
    for image in (TRIVY,GITLEAKS,ZAP):
        print('Pulling', image, flush=True)
        call(['docker','pull',image],timeout=1200,stdout=None)
    # Only the updater is allowed network access; no source, credentials or Docker socket mounted.
    call(['docker','run','--rm','--pull','never',*LIMITS,'-v',CACHE+':/cache',TRIVY,'image','--cache-dir','/cache','--download-db-only'],timeout=1200,stdout=None)


def stage(target, destination):
    shutil.copytree(target,destination,copy_function=shutil.copyfile)
    destination.chmod(0o755)
    for p in destination.rglob('*'):
        p.chmod(0o755 if p.is_dir() else 0o644)


def source_scan(tool, target):
    from flawops.engine import read_report
    with tempfile.TemporaryDirectory(prefix='flawops-docker-') as temp:
        base=Path(temp); staged=base/'source'; stage(target,staged)
        common=['docker','run','--rm','--pull','never','--network','none',*LIMITS,'-v',f'{staged}:/src:ro','-w','/src']
        with (base/'report.json').open('wb') as out:
            if tool=='trivy':
                call(common+['-v',CACHE+':/cache',TRIVY,'fs','--cache-dir','/cache','--skip-db-update','--offline-scan','--scanners','vuln','--list-all-pkgs','--format','json','--exit-code','0','.'],stdout=out)
                code=0
            elif tool=='gitleaks':
                code=call(common+[GITLEAKS,'dir','.','--redact=100','--report-format','json','--report-path','-','--exit-code','23','--no-banner'],allowed=(0,23),stdout=out)
            else: raise ValueError('Unsupported Docker source scanner')
        data=read_report(base/'report.json')
        if tool=='gitleaks':
            if data is None and code==0: data=[]
            if (code==23)!=bool(data): raise ValueError('Gitleaks exit/report mismatch')
        return data


def make_lab_image(root, variant, base):
    """Build from a fresh copy of selected lab source only; no .env or .git."""
    from lab_pair.build import build
    pair=base/'pair'; build(pair)
    context=pair/variant
    (context/'Dockerfile').write_text('FROM python:3.12-slim\nWORKDIR /app\nCOPY lab/requirements.txt /tmp/requirements.txt\nRUN pip install --no-cache-dir -r /tmp/requirements.txt\nCOPY . /app\nRUN chmod -R a+rX /app\nUSER 65532:65532\nENV PYTHONDONTWRITEBYTECODE=1\nCMD ["python", "run.py"]\n')
    name='flawops-local-lab:'+uuid4().hex
    call(['docker','build','--tag',name,str(context)],timeout=1200)
    # Exact generated application content (not the image's dependency digest).
    revision=sha256((pair/'manifest.json').read_bytes()).hexdigest()
    return name,revision


def cleanup(*cmd):
    try: call(list(cmd),allowed=(0,1),timeout=30)
    except (OSError,RuntimeError,subprocess.SubprocessError): pass


def zap_scan(root,variant,store, *, debug=False):
    """Unauthenticated passive baseline in a shared, network-none namespace."""
    from flawops.engine import normalize, read_report
    if variant not in ('vulnerable','patched'): raise ValueError('Invalid variant')
    start=time.monotonic(); asset='zap-'+variant; revision='unknown'; findings=[]; status='failed'; failure=None
    lab='flawops-lab-'+uuid4().hex; scanner='flawops-zap-'+uuid4().hex; image=None
    port=8101 if variant=='vulnerable' else 8102
    url=f'http://127.0.0.1:{port}'
    stage_name='build'; failure_stage=None
    try:
        with tempfile.TemporaryDirectory(prefix='flawops-zap-') as temp:
            base=Path(temp); image,revision=make_lab_image(root,variant,base)
            stage_name='lab-start'
            call(['docker','run','-d','--name',lab,'--network','none',*LIMITS,image])
            stage_name='lab-health'
            probe=['docker','exec',lab,'python','-c',f'import urllib.request; assert urllib.request.urlopen("{url}/health",timeout=2).status==200']
            for attempt in range(30):
                try: call(probe,timeout=10); break
                except RuntimeError: time.sleep(1)
            else: raise RuntimeError('Synthetic lab did not start')
            # Only a disposable output directory is writable; no repository, ports or Docker socket.
            work=base/'zap-output'; work.mkdir(); work.chmod(0o777)
            stage_name='scanner-create'
            call(['docker','create','--name',scanner,'--pull','never','--network','container:'+lab,*LIMITS,'-v',f'{work}:/zap/wrk:rw',ZAP,'zap-baseline.py','-t',url+'/docs','-J','flawops.json','-m','1','-T','5','-I','-z','-silent'])
            stage_name='scanner-run'
            call(['docker','start','-a',scanner],allowed=(0,1,2),timeout=600,stdout=sys.stderr if debug else subprocess.DEVNULL,stderr=sys.stderr if debug else subprocess.DEVNULL)
            # Inspect actual exit code; start -a behavior differs across Docker versions.
            stage_name='scanner-exit'
            with (base/'exit').open('wb') as out: call(['docker','inspect','-f','{{.State.ExitCode}}',scanner],stdout=out)
            if int((base/'exit').read_text()) not in (0,1,2): raise RuntimeError('ZAP scan failed')
            stage_name='report-read'
            # Refuse symlinks and nonregular files in scanner-controlled output.
            from flawops.engine import MAX_REPORT
            fd=os.open(work/'flawops.json',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
            with os.fdopen(fd,'rb') as report:
                if not stat.S_ISREG(os.fstat(report.fileno()).st_mode):
                    raise ValueError('Expected regular ZAP report')
                raw=report.read(MAX_REPORT+1)
            if len(raw)>MAX_REPORT: raise ValueError('Report exceeds size limit')
            data=json.loads(raw)
            stage_name='report-validate'
            sites=data.get('site') if isinstance(data,dict) else None
            if not isinstance(sites,list) or not sites or any(s.get('@name','').rstrip('/')!=url for s in sites):
                raise ValueError('ZAP report scope or coverage invalid')
            findings=normalize('zap',data,asset,revision); status='completed'
    except (OSError,RuntimeError,ValueError,KeyError,TypeError,AttributeError,subprocess.SubprocessError) as exc:
        failure=type(exc).__name__; failure_stage=stage_name
        if debug: print(f'ZAP failure at {stage_name}: {failure}',file=sys.stderr)
    finally:
        cleanup('docker','rm','-f',scanner); cleanup('docker','rm','-f',lab)
        if image: cleanup('docker','image','rm',image)
    elapsed=round(time.monotonic()-start,3)
    run=store.record('zap',asset,revision,status,findings,elapsed,'isolated unauthenticated passive baseline')
    return {'tool':'zap','variant':variant,'status':status,'findings':len(findings),'seconds':elapsed,'run':run,'failure_type':failure,'failure_stage':failure_stage}



def image_scan(root,store):
    """Scan a newly built synthetic lab image tar without a Docker socket mount."""
    from flawops.engine import normalize,read_report
    start=time.monotonic(); revision='unknown'; image=None; status='failed'; findings=[]; failure=None
    try:
        with tempfile.TemporaryDirectory(prefix='flawops-image-') as temp:
            base=Path(temp); image,_=make_lab_image(root,'patched',base)
            with (base/'id').open('wb') as out: call(['docker','image','inspect','-f','{{.Id}}',image],stdout=out)
            revision=(base/'id').read_text().strip()
            if not revision.startswith('sha256:') or len(revision)!=71: raise ValueError('Missing image identity')
            archive=base/'image.tar'
            call(['docker','save','-o',str(archive),image],timeout=600)
            archive.chmod(0o644)
            with (base/'report.json').open('wb') as out:
                call(['docker','run','--rm','--pull','never','--network','none',*LIMITS,'-v',f'{archive}:/image.tar:ro','-v',CACHE+':/cache',TRIVY,'image','--input','/image.tar','--cache-dir','/cache','--skip-db-update','--offline-scan','--scanners','vuln','--format','json','--exit-code','0'],stdout=out,timeout=1200)
            data=read_report(base/'report.json')
            if data.get('ArtifactType')!='container_image': raise ValueError('Expected image report')
            findings=normalize('trivy',data,'lab-image',revision); status='completed'
    except (OSError,RuntimeError,ValueError,KeyError,TypeError,AttributeError,subprocess.SubprocessError) as exc:
        failure=type(exc).__name__
    finally:
        if image: cleanup('docker','image','rm',image)
    elapsed=round(time.monotonic()-start,3)
    run=store.record('trivy','lab-image',revision,status,findings,elapsed,'local synthetic image archive')
    return {'tool':'trivy','scope':'lab-image','status':status,'findings':len(findings),'seconds':elapsed,'run':run,'failure_type':failure}

def main():
    from flawops.engine import open_store
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--db',help='Explicit SQLite database override')
    sub=parser.add_subparsers(dest='command',required=True)
    sub.add_parser('prepare')
    sub.add_parser('image')
    zap=sub.add_parser('zap'); zap.add_argument('--variant',choices=['vulnerable','patched'],default='patched'); zap.add_argument('--debug',action='store_true')
    args=parser.parse_args()
    if args.command=='prepare':
        try: prepare()
        except (OSError,RuntimeError,subprocess.SubprocessError) as exc:
            print(f'Preparation failed: {type(exc).__name__}'); return 2
        return 0
    try:
        store=open_store(args.db)
    except Exception as exc:
        print("Engine database unavailable: " + type(exc).__name__)
        return 2
    try:
        result=image_scan(Path.cwd(),store) if args.command=='image' else zap_scan(Path.cwd(),args.variant,store,debug=args.debug)
        print(json.dumps(result,indent=2))
        return 0 if result['status']=='completed' else 2
    finally: store.close()

if __name__=='__main__': raise SystemExit(main())
