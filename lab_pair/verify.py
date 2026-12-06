"""Run both generated synthetic labs as isolated subprocesses, no listening sockets."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from lab_pair.build import build

EXPECTED = {
    'control-own-project': (200,200), 'control-admin': (200,200),
    'control-own-document': (200,200), 'control-no-token': (401,401),
    'LAB-001': (404,200), 'LAB-002': (403,200), 'LAB-003': (404,200),
}


def verify():
    results = {}
    with tempfile.TemporaryDirectory(prefix='flawops-verify-') as temp:
        output=Path(temp)/'paired'
        build(output)
        for i,variant in enumerate(('patched','vulnerable')):
            run=subprocess.run([sys.executable,str(output/variant/'run.py'),'--check'],capture_output=True,text=True,timeout=120,check=False,cwd=output/variant)
            if run.returncode: raise RuntimeError(f'{variant} comparison failed')
            data=json.loads(run.stdout)
            checks=data['checks']
            if data['variant']!=variant or len(checks)!=len(EXPECTED) or {c['case'] for c in checks}!=set(EXPECTED):
                raise ValueError('Incomplete comparison')
            for check in checks:
                if check['passed'] is not True or check['actual']!=EXPECTED[check['case']][i] or check['expected']!=EXPECTED[check['case']][i]:
                    raise ValueError('Unexpected authorization outcome')
            results[variant]=checks
    return {'status':'passed','checks':sum(map(len,results.values())),'variants':results}

if __name__=='__main__':
    try: print(json.dumps(verify(),indent=2))
    except (OSError,RuntimeError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as exc:
        print(json.dumps({'status':'failed','failure_type':type(exc).__name__})); raise SystemExit(1)
